// Stripe webhook: credits user balances in KV the moment Stripe
// confirms payment. Mounted at /api/billing/webhook (dedicated file
// route; the Hono app in functions/api/index.ts only matches exact
// /api and its billing handlers are mock data).
//
// Events:
// - checkout.session.completed (mode=payment, metadata.type=topup):
//   grant metadata.amount_micros, else metadata.credits x 1_000_000
//   (one credit = EUR 1 face value = 1_000_000 micros). Also maps
//   Stripe customer -> user and stores the purchased plan.
// - checkout.session.completed (mode=subscription): maps customer
//   and stores plan only; the grant fires on the invoice event.
// - invoice.payment_succeeded: monthly grant by stored plan.
// Handled event ids are deduped in KV so retries never double-credit.

type KV = {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
};

type Env = {
  STRIPE_WEBHOOK_SECRET?: string;
  FREE_KV?: KV;
  DB?: unknown;
  PLATFORM_FEE_BPS?: string;
  AFFILIATE_BPS?: string;
  AFFILIATE_MANUAL_THRESHOLD_EUR_CENTS?: string;
};

import { audit as auditLog, db as d1, nowIso as isoNow, type Env as CoreEnv } from '../../lib/core';
import { grantEntitlement, recordPaidLedger } from '../../lib/payments';
import { isPlanId, isPrepaidMonths, priceEurCents, type PlanId } from '../../lib/plans';

// Grant value in micros (1_000_000 micros = EUR 1).
const PLAN_GRANTS_MICROS: Record<string, number> = {
  starter: 12_000_000,
  pro: 50_000_000,
  power: 120_000_000,
  builder: 200_000_000,
  enterprise: 500_000_000,
  ultimate: 1_000_000_000,
};
const SIGNATURE_TOLERANCE_SEC = 300;

async function hmacHex(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return Array.from(new Uint8Array(mac))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function signatureOk(rawBody: string, header: string | null, secret: string): Promise<boolean> {
  if (!header) return false;
  const parts: Record<string, string> = {};
  for (const kv of header.split(',')) {
    const i = kv.indexOf('=');
    if (i > 0) parts[kv.slice(0, i).trim()] = kv.slice(i + 1).trim();
  }
  const t = parts.t;
  const v1 = parts.v1;
  if (!t || !v1) return false;
  const ts = parseInt(t, 10);
  if (!Number.isFinite(ts)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > SIGNATURE_TOLERANCE_SEC) return false;
  const expected = await hmacHex(secret, `${t}.${rawBody}`);
  if (expected.length !== v1.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ v1.charCodeAt(i);
  return diff === 0;
}

async function applyCredit(env: Env, sub: string, micros: number, source: string): Promise<number> {
  const raw = await env.FREE_KV!.get(`user:${sub}:credits`);
  const current = parseInt(raw || '0', 10) || 0;
  const after = current + micros;
  await env.FREE_KV!.put(`user:${sub}:credits`, String(after));
  const lkey = `user:${sub}:ledger`;
  let events: any[] = [];
  try {
    const lraw = await env.FREE_KV!.get(lkey);
    events = lraw ? JSON.parse(lraw) : [];
    if (!Array.isArray(events)) events = [];
  } catch {
    events = [];
  }
  events.push({
    ts: new Date().toISOString(),
    type: 'credit',
    source,
    amount_micros: micros,
    balance_after: after,
  });
  if (events.length > 100) events = events.slice(-100);
  await env.FREE_KV!.put(lkey, JSON.stringify(events));
  return after;
}

async function handleLedgerEvent(env: Env, event: any): Promise<void> {
  if (!env.DB || !event?.id || typeof event.id !== 'string') return;
  const database = d1(env as unknown as CoreEnv);
  let claimed = false;
  try {
    await database
      .prepare('INSERT INTO processed_stripe_events (event_id, event_type, created_at) VALUES (?, ?, ?)')
      .bind(event.id, String(event.type ?? ''), isoNow())
      .run();
    claimed = true;
  } catch {
    claimed = false;
  }
  if (!claimed) return;
  try {
    const obj = event.data?.object || {};
    const md = obj.metadata || {};
    if (event.type === 'checkout.session.completed' && md.kind === 'code_plan') {
      const plan = md.plan as PlanId;
      const months = parseInt(String(md.months ?? ''), 10);
      const userId = typeof md.user_id === 'string' ? md.user_id : '';
      const amountTotal = Number(obj.amount_total ?? 0);
      const userRow = userId
        ? await database.prepare('SELECT id FROM users WHERE id = ? AND disabled_at IS NULL').bind(userId).first()
        : null;
      if (!userRow || !isPlanId(plan) || plan === 'free' || !isPrepaidMonths(months)) {
        await auditLog(env as unknown as CoreEnv, userId || null, 'stripe_plan_event_ignored', null, { eventType: event.type });
        return;
      }
      if (obj.payment_status !== 'paid' || String(obj.currency ?? '').toLowerCase() !== 'eur' || !(amountTotal > 0)) {
        await auditLog(env as unknown as CoreEnv, userId, 'stripe_plan_unpaid_ignored', null, { eventId: event.id });
        return;
      }
      const expected = priceEurCents(plan, months);
      if (amountTotal !== expected) {
        await recordPaidLedger(env as unknown as CoreEnv, {
          userId,
          kind: 'stripe_amount_mismatch',
          currency: 'EUR',
          amountMinor: amountTotal,
          eurCents: amountTotal,
          plan,
          months,
          stripeEventId: event.id,
          withSplits: false,
          status: 'held_review',
        }).catch(() => undefined);
        await auditLog(env as unknown as CoreEnv, userId, 'stripe_amount_mismatch', null, { expected, got: amountTotal });
        return;
      }
      await recordPaidLedger(env as unknown as CoreEnv, {
        userId,
        kind: 'stripe_plan',
        currency: 'EUR',
        amountMinor: amountTotal,
        eurCents: amountTotal,
        plan,
        months,
        stripeEventId: event.id,
      });
      await grantEntitlement(
        env as unknown as CoreEnv,
        userId,
        plan,
        months,
        'stripe',
        typeof obj.customer === 'string' && obj.customer ? obj.customer : String(obj.id ?? event.id),
      );
      await auditLog(env as unknown as CoreEnv, userId, 'stripe_plan_paid', null, { plan, months });
    } else if (event.type === 'charge.dispute.created') {
      const customer = typeof obj.customer === 'string' ? obj.customer : '';
      if (customer) {
        const sub = await database
          .prepare('SELECT user_id FROM subscriptions WHERE provider_ref = ?')
          .bind(customer)
          .first<{ user_id: string }>();
        if (sub) {
          await database
            .prepare("UPDATE subscriptions SET status = 'suspended', updated_at = ? WHERE user_id = ?")
            .bind(isoNow(), sub.user_id)
            .run();
          await auditLog(env as unknown as CoreEnv, sub.user_id, 'stripe_dispute_suspended', null, { customer });
        }
      }
    }
  } catch (e) {
    await database.prepare('DELETE FROM processed_stripe_events WHERE event_id = ?').bind(event.id).run().catch(() => undefined);
    throw e;
  }
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  if (!env.FREE_KV) return Response.json({ error: 'ledger not configured' }, { status: 503 });
  if (!env.STRIPE_WEBHOOK_SECRET) return Response.json({ error: 'webhook not configured' }, { status: 503 });

  const rawBody = await request.text();
  const sig = request.headers.get('Stripe-Signature');
  if (!(await signatureOk(rawBody, sig, env.STRIPE_WEBHOOK_SECRET))) {
    return Response.json({ error: 'invalid signature' }, { status: 400 });
  }

  let event: any;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return Response.json({ error: 'invalid JSON' }, { status: 400 });
  }

  try {
    await handleLedgerEvent(env, event);
  } catch (e) {
    console.error('ledger processing failed', e instanceof Error ? e.message : 'unknown');
    return Response.json({ error: 'processing failed' }, { status: 500 });
  }

  const dedupeKey = `stripe:event:${event.id || ''}`;
  if (event.id && (await env.FREE_KV.get(dedupeKey))) {
    return Response.json({ received: true, duplicate: true });
  }

  const obj = event.data?.object || {};
  const md = obj.metadata || {};

  if (event.type === 'checkout.session.completed') {
    const userId: string | undefined = md.user_id;
    if (userId) {
      if (obj.customer) {
        await env.FREE_KV.put(`stripe:customer:${obj.customer}`, userId);
      }
      if (md.plan) {
        await env.FREE_KV.put(`user:${userId}:plan`, String(md.plan));
      }
      if (md.type === 'topup') {
        const micros =
          parseInt(md.amount_micros || '0', 10) ||
          parseInt(md.credits || '0', 10) * 1_000_000;
        if (micros > 0) await applyCredit(env, userId, micros, 'stripe_topup');
      }
    }
  } else if (event.type === 'invoice.payment_succeeded') {
    const customer = obj.customer;
    const userId = customer ? await env.FREE_KV.get(`stripe:customer:${customer}`) : null;
    if (userId) {
      const plan = (await env.FREE_KV.get(`user:${userId}:plan`)) || 'pro';
      const grant = PLAN_GRANTS_MICROS[plan] || 0;
      if (grant > 0) await applyCredit(env, userId, grant, 'stripe_subscription');
    }
  }

  if (event.id) {
    await env.FREE_KV.put(dedupeKey, '1', { expirationTtl: 60 * 60 * 24 * 7 });
  }
  return Response.json({ received: true });
};
