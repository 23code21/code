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
};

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
