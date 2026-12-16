import { db, nowIso, uuid, type Env } from './core';
import {
  addMonthsUtc,
  parseBps,
  splitLedgerAmounts,
  DEFAULT_AFFILIATE_BPS,
  DEFAULT_AFFILIATE_MANUAL_THRESHOLD_EUR_CENTS,
  DEFAULT_PLATFORM_FEE_BPS,
  type PlanId,
} from './plans';

export function feeBps(env: Env): number {
  return parseBps(env.PLATFORM_FEE_BPS, DEFAULT_PLATFORM_FEE_BPS);
}

export function affiliateBps(env: Env): number {
  return parseBps(env.AFFILIATE_BPS, DEFAULT_AFFILIATE_BPS);
}

export function affiliateManualThresholdEurCents(env: Env): number {
  const n = parseInt(env.AFFILIATE_MANUAL_THRESHOLD_EUR_CENTS ?? '', 10);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_AFFILIATE_MANUAL_THRESHOLD_EUR_CENTS;
}

export async function grantEntitlement(
  env: Env,
  userId: string,
  plan: PlanId,
  months: number,
  provider: string,
  providerRef: string,
): Promise<{ periodStart: string; periodEnd: string }> {
  const d = db(env);
  const now = new Date();
  const existing = await d
    .prepare('SELECT period_end, status FROM subscriptions WHERE user_id = ?')
    .bind(userId)
    .first<{ period_end: string; status: string }>();
  let start = now;
  if (existing && existing.status === 'active' && new Date(existing.period_end).getTime() > now.getTime()) {
    start = new Date(existing.period_end);
  }
  const end = addMonthsUtc(start, months);
  await d
    .prepare(
      `INSERT INTO subscriptions (user_id, plan, status, period_start, period_end, provider, provider_ref, updated_at)
       VALUES (?, ?, 'active', ?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         plan = excluded.plan, status = 'active', period_start = excluded.period_start,
         period_end = excluded.period_end, provider = excluded.provider,
         provider_ref = excluded.provider_ref, updated_at = excluded.updated_at`,
    )
    .bind(userId, plan, start.toISOString(), end.toISOString(), provider, providerRef, nowIso())
    .run();
  return { periodStart: start.toISOString(), periodEnd: end.toISOString() };
}

export interface RecordPaidParams {
  userId: string;
  kind: string;
  currency: string;
  amountMinor: number;
  eurCents: number;
  plan?: string | null;
  months?: number | null;
  chain?: string | null;
  txHash?: string | null;
  logIndex?: number | null;
  stripeEventId?: string | null;
  withSplits?: boolean;
  status?: string;
}

export async function recordPaidLedger(env: Env, p: RecordPaidParams): Promise<string> {
  const d = db(env);
  const referrer = await d
    .prepare('SELECT referrer_user_id FROM referrals WHERE user_id = ?')
    .bind(p.userId)
    .first<{ referrer_user_id: string }>();
  const hasReferrer = !!referrer && referrer.referrer_user_id !== p.userId;
  const splits =
    p.withSplits === false
      ? { feeMinor: 0, affiliateMinor: 0 }
      : splitLedgerAmounts(p.eurCents, {
          feeBps: feeBps(env),
          affiliateBps: affiliateBps(env),
          hasReferrer,
        });
  const affiliateStatus =
    splits.affiliateMinor > 0
      ? splits.affiliateMinor >= affiliateManualThresholdEurCents(env)
        ? 'pending_approval'
        : 'pending_hold'
      : null;
  const id = uuid();
  await d
    .prepare(
      `INSERT INTO ledger_entries (
         id, user_id, kind, currency, amount_minor, eur_cents, fee_bps, fee_minor,
         affiliate_user_id, affiliate_minor, affiliate_status, plan, months,
         chain, tx_hash, log_index, stripe_event_id, status, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id, p.userId, p.kind, p.currency, p.amountMinor, p.eurCents,
      p.withSplits === false ? 0 : feeBps(env), splits.feeMinor,
      hasReferrer && splits.affiliateMinor > 0 ? referrer!.referrer_user_id : null,
      splits.affiliateMinor, affiliateStatus,
      p.plan ?? null, p.months ?? null,
      p.chain ?? null, p.txHash ? p.txHash.toLowerCase() : null, p.logIndex ?? null,
      p.stripeEventId ?? null, p.status ?? 'paid', nowIso(),
    )
    .run();
  return id;
}
