import { db, errorResponse, getSession, ok, type Env } from '../../lib/core';

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const auth = await getSession(env, request);
    const d = db(env);
    const { results } = await d
      .prepare(
        `SELECT id, kind, currency, amount_minor, eur_cents, fee_minor, affiliate_minor, affiliate_status,
                plan, months, chain, tx_hash, status, created_at
         FROM ledger_entries WHERE user_id = ? ORDER BY created_at DESC LIMIT 100`,
      )
      .bind(auth.user.id)
      .all<Record<string, unknown>>();
    const sub = await d
      .prepare('SELECT plan, status, period_start, period_end, provider FROM subscriptions WHERE user_id = ?')
      .bind(auth.user.id)
      .first<Record<string, unknown>>();
    const { results: affiliateRows } = await d
      .prepare(
        `SELECT COALESCE(SUM(affiliate_minor), 0) AS earned, affiliate_status, COUNT(*) AS n
         FROM ledger_entries WHERE affiliate_user_id = ? AND affiliate_minor > 0
         GROUP BY affiliate_status`,
      )
      .bind(auth.user.id)
      .all<Record<string, unknown>>();
    return ok({
      subscription: sub
        ? { plan: sub.plan, status: sub.status, periodStart: sub.period_start, periodEnd: sub.period_end, provider: sub.provider }
        : { plan: 'free', status: 'active', periodStart: null, periodEnd: null, provider: null },
      entries: results.map((r) => ({
        id: r.id,
        kind: r.kind,
        currency: r.currency,
        amountMinor: r.amount_minor,
        eurCents: r.eur_cents,
        feeMinor: r.fee_minor,
        affiliateMinor: r.affiliate_minor,
        plan: r.plan,
        months: r.months,
        chain: r.chain,
        txHash: r.tx_hash,
        status: r.status,
        createdAt: r.created_at,
      })),
      affiliate: affiliateRows.map((r) => ({ earnedEurCents: r.earned, status: r.affiliate_status, entries: r.n })),
    });
  } catch (e) {
    return errorResponse(e);
  }
};
