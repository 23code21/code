import { ok, type Env } from '../../lib/core';
import { PLANS, PREPAID_MONTHS, priceEurCents, type PlanId } from '../../lib/plans';

export const onRequestGet: PagesFunction<Env> = async () => {
  const plans = Object.entries(PLANS).map(([id, cfg]) => ({
    id: id as PlanId,
    monthlyEurCents: cfg.monthlyEurCents,
    prices: Object.fromEntries(PREPAID_MONTHS.map((m) => [String(m), priceEurCents(id as PlanId, m)])),
  }));
  return ok({ plans, prepaidMonths: [...PREPAID_MONTHS] });
};
