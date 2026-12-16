export type PlanId = 'free' | 'pro' | 'team' | 'business' | 'enterprise' | 'enterprise_plus';

export const PLANS: Record<PlanId, { monthlyEurCents: number }> = {
  free: { monthlyEurCents: 0 },
  pro: { monthlyEurCents: 5000 },
  team: { monthlyEurCents: 10000 },
  business: { monthlyEurCents: 25000 },
  enterprise: { monthlyEurCents: 50000 },
  enterprise_plus: { monthlyEurCents: 100000 },
};

export const PLAN_IDS = Object.keys(PLANS) as PlanId[];
export const PREPAID_MONTHS = [1, 3, 12] as const;
export type PrepaidMonths = (typeof PREPAID_MONTHS)[number];

export const DEFAULT_PLATFORM_FEE_BPS = 2500;
export const DEFAULT_AFFILIATE_BPS = 1000;
export const DEFAULT_AFFILIATE_MANUAL_THRESHOLD_EUR_CENTS = 100_000;

export function isPlanId(v: unknown): v is PlanId {
  return typeof v === 'string' && (PLAN_IDS as string[]).includes(v);
}

export function isPrepaidMonths(v: unknown): v is PrepaidMonths {
  return v === 1 || v === 3 || v === 12;
}

export function priceEurCents(plan: PlanId, months: PrepaidMonths): number {
  const monthly = PLANS[plan].monthlyEurCents;
  if (months === 12) return Math.round(monthly * 12 * 0.8);
  return monthly * months;
}

export function splitLedgerAmounts(
  grossMinor: number,
  opts: { feeBps: number; affiliateBps: number; hasReferrer: boolean },
): { feeMinor: number; affiliateMinor: number; netMinor: number } {
  if (!Number.isSafeInteger(grossMinor) || grossMinor < 0) throw new Error('invalid gross amount');
  const feeMinor = Math.floor((grossMinor * opts.feeBps) / 10_000);
  const affiliateMinor = opts.hasReferrer ? Math.floor((grossMinor * opts.affiliateBps) / 10_000) : 0;
  return { feeMinor, affiliateMinor, netMinor: grossMinor - feeMinor - affiliateMinor };
}

export function addMonthsUtc(date: Date, months: number): Date {
  const day = date.getUTCDate();
  const probe = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + months, 1));
  const lastDay = new Date(Date.UTC(probe.getUTCFullYear(), probe.getUTCMonth() + 1, 0)).getUTCDate();
  probe.setUTCDate(Math.min(day, lastDay));
  probe.setUTCHours(date.getUTCHours(), date.getUTCMinutes(), date.getUTCSeconds(), date.getUTCMilliseconds());
  return probe;
}

export function parseBps(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 0 || n > 10_000) return fallback;
  return n;
}
