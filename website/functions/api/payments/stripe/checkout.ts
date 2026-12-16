import Stripe from 'stripe';
import {
  ApiError,
  assertNotPaused,
  assertOrigin,
  audit,
  errorResponse,
  getSession,
  ok,
  rateLimitOrThrow,
  readJson,
  uuid,
  verifyCsrfValue,
  type Env,
} from '../../../lib/core';
import { isPlanId, isPrepaidMonths, priceEurCents } from '../../../lib/plans';

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    assertNotPaused(env, 'card');
    if (!env.STRIPE_SECRET_KEY) throw new ApiError(503, 'not_configured');
    const auth = await getSession(env, request);
    await verifyCsrfValue(request, auth.session);
    const body = await readJson(request);
    await rateLimitOrThrow(env, `stripe-checkout:${auth.user.id}`, 10, 3600);
    const plan = body.plan;
    const months = body.months;
    if (!isPlanId(plan) || plan === 'free' || !isPrepaidMonths(months)) throw new ApiError(400, 'invalid_request');
    const amountCents = priceEurCents(plan, months);
    const origin = new URL(request.url).origin;
    const stripe = new Stripe(env.STRIPE_SECRET_KEY, { httpClient: Stripe.createFetchHttpClient() });
    const session = await stripe.checkout.sessions.create(
      {
        mode: 'payment',
        client_reference_id: auth.user.id,
        line_items: [
          {
            quantity: 1,
            price_data: {
              currency: 'eur',
              unit_amount: amountCents,
              product_data: { name: `code ${plan} — ${months} month${months === 1 ? '' : 's'}` },
            },
          },
        ],
        success_url: `${origin}/checkout?status=success`,
        cancel_url: `${origin}/checkout?status=cancelled`,
        metadata: { user_id: auth.user.id, kind: 'code_plan', plan, months: String(months) },
        payment_method_types: ['card'],
      },
      { idempotencyKey: uuid() },
    );
    if (!session.url) throw new ApiError(503, 'not_configured');
    await audit(env, auth.user.id, 'stripe_checkout_created', request, { plan, months });
    return ok({ url: session.url, checkoutId: session.id });
  } catch (e) {
    return errorResponse(e);
  }
};
