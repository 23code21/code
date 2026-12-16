import {
  assertOrigin,
  db,
  errorResponse,
  getSession,
  ok,
  rateLimitOrThrow,
  readJson,
  verifyCsrfValue,
  ApiError,
  type Env,
} from '../../../lib/core';
import { refreshInvoice } from '../../../lib/invoice-service';

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const auth = await getSession(env, request);
    await verifyCsrfValue(request, auth.session);
    const body = await readJson(request);
    const invoiceId = body.invoiceId;
    if (typeof invoiceId !== 'string' || !invoiceId) throw new ApiError(400, 'invalid_request');
    await rateLimitOrThrow(env, `crypto-verify:${invoiceId}`, 1, 10);
    const owned = await db(env)
      .prepare('SELECT id FROM crypto_invoices WHERE id = ? AND user_id = ?')
      .bind(invoiceId, auth.user.id)
      .first();
    if (!owned) throw new ApiError(404, 'not_found');
    const inv = await refreshInvoice(env, invoiceId, request);
    if (!inv) throw new ApiError(404, 'not_found');
    return ok({
      invoice: {
        id: inv.id,
        status: inv.status,
        paidBaseUnits: inv.paid_base_units,
        amountBaseUnits: inv.amount_base_units,
        txHash: inv.tx_hash,
        payerAddress: inv.payer_address,
      },
    });
  } catch (e) {
    return errorResponse(e);
  }
};

