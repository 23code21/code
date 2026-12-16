import QRCode from 'qrcode';
import {
  ApiError,
  assertNotPaused,
  assertOrigin,
  audit,
  db,
  errorResponse,
  getSession,
  isoAfter,
  nowIso,
  ok,
  rateLimitOrThrow,
  readJson,
  uuid,
  verifyCsrfValue,
  type Env,
} from '../../../lib/core';
import {
  allowedToken,
  chainTip,
  CHAINS,
  deriveDepositAddress,
  eurCentsToBaseUnits,
  eurPerToken,
  isChainKey,
  isDepegged,
  isTokenSymbol,
  rpcUrlsForChain,
  type ChainKey,
} from '../../../lib/crypto-payments';
import { isPlanId, isPrepaidMonths, priceEurCents } from '../../../lib/plans';
import { getInvoice, refreshInvoice, type CryptoInvoiceRow } from '../../../lib/invoice-service';

function invoiceView(inv: CryptoInvoiceRow, qrSvg?: string) {
  return {
    id: inv.id,
    plan: inv.plan,
    months: inv.months,
    chain: inv.chain,
    token: inv.token,
    tokenAddress: inv.token_address,
    recipient: inv.recipient,
    amountBaseUnits: inv.amount_base_units,
    paidBaseUnits: inv.paid_base_units,
    eurCents: inv.eur_cents,
    expiresAt: inv.expires_at,
    status: inv.status,
    payerAddress: inv.payer_address,
    txHash: inv.tx_hash,
    qrSvg: qrSvg ?? null,
  };
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    assertNotPaused(env, 'crypto');
    if (!env.TREASURY_XPUB) throw new ApiError(503, 'not_configured');
    const auth = await getSession(env, request);
    await verifyCsrfValue(request, auth.session);
    const body = await readJson(request);
    await rateLimitOrThrow(env, `crypto-invoice:${auth.user.id}`, 10, 3600);
    const plan = body.plan;
    const months = body.months;
    const chain = body.chain;
    const token = body.token;
    if (!isPlanId(plan) || plan === 'free' || !isPrepaidMonths(months)) throw new ApiError(400, 'invalid_request');
    if (!isChainKey(chain) || !isTokenSymbol(token)) throw new ApiError(400, 'invalid_request');

    if (await isDepegged()) {
      await audit(env, auth.user.id, 'crypto_checkout_depeg_paused', request);
      throw new ApiError(503, 'depeg_paused');
    }
    const rate = await eurPerToken(token);
    if (!rate || rate < 0.5 || rate > 2) throw new ApiError(503, 'depeg_paused');
    const eurCents = priceEurCents(plan, months);
    const cfg = allowedToken(chain as ChainKey, token);
    const amountBase = eurCentsToBaseUnits(eurCents, rate, cfg.decimals);
    const urls = rpcUrlsForChain(env, chain as ChainKey);
    const tip = await chainTip(urls).catch(() => null);
    const expiresAt = isoAfter(15 * 60 * 1000);
    const d = db(env);
    const id = uuid();
    let inserted = false;
    let lastErr: unknown = null;
    for (let attempt = 0; attempt < 5 && !inserted; attempt++) {
      const idxRow = await d
        .prepare('SELECT COALESCE(MAX(deposit_index), -1) + 1 AS next_idx FROM crypto_invoices')
        .first<{ next_idx: number }>();
      const depositIndex = Number(idxRow?.next_idx ?? 0);
      let recipient: string;
      try {
        recipient = deriveDepositAddress(env.TREASURY_XPUB, depositIndex);
      } catch {
        throw new ApiError(503, 'not_configured');
      }
      try {
        await d
          .prepare(
            `INSERT INTO crypto_invoices (
               id, user_id, plan, months, chain, token, token_address, recipient, deposit_index,
               amount_base_units, eur_cents, quote_eur_per_token, from_block, expires_at, status, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'waiting', ?, ?)`,
          )
          .bind(
            id, auth.user.id, plan, months, chain, token, cfg.address, recipient, depositIndex,
            amountBase.toString(), eurCents, String(rate), tip, expiresAt, nowIso(), nowIso(),
          )
          .run();
        inserted = true;
      } catch (e) {
        lastErr = e;
      }
    }
    if (!inserted) throw lastErr instanceof ApiError ? lastErr : new ApiError(500, 'invalid_request');
    const inv = await getInvoice(env, id);
    if (!inv) throw new ApiError(500, 'invalid_request');
    const payUri = `ethereum:${cfg.address}@${CHAINS[chain as ChainKey].chainId}/transfer?address=${inv.recipient}&uint256=${amountBase.toString()}`;
    const qrSvg = await QRCode.toString(payUri, { type: 'svg', margin: 1, width: 220 }).catch(() => undefined);
    await audit(env, auth.user.id, 'crypto_invoice_created', request, { chain, token, months, plan });
    return ok({ invoice: { ...invoiceView(inv, qrSvg), quoteEurPerToken: String(rate), paymentUri: payUri } });
  } catch (e) {
    return errorResponse(e);
  }
};

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const auth = await getSession(env, request);
    const url = new URL(request.url);
    const id = url.searchParams.get('id');
    if (!id) throw new ApiError(400, 'invalid_request');
    let inv = await getInvoice(env, id);
    if (!inv || inv.user_id !== auth.user.id) throw new ApiError(404, 'not_found');
    if (['waiting', 'confirming', 'underpaid', 'expired'].includes(inv.status)) {
      const rl = await rateLimitOrThrow(env, `crypto-scan:${inv.id}`, 1, 10).then(() => true).catch(() => false);
      if (rl) inv = (await refreshInvoice(env, inv.id, request)) ?? inv;
    }
    return ok({ invoice: invoiceView(inv) });
  } catch (e) {
    return errorResponse(e);
  }
};
