import { audit, db, nowIso, type Env } from './core';
import {
  CHAINS,
  chainTip,
  classifyTransfers,
  fetchTransferLogsDual,
  receiptSucceeded,
  rpcUrlsForChain,
  screenAddress,
  type ChainKey,
} from './crypto-payments';
import { grantEntitlement, recordPaidLedger } from './payments';
import type { PlanId } from './plans';

export interface CryptoInvoiceRow {
  id: string;
  user_id: string;
  plan: string;
  months: number;
  chain: string;
  token: string;
  token_address: string;
  recipient: string;
  amount_base_units: string;
  eur_cents: number;
  expires_at: string;
  status: string;
  paid_base_units: string;
  payer_address: string | null;
  tx_hash: string | null;
  from_block: number | null;
  updated_at: string;
}

export async function getInvoice(env: Env, invoiceId: string): Promise<CryptoInvoiceRow | null> {
  return db(env).prepare('SELECT * FROM crypto_invoices WHERE id = ?').bind(invoiceId).first<CryptoInvoiceRow>();
}

async function setStatus(env: Env, id: string, status: string): Promise<void> {
  await db(env).prepare('UPDATE crypto_invoices SET status = ?, updated_at = ? WHERE id = ?').bind(status, nowIso(), id).run();
}

export async function refreshInvoice(env: Env, invoiceId: string, request: Request | null): Promise<CryptoInvoiceRow | null> {
  const invoice = await getInvoice(env, invoiceId);
  if (!invoice) return null;
  const chain = invoice.chain as ChainKey;
  const cfg = CHAINS[chain];
  if (!cfg) return invoice;
  const urls = rpcUrlsForChain(env, chain);
  const d = db(env);
  const requiredBase = BigInt(invoice.amount_base_units);
  const expired = new Date(invoice.expires_at).getTime() <= Date.now();

  if (invoice.status === 'paid') {
    if (invoice.tx_hash) {
      const okReceipt = await receiptSucceeded(urls, invoice.tx_hash);
      let stillConfirmed = false;
      try {
        const tip = await chainTip(urls);
        const tx = (await fetch(urls[0]!, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionByHash', params: [invoice.tx_hash] }),
        }).then((r) => r.json())) as { result?: { blockNumber?: string } };
        if (tx.result?.blockNumber) {
          stillConfirmed = tip - parseInt(tx.result.blockNumber, 16) + 1 >= cfg.confirmations;
        }
      } catch {
        stillConfirmed = false;
      }
      if (!okReceipt || !stillConfirmed) {
        await d.prepare("UPDATE subscriptions SET status = 'suspended', updated_at = ? WHERE provider_ref = ?").bind(nowIso(), invoice.id).run();
        await setStatus(env, invoice.id, 'reorged_hold');
        await audit(env, invoice.user_id, 'crypto_payment_reorged', request, { invoiceId: invoice.id });
        return getInvoice(env, invoiceId);
      }
    }
    return invoice;
  }

  if (['held_review', 'paid_expired_review', 'reorged_hold'].includes(invoice.status)) return invoice;

  let tipA: number | null = null;
  let tipB: number | null = null;
  try {
    tipA = await chainTip([urls[0]!]);
  } catch {
    tipA = null;
  }
  try {
    tipB = await chainTip([urls[1] ?? urls[0]!]);
  } catch {
    tipB = null;
  }
  if (tipA === null && tipB === null) return invoice;
  if (tipA !== null && tipB !== null && Math.abs(tipA - tipB) > 30) {
    await audit(env, invoice.user_id, 'crypto_providers_disagree', request, { invoiceId: invoice.id });
    return invoice;
  }
  const latest = Math.min(tipA ?? tipB!, tipB ?? tipA!);
  const fromBlock = invoice.from_block ?? Math.max(0, latest - 100_000);
  const { transfers, providersAgree } = await fetchTransferLogsDual(urls, invoice.token_address, invoice.recipient, fromBlock, latest);
  if (!providersAgree) {
    await audit(env, invoice.user_id, 'crypto_providers_disagree', request, { invoiceId: invoice.id, phase: 'logs' });
    return invoice;
  }

  const classified = classifyTransfers(transfers, invoice.recipient, latest, cfg.confirmations);
  const persisted = await d
    .prepare('SELECT tx_hash, log_index FROM ledger_entries WHERE chain = ? AND tx_hash IS NOT NULL')
    .bind(chain)
    .all<{ tx_hash: string; log_index: number }>();
  const persistedKeys = new Set(persisted.results.map((r) => `${r.tx_hash.toLowerCase()}:${r.log_index}`));

  for (const entry of classified.entries) {
    if (!entry.confirmed) continue;
    const key = `${entry.txHash}:${entry.logIndex}`;
    if (persistedKeys.has(key)) continue;
    const payerScreen = await screenAddress(env, entry.from);
    if (payerScreen === 'blocked') {
      await setStatus(env, invoice.id, 'held_review');
      await audit(env, invoice.user_id, 'crypto_payer_blocked', request, { invoiceId: invoice.id });
      return getInvoice(env, invoiceId);
    }
    if (!(await receiptSucceeded(urls, entry.txHash))) continue;

    const current = await getInvoice(env, invoiceId);
    if (!current) return null;
    const paidBefore = BigInt(current.paid_base_units || '0');
    const paidAfter = paidBefore + entry.value;
    const eurBefore = Number((BigInt(current.eur_cents) * (paidBefore < requiredBase ? paidBefore : requiredBase)) / requiredBase);
    const cappedAfter = paidAfter < requiredBase ? paidAfter : requiredBase;
    const eurAfter = Number((BigInt(current.eur_cents) * cappedAfter) / requiredBase);
    const eurShare = Math.max(0, eurAfter - eurBefore);
    const crosses = paidBefore < requiredBase && paidAfter >= requiredBase;
    const wasExpired = current.status === 'expired' || new Date(current.expires_at).getTime() <= Date.now();

    try {
      if (crosses && !wasExpired) {
        await recordPaidLedger(env, {
          userId: current.user_id,
          kind: 'crypto_plan',
          currency: current.token,
          amountMinor: Number(entry.value),
          eurCents: current.eur_cents,
          plan: current.plan,
          months: current.months,
          chain,
          txHash: entry.txHash,
          logIndex: entry.logIndex,
        });
        await grantEntitlement(env, current.user_id, current.plan as PlanId, current.months, 'crypto', current.id);
      } else if (crosses && wasExpired) {
        await recordPaidLedger(env, {
          userId: current.user_id,
          kind: 'crypto_expired_payment',
          currency: current.token,
          amountMinor: Number(entry.value),
          eurCents: current.eur_cents,
          plan: current.plan,
          months: current.months,
          chain,
          txHash: entry.txHash,
          logIndex: entry.logIndex,
          withSplits: false,
          status: 'held_review',
        });
      } else {
        await recordPaidLedger(env, {
          userId: current.user_id,
          kind: 'crypto_deposit',
          currency: current.token,
          amountMinor: Number(entry.value),
          eurCents: eurShare,
          plan: current.plan,
          months: current.months,
          chain,
          txHash: entry.txHash,
          logIndex: entry.logIndex,
          withSplits: false,
          status: 'held',
        });
      }
    } catch {
      continue;
    }
    persistedKeys.add(key);

    const overpaid = paidAfter > requiredBase ? paidAfter - requiredBase : 0n;
    if (crosses && overpaid > 0n) {
      const excessEur = Number((BigInt(current.eur_cents) * overpaid) / requiredBase);
      if (excessEur > 0) {
        await recordPaidLedger(env, {
          userId: current.user_id,
          kind: 'crypto_overpay_credit',
          currency: current.token,
          amountMinor: Number(overpaid),
          eurCents: excessEur,
          plan: current.plan,
          months: current.months,
          chain,
          txHash: entry.txHash,
          logIndex: entry.logIndex + 1_000_000,
          withSplits: false,
          status: 'credited',
        }).catch(() => undefined);
      }
      await audit(env, current.user_id, 'crypto_overpayment_credited', request, { invoiceId: current.id });
    }
    if (crosses) {
      await d
        .prepare(
          `UPDATE crypto_invoices SET paid_base_units = ?, payer_address = ?, tx_hash = ?, status = ?, updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          paidAfter.toString(), entry.from, entry.txHash,
          wasExpired ? 'paid_expired_review' : 'paid', nowIso(), current.id,
        )
        .run();
      await audit(env, current.user_id, wasExpired ? 'crypto_expired_payment_held' : 'crypto_payment_paid', request, { invoiceId: current.id });
    } else {
      await d
        .prepare('UPDATE crypto_invoices SET paid_base_units = ?, payer_address = ?, updated_at = ? WHERE id = ?')
        .bind(paidAfter.toString(), entry.from, nowIso(), current.id)
        .run();
    }
    persistedKeys.add(key);
  }

  const updated = await getInvoice(env, invoiceId);
  if (!updated || updated.status === 'paid' || updated.status === 'paid_expired_review') return updated;
  const paidBase = BigInt(updated.paid_base_units || '0');
  let status = updated.status;
  if (classified.pendingTotal > 0n && paidBase === 0n) status = 'confirming';
  else if (paidBase > 0n && paidBase < requiredBase) status = expired ? 'expired' : 'underpaid';
  else if (paidBase === 0n) status = expired ? 'expired' : 'waiting';
  if (status !== updated.status) await setStatus(env, invoiceId, status);
  return getInvoice(env, invoiceId);
}
