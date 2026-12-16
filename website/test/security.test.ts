import { test } from 'node:test';
import assert from 'node:assert/strict';
import { HDKey } from '@scure/bip32';
import { getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  createSession,
  createUser,
  db,
  getSession,
  rotateRefresh,
  rateLimit,
  sha256Hex,
  uuid,
  nowIso,
  ApiError,
  type Env,
} from '../functions/lib/core';
import { addMonthsUtc, priceEurCents, splitLedgerAmounts } from '../functions/lib/plans';
import { buildSiweMessage, parseSiweMessage, verifySiweSignature } from '../functions/lib/siwe';
import {
  CHAINS,
  classifyTransfers,
  decodeTransferLog,
  deriveDepositAddress,
  eurCentsToBaseUnits,
  isDepegged,
  TRANSFER_TOPIC0,
} from '../functions/lib/crypto-payments';
import { getInvoice, refreshInvoice } from '../functions/lib/invoice-service';
import { onRequestPost as webhookPost } from '../functions/api/billing/webhook';
import { onRequestPost as walletNonce } from '../functions/api/auth/wallet/nonce';
import { onRequestPost as walletVerify } from '../functions/api/auth/wallet/verify';
import { onRequestGet as sessionGet, onRequestPost as sessionPost } from '../functions/api/auth/session';
import { onRequestPost as passkeyOptions } from '../functions/api/auth/passkey/options';
import { onRequestPost as passkeyVerify } from '../functions/api/auth/passkey/verify';
import { onRequestGet as githubCallback } from '../functions/api/auth/github/callback';
import { onRequestPost as googleToken } from '../functions/api/auth/token';
import { onRequestPost as methodsPost } from '../functions/api/account/methods';
import {
  cookieHeaderFromResponse,
  installFetchStub,
  makeEnv,
  newFetchState,
  setCookieValue,
  stripeSignatureHeader,
  transferLog,
  type FetchRouteState,
} from './helpers';

const ACCT = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
const ACCT2 = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');

function req(url: string, init: RequestInit = {}): Request {
  return new Request(url, init);
}

function jsonReq(url: string, body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: 'https://code-regalyon.pages.dev', 'CF-Connecting-IP': '1.2.3.4', ...headers },
    body: JSON.stringify(body),
  });
}

async function signSiwe(acct: typeof ACCT, message: string): Promise<string> {
  return acct.signMessage({ message });
}

function siweMessage(acct: typeof ACCT, over: Partial<Parameters<typeof buildSiweMessage>[0]> = {}): string {
  const now = new Date();
  return buildSiweMessage({
    domain: 'code-regalyon.pages.dev',
    address: acct.address,
    uri: 'https://code-regalyon.pages.dev/login',
    chainId: 1,
    nonce: 'abc123nonce',
    issuedAt: now.toISOString(),
    expirationTime: new Date(now.getTime() + 300_000).toISOString(),
    ...over,
  });
}

test('plans: price table and splits', () => {
  assert.equal(priceEurCents('pro', 1), 5000);
  assert.equal(priceEurCents('pro', 12), 48000);
  assert.equal(priceEurCents('enterprise_plus', 3), 300000);
  assert.equal(priceEurCents('free', 12), 0);
  const withRef = splitLedgerAmounts(10000, { feeBps: 2500, affiliateBps: 1000, hasReferrer: true });
  assert.deepEqual(withRef, { feeMinor: 2500, affiliateMinor: 1000, netMinor: 6500 });
  const noRef = splitLedgerAmounts(9999, { feeBps: 2500, affiliateBps: 1000, hasReferrer: false });
  assert.deepEqual(noRef, { feeMinor: 2499, affiliateMinor: 0, netMinor: 7500 });
  assert.throws(() => splitLedgerAmounts(-1, { feeBps: 0, affiliateBps: 0, hasReferrer: false }));
  const end = addMonthsUtc(new Date('2026-01-31T00:00:00Z'), 1);
  assert.equal(end.toISOString().startsWith('2026-02-'), true);
});

test('siwe: strict template, checksum, signature', async () => {
  const message = siweMessage(ACCT);
  const parsed = parseSiweMessage(message);
  assert.ok(parsed);
  assert.equal(parsed.address, ACCT.address);
  assert.equal(parseSiweMessage(message + '\nExtra: injected'), null);
  assert.equal(parseSiweMessage(message.replace(ACCT.address, ACCT.address.toLowerCase())), null);
  assert.equal(parseSiweMessage(message.replace('Sign in to code.', 'Click here')), null);
  const sig = await signSiwe(ACCT, message);
  assert.equal(await verifySiweSignature(ACCT.address, message, sig), true);
  assert.equal(await verifySiweSignature(ACCT.address, message.replace('abc123nonce', 'abc123noncf'), sig), false);
  const otherSig = await signSiwe(ACCT2, message);
  assert.equal(await verifySiweSignature(ACCT.address, message, otherSig), false);
  assert.equal(await verifySiweSignature(ACCT.address, message, otherSig, 'http://127.0.0.1:9'), false);
});

test('crypto: log decode, fake token rejection, confirmation boundary', () => {
  const token = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  const log = transferLog({
    token,
    from: ACCT2.address,
    to: ACCT.address,
    value: 40_000_000n,
    txHash: '0xaaa',
    logIndex: 3,
    blockNumber: 100,
    topic0: TRANSFER_TOPIC0,
  });
  const decoded = decodeTransferLog(log as never, token);
  assert.ok(decoded);
  assert.equal(decoded.value, 40_000_000n);
  assert.equal(decoded.to, ACCT.address);
  assert.equal(decodeTransferLog(log as never, '0x000000000000000000000000000000000000dEaD'), null);
  assert.equal(decodeTransferLog({ ...(log as object), topics: ['0x00', (log as { topics: string[] }).topics[1], (log as { topics: string[] }).topics[2]] } as never, token), null);
  const atBoundary = classifyTransfers([decoded], ACCT.address, 111, 12);
  assert.equal(atBoundary.confirmedTotal, 40_000_000n);
  const below = classifyTransfers([decoded], ACCT.address, 110, 12);
  assert.equal(below.pendingTotal, 40_000_000n);
  const wrongRecipient = classifyTransfers([decoded], ACCT2.address, 111, 12);
  assert.equal(wrongRecipient.confirmedTotal, 0n);
  assert.equal(eurCentsToBaseUnits(10000, 0.92, 6), 108695653n);
  assert.equal(CHAINS.base.chainId, 8453);
});

test('crypto: depeg guard with stubbed prices', async () => {
  const state = newFetchState();
  installFetchStub(state);
  assert.equal(await isDepegged(), false);
  state.coinbasePrices.set('USDC-USD', 0.97);
  assert.equal(await isDepegged(), true);
  state.coinbasePrices.set('USDC-USD', 0.995);
  state.coinbasePrices.set('USDT-USD', 1.02);
  assert.equal(await isDepegged(), true);
});

test('crypto: deposit address derivation is deterministic per index', () => {
  const seed = new Uint8Array(32).fill(7);
  const xpub = HDKey.fromMasterSeed(seed).derive("m/44'/60'/0'/0/0").publicExtendedKey;
  const a = deriveDepositAddress(xpub, 0);
  const b = deriveDepositAddress(xpub, 0);
  const c = deriveDepositAddress(xpub, 1);
  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.equal(getAddress(a), a);
});

test('core: rate limiter counters', async () => {
  const { env } = makeEnv();
  for (let i = 0; i < 3; i++) {
    const r = await rateLimit(env, 'bucket-x', 3, 60);
    assert.equal(r.allowed, true);
  }
  const blocked = await rateLimit(env, 'bucket-x', 3, 60);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec > 0);
});

test('core: refresh rotation and reuse revokes family', async () => {
  const { env } = makeEnv();
  const user = await createUser(env, {});
  const loginReq = req('https://code-regalyon.pages.dev/login');
  const issued = await createSession(env, user.id, loginReq, 'full');
  const refreshReq = (token: string) =>
    req('https://code-regalyon.pages.dev/api/auth/session', {
      headers: { Cookie: `__Host-code_refresh=${token}` },
    });
  const rotated = await rotateRefresh(env, refreshReq(issued.refreshToken));
  assert.notEqual(rotated.refreshToken, issued.refreshToken);
  const meReq = (token: string) =>
    req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: `__Host-code_session=${token}` } });
  const ctx = await getSession(env, meReq(rotated.accessToken));
  assert.equal(ctx.user.id, user.id);
  await assert.rejects(rotateRefresh(env, refreshReq(issued.refreshToken)), (e: unknown) => e instanceof ApiError && e.status === 401);
  await assert.rejects(getSession(env, meReq(rotated.accessToken)), (e: unknown) => e instanceof ApiError && e.status === 401);
});

async function createCryptoInvoice(env: Env, state: FetchRouteState, xpub: string, over: { expiresAt?: string } = {}) {
  const buyer = await createUser(env, {});
  const referrer = await createUser(env, {});
  await db(env)
    .prepare('INSERT INTO referrals (user_id, referrer_user_id, created_at) VALUES (?, ?, ?)')
    .bind(buyer.id, referrer.id, nowIso())
    .run();
  const recipient = deriveDepositAddress(xpub, 0);
  const id = uuid();
  await db(env)
    .prepare(
      `INSERT INTO crypto_invoices (
         id, user_id, plan, months, chain, token, token_address, recipient, deposit_index,
         amount_base_units, eur_cents, quote_eur_per_token, from_block, expires_at, status, created_at, updated_at
       ) VALUES (?, ?, 'pro', 1, 'ethereum', 'USDC', ?, ?, 0, '100000000', 10000, '0.92', 90, ?, 'waiting', ?, ?)`,
    )
    .bind(id, buyer.id, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', recipient, over.expiresAt ?? new Date(Date.now() + 900_000).toISOString(), nowIso(), nowIso())
    .run();
  void state;
  return { buyer, referrer, recipient, invoiceId: id };
}

function chainUrls(): [string, string] {
  return ['https://ethereum-rpc.publicnode.com', 'https://eth.drpc.org'];
}

function setLogs(state: FetchRouteState, logs: unknown[]): void {
  for (const u of chainUrls()) state.logsByUrl.set(u, logs);
}

test('invoice: underpaid, top-up completes, splits, idempotent, reorg suspends', async () => {
  const { env } = makeEnv();
  const state = newFetchState();
  installFetchStub(state);
  const seed = new Uint8Array(32).fill(11);
  const xpub = HDKey.fromMasterSeed(seed).derive("m/44'/60'/0'/0/0").publicExtendedKey;
  const { buyer, referrer, recipient, invoiceId } = await createCryptoInvoice(env, state, xpub);
  const token = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  const [u1] = chainUrls();
  state.tipByUrl.set(u1!, 200);
  state.tipByUrl.set(chainUrls()[1]!, 200);

  const log1 = transferLog({ token, from: ACCT2.address, to: recipient, value: 40_000_000n, txHash: '0xaaa1', logIndex: 0, blockNumber: 100, topic0: TRANSFER_TOPIC0 });
  setLogs(state, [log1]);
  state.txBlockByHash.set('0xaaa1', 100);
  const after1 = await refreshInvoice(env, invoiceId, null);
  assert.equal(after1?.status, 'underpaid');
  assert.equal(after1?.paid_base_units, '40000000');

  const log2 = transferLog({ token, from: ACCT2.address, to: recipient, value: 60_000_000n, txHash: '0xbbb2', logIndex: 1, blockNumber: 110, topic0: TRANSFER_TOPIC0 });
  setLogs(state, [log1, log2]);
  state.txBlockByHash.set('0xbbb2', 110);
  const after2 = await refreshInvoice(env, invoiceId, null);
  assert.equal(after2?.status, 'paid');
  const sub = await db(env).prepare('SELECT plan, status, period_end FROM subscriptions WHERE user_id = ?').bind(buyer.id).first<{ plan: string; status: string; period_end: string }>();
  assert.equal(sub?.plan, 'pro');
  assert.equal(sub?.status, 'active');
  const planRow = await db(env)
    .prepare("SELECT fee_minor, affiliate_minor, affiliate_user_id, affiliate_status FROM ledger_entries WHERE kind = 'crypto_plan'")
    .first<{ fee_minor: number; affiliate_minor: number; affiliate_user_id: string; affiliate_status: string }>();
  assert.equal(planRow?.fee_minor, 2500);
  assert.equal(planRow?.affiliate_minor, 1000);
  assert.equal(planRow?.affiliate_user_id, referrer.id);
  assert.equal(planRow?.affiliate_status, 'pending_hold');

  const again = await refreshInvoice(env, invoiceId, null);
  assert.equal(again?.status, 'paid');
  const legCount = await db(env)
    .prepare("SELECT COUNT(*) AS n FROM ledger_entries WHERE kind IN ('crypto_deposit', 'crypto_plan')")
    .first<{ n: number }>();
  assert.equal(legCount?.n, 2);

  state.receiptsByTx.set('0xbbb2', null);
  const afterReorg = await refreshInvoice(env, invoiceId, null);
  assert.equal(afterReorg?.status, 'reorged_hold');
  const subAfter = await db(env).prepare('SELECT status FROM subscriptions WHERE user_id = ?').bind(buyer.id).first<{ status: string }>();
  assert.equal(subAfter?.status, 'suspended');
});

test('invoice: fake token and provider disagreement credit nothing', async () => {
  const { env } = makeEnv();
  const state = newFetchState();
  installFetchStub(state);
  const seed = new Uint8Array(32).fill(13);
  const xpub = HDKey.fromMasterSeed(seed).derive("m/44'/60'/0'/0/0").publicExtendedKey;
  const { recipient, invoiceId } = await createCryptoInvoice(env, state, xpub);
  const [u1, u2] = chainUrls();
  state.tipByUrl.set(u1!, 200);
  state.tipByUrl.set(u2!, 200);
  const fake = transferLog({ token: '0x000000000000000000000000000000000000dEaD', from: ACCT2.address, to: recipient, value: 100_000_000n, txHash: '0xccc3', logIndex: 0, blockNumber: 100, topic0: TRANSFER_TOPIC0 });
  setLogs(state, [fake]);
  const afterFake = await refreshInvoice(env, invoiceId, null);
  assert.equal(afterFake?.status, 'waiting');

  const real = transferLog({ token: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', from: ACCT2.address, to: recipient, value: 100_000_000n, txHash: '0xddd4', logIndex: 0, blockNumber: 100, topic0: TRANSFER_TOPIC0 });
  state.logsByUrl.set(u1!, [real]);
  state.logsByUrl.set(u2!, []);
  state.txBlockByHash.set('0xddd4', 100);
  const afterDisagree = await refreshInvoice(env, invoiceId, null);
  assert.equal(afterDisagree?.status, 'waiting');
  const rows = await db(env).prepare("SELECT COUNT(*) AS n FROM ledger_entries WHERE kind LIKE 'crypto%'").first<{ n: number }>();
  assert.equal(rows?.n, 0);
});

test('invoice: expired quote payment is held, not granted', async () => {
  const { env } = makeEnv();
  const state = newFetchState();
  installFetchStub(state);
  const seed = new Uint8Array(32).fill(17);
  const xpub = HDKey.fromMasterSeed(seed).derive("m/44'/60'/0'/0/0").publicExtendedKey;
  const { buyer, recipient, invoiceId } = await createCryptoInvoice(env, state, xpub, { expiresAt: new Date(Date.now() - 1000).toISOString() });
  const [u1, u2] = chainUrls();
  state.tipByUrl.set(u1!, 200);
  state.tipByUrl.set(u2!, 200);
  const log = transferLog({ token: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', from: ACCT2.address, to: recipient, value: 100_000_000n, txHash: '0xeee5', logIndex: 0, blockNumber: 100, topic0: TRANSFER_TOPIC0 });
  setLogs(state, [log]);
  state.txBlockByHash.set('0xeee5', 100);
  const inv = await refreshInvoice(env, invoiceId, null);
  assert.equal(inv?.status, 'paid_expired_review');
  const sub = await db(env).prepare('SELECT user_id FROM subscriptions WHERE user_id = ?').bind(buyer.id).first();
  assert.equal(sub, null);
});

async function stripeEvent(env: Env, event: Record<string, unknown>, opts: { badSig?: boolean } = {}): Promise<Response> {
  const payload = JSON.stringify(event);
  const ts = Math.floor(Date.now() / 1000);
  let header = await stripeSignatureHeader('fixture-webhook-secret', payload, ts);
  if (opts.badSig) header = header.replace(/v1=([0-9a-f])/, 'v1=0$1');
  return webhookPost({
    request: req('https://code-regalyon.pages.dev/api/billing/webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': header },
      body: payload,
    }),
    env,
  } as never);
}

test('stripe webhook: signature, grant, replay idempotency, mismatch, dispute', async () => {
  const { env } = makeEnv();
  installFetchStub(newFetchState());
  const user = await createUser(env, {});
  const checkoutEvent = {
    id: 'evt_1',
    type: 'checkout.session.completed',
    data: {
      object: {
        id: 'cs_1',
        payment_status: 'paid',
        amount_total: 5000,
        currency: 'eur',
        customer: 'cus_1',
        metadata: { user_id: user.id, kind: 'code_plan', plan: 'pro', months: '1' },
      },
    },
  };
  const bad = await stripeEvent(env, checkoutEvent, { badSig: true });
  assert.equal(bad.status, 400);

  const okRes = await stripeEvent(env, checkoutEvent);
  assert.equal(okRes.status, 200);
  const sub1 = await db(env).prepare('SELECT period_end, status FROM subscriptions WHERE user_id = ?').bind(user.id).first<{ period_end: string; status: string }>();
  assert.equal(sub1?.status, 'active');
  assert.ok(new Date(sub1!.period_end).getTime() > Date.now());

  const replay = await stripeEvent(env, checkoutEvent);
  assert.equal(replay.status, 200);
  const count = await db(env).prepare("SELECT COUNT(*) AS n FROM ledger_entries WHERE kind = 'stripe_plan'").first<{ n: number }>();
  assert.equal(count?.n, 1);
  const sub2 = await db(env).prepare('SELECT period_end FROM subscriptions WHERE user_id = ?').bind(user.id).first<{ period_end: string }>();
  assert.equal(sub2?.period_end, sub1?.period_end);

  const mismatch = await stripeEvent(env, {
    id: 'evt_2',
    type: 'checkout.session.completed',
    data: { object: { ...checkoutEvent.data.object, id: 'cs_2', amount_total: 4999, customer: 'cus_2' } },
  });
  assert.equal(mismatch.status, 200);
  const mismatchRow = await db(env).prepare("SELECT status FROM ledger_entries WHERE kind = 'stripe_amount_mismatch'").first<{ status: string }>();
  assert.equal(mismatchRow?.status, 'held_review');
  const sub3 = await db(env).prepare('SELECT period_end FROM subscriptions WHERE user_id = ?').bind(user.id).first<{ period_end: string }>();
  assert.equal(sub3?.period_end, sub1?.period_end);

  const dispute = await stripeEvent(env, { id: 'evt_3', type: 'charge.dispute.created', data: { object: { customer: 'cus_1' } } });
  assert.equal(dispute.status, 200);
  const sub4 = await db(env).prepare('SELECT status FROM subscriptions WHERE user_id = ?').bind(user.id).first<{ status: string }>();
  assert.equal(sub4?.status, 'suspended');
});

async function siweLogin(env: Env, acct: typeof ACCT): Promise<{ cookie: string; userIdFromDb: string }> {
  const nonceRes = await walletNonce({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/nonce', { address: acct.address, chainId: 1, turnstileToken: 'turnstile-token-123' }),
    env,
  } as never);
  assert.equal(nonceRes.status, 200);
  const { message } = (await nonceRes.json()) as { message: string };
  const signature = await signSiwe(acct, message);
  const siweCookie = cookieHeaderFromResponse(nonceRes);
  const verifyRes = await walletVerify({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/verify', { message, signature }, { Cookie: siweCookie }),
    env,
  } as never);
  assert.equal(verifyRes.status, 200);
  return { cookie: cookieHeaderFromResponse(verifyRes), userIdFromDb: '' };
}

test('siwe flow: nonce to session, replay rejected, wrong domain rejected', async () => {
  const { env } = makeEnv();
  installFetchStub(newFetchState());
  const { cookie } = await siweLogin(env, ACCT);
  const me = await sessionGet({ request: req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: cookie } }), env } as never);
  assert.equal(me.status, 200);
  const meBody = (await me.json()) as { user: { id: string } };
  assert.ok(meBody.user.id);

  const nonceRes = await walletNonce({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/nonce', { address: ACCT.address, chainId: 1, turnstileToken: 'turnstile-token-123' }),
    env,
  } as never);
  const { message } = (await nonceRes.json()) as { message: string };
  const evil = message.replace('code-regalyon.pages.dev wants', 'evil.example wants');
  const evilSig = await signSiwe(ACCT, evil);
  const evilRes = await walletVerify({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/verify', { message: evil, signature: evilSig }, { Cookie: cookieHeaderFromResponse(nonceRes) }),
    env,
  } as never);
  assert.equal(evilRes.status, 401);

  const sig = await signSiwe(ACCT, message);
  const goodRes = await walletVerify({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/verify', { message, signature: sig }, { Cookie: cookieHeaderFromResponse(nonceRes) }),
    env,
  } as never);
  assert.equal(goodRes.status, 200);
  const replayRes = await walletVerify({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/verify', { message, signature: sig }, { Cookie: cookieHeaderFromResponse(nonceRes) }),
    env,
  } as never);
  assert.equal(replayRes.status, 401);
});

test('session route: refresh rotation via cookie endpoint and logout with CSRF', async () => {
  const { env } = makeEnv();
  installFetchStub(newFetchState());
  const { cookie } = await siweLogin(env, ACCT);
  const refreshRes = await sessionPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/session', { action: 'refresh' }, { Cookie: cookie }),
    env,
  } as never);
  assert.equal(refreshRes.status, 200);
  const newCookie = cookieHeaderFromResponse(refreshRes);
  const csrf = setCookieValue(refreshRes, '__Host-code_csrf');
  assert.ok(csrf.length > 20);
  const logoutRes = await sessionPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/session', { action: 'logout' }, { Cookie: newCookie, 'x-csrf-token': csrf }),
    env,
  } as never);
  assert.equal(logoutRes.status, 200);
  const meAfter = await sessionGet({ request: req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: newCookie } }), env } as never);
  assert.equal(meAfter.status, 401);
});

test('passkey options: challenge stored and single-use', async () => {
  const { env } = makeEnv();
  installFetchStub(newFetchState());
  const optionsRes = await passkeyOptions({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/passkey/options', { action: 'login', turnstileToken: 'turnstile-token-123' }),
    env,
  } as never);
  assert.equal(optionsRes.status, 200);
  const body = (await optionsRes.json()) as { challengeId: string; options: { challenge: string } };
  assert.ok(body.challengeId && body.options.challenge);
  const bogus = { action: 'login', challengeId: body.challengeId, credential: { id: 'bogus-cred', response: {}, type: 'public-key' } };
  const first = await passkeyVerify({ request: jsonReq('https://code-regalyon.pages.dev/api/auth/passkey/verify', bogus), env } as never);
  assert.equal(first.status, 401);
  const second = await passkeyVerify({ request: jsonReq('https://code-regalyon.pages.dev/api/auth/passkey/verify', bogus), env } as never);
  assert.equal(second.status, 400);
});

test('github callback: state required, single-use, creates account', async () => {
  const { env } = makeEnv();
  installFetchStub(newFetchState());
  const unknown = await githubCallback({
    request: req('https://code-regalyon.pages.dev/api/auth/github/callback?code=x&state=unknown'),
    env,
  } as never);
  assert.equal(unknown.status, 302);
  assert.ok((unknown.headers.get('location') ?? '').includes('error=auth_failed'));

  const state = 'test-state-1';
  await db(env)
    .prepare(
      `INSERT INTO oauth_states (id, provider, state_hash, nonce, code_verifier, ip_hash, expires_at, created_at)
       VALUES (?, 'github', ?, 'n', 'verifier', 'ip', ?, ?)`,
    )
    .bind(uuid(), await sha256Hex(state), new Date(Date.now() + 600_000).toISOString(), nowIso())
    .run();
  const okRes = await githubCallback({
    request: req('https://code-regalyon.pages.dev/api/auth/github/callback?code=code123&state=' + state),
    env,
  } as never);
  assert.equal(okRes.status, 302);
  assert.ok((okRes.headers.get('location') ?? '').includes('/account'));
  assert.ok(setCookieValue(okRes, '__Host-code_session').length > 20);
  const method = await db(env)
    .prepare("SELECT subject FROM auth_methods WHERE type = 'github'")
    .first<{ subject: string }>();
  assert.equal(method?.subject, 'github:4242');

  const replay = await githubCallback({
    request: req('https://code-regalyon.pages.dev/api/auth/github/callback?code=code123&state=' + state),
    env,
  } as never);
  assert.ok((replay.headers.get('location') ?? '').includes('error=auth_failed'));
});

test('google sign-in restored: normal login creates full session; legacy pending user still migrates', async () => {
  const state = newFetchState();
  installFetchStub(state);
  state.tokeninfo = {
    aud: 'cid123',
    exp: Math.floor(Date.now() / 1000) + 3600,
    email_verified: true,
    sub: 'gsub1',
    email: 'old@example.com',
  };
  const offEnv = makeEnv({ GOOGLE_CLIENT_ID: 'cid123' }).env;
  const off = await googleToken({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/token', { id_token: 'x' }),
    env: offEnv,
  } as never);
  assert.equal(off.status, 200);
  const offBody = (await off.json()) as { token: string; user: { email: string; sub: string } };
  assert.equal(offBody.user.email, 'old@example.com');
  assert.equal(offBody.user.sub, 'google_gsub1');
  assert.equal(offBody.token.split('.').length, 3);
  const offMe = await sessionGet({ request: req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: cookieHeaderFromResponse(off) } }), env: offEnv } as never);
  const offMeBody = (await offMe.json()) as { session: { scope: string } };
  assert.equal(offMeBody.session.scope, 'full');

  const { env } = makeEnv({ GOOGLE_CLIENT_ID: 'cid123' });
  const { createUser: mkUser } = await import('../functions/lib/core');
  const user = await mkUser(env, { email: 'old@example.com' });
  await db(env)
    .prepare(
      `INSERT INTO auth_methods (id, user_id, type, subject, display, created_at, last_used_at)
       VALUES (?, ?, 'google_legacy', 'google:gsub1', 'old@example.com', ?, ?)`,
    )
    .bind(uuid(), user.id, nowIso(), nowIso())
    .run();
  await db(env).prepare('UPDATE users SET google_migration_pending = 1 WHERE id = ?').bind(user.id).run();

  const mig = await googleToken({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/token', { id_token: 'valid-looking-token' }),
    env,
  } as never);
  assert.equal(mig.status, 200);
  const migBody = (await mig.json()) as { migration_required: boolean; token: string };
  assert.equal(migBody.migration_required, true);
  const migCookie = cookieHeaderFromResponse(mig);

  const me = await sessionGet({ request: req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: migCookie } }), env } as never);
  const meBody = (await me.json()) as { session: { scope: string } };
  assert.equal(meBody.session.scope, 'migrate');

  const unlink = await methodsPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/account/methods', { action: 'unlink', methodId: 'x' }, { Cookie: migCookie }),
    env,
  } as never);
  assert.equal(unlink.status, 403);

  const nonceRes = await walletNonce({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/nonce', { address: ACCT2.address, chainId: 1, turnstileToken: 'turnstile-token-123' }, { Cookie: migCookie }),
    env,
  } as never);
  assert.equal(nonceRes.status, 200);
  const { message } = (await nonceRes.json()) as { message: string };
  const signature = await signSiwe(ACCT2, message);
  const linkRes = await walletVerify({
    request: jsonReq(
      'https://code-regalyon.pages.dev/api/auth/wallet/verify',
      { link: true, message, signature },
      { Cookie: `${cookieHeaderFromResponse(nonceRes)}; ${migCookie}` },
    ),
    env,
  } as never);
  assert.equal(linkRes.status, 200);

  const googleMethod = await db(env)
    .prepare("SELECT revoked_at FROM auth_methods WHERE type = 'google_legacy'")
    .first<{ revoked_at: string | null }>();
  assert.ok(googleMethod?.revoked_at);
  const pending = await db(env).prepare('SELECT google_migration_pending FROM users WHERE id = ?').bind(user.id).first<{ google_migration_pending: number }>();
  assert.equal(pending?.google_migration_pending, 0);
  const me2 = await sessionGet({ request: req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: migCookie } }), env } as never);
  const me2Body = (await me2.json()) as { session: { scope: string } };
  assert.equal(me2Body.session.scope, 'full');
});

test('getInvoice helper returns rows', async () => {
  const { env } = makeEnv();
  assert.equal(await getInvoice(env, 'missing'), null);
});

test('recovery: delayed apply, cancel wins, wallet link promotes session', async () => {
  const { onRequestPost: recoveryPost } = await import('../functions/api/auth/recovery');
  const state = newFetchState();
  installFetchStub(state);
  const { env } = makeEnv({ EMAIL_WEBHOOK_URL: 'https://hooks.example/notify' });
  const user = await createUser(env, { email: 'rec@example.com' });

  const unknownRes = await recoveryPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/recovery', { action: 'request', email: 'nobody@example.com', turnstileToken: 'turnstile-token-123' }),
    env,
  } as never);
  assert.equal(unknownRes.status, 202);

  const reqRes = await recoveryPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/recovery', { action: 'request', email: 'rec@example.com', turnstileToken: 'turnstile-token-123' }),
    env,
  } as never);
  assert.equal(reqRes.status, 202);
  const hooks = (state as unknown as { emailHooks: Array<{ cancelUrl: string; applyUrl: string; executeAt: string }> }).emailHooks;
  assert.equal(hooks.length, 1);
  const token = hooks[0]!.applyUrl.split('recovery-apply=')[1]!;
  assert.ok(token.length > 20);
  assert.ok(new Date(hooks[0]!.executeAt).getTime() > Date.now() + 47 * 3600 * 1000);

  const early = await recoveryPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/recovery', { action: 'apply', token }),
    env,
  } as never);
  const earlyBody = (await early.json()) as { pending?: boolean };
  assert.equal(earlyBody.pending, true);
  assert.equal(setCookieValue(early, '__Host-code_session'), '');

  await db(env).prepare("UPDATE recovery_requests SET execute_at = ? WHERE user_id = ?").bind(new Date(Date.now() - 1000).toISOString(), user.id).run();
  const applied = await recoveryPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/recovery', { action: 'apply', token }),
    env,
  } as never);
  assert.equal(applied.status, 200);
  const migCookie = cookieHeaderFromResponse(applied);
  const me = await sessionGet({ request: req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: migCookie } }), env } as never);
  const meBody = (await me.json()) as { session: { scope: string } };
  assert.equal(meBody.session.scope, 'migrate');

  const nonceRes = await walletNonce({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/nonce', { address: ACCT2.address, chainId: 1, turnstileToken: 'turnstile-token-123' }, { Cookie: migCookie }),
    env,
  } as never);
  const { message } = (await nonceRes.json()) as { message: string };
  const signature = await signSiwe(ACCT2, message);
  const linkRes = await walletVerify({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/wallet/verify', { link: true, message, signature }, { Cookie: `${cookieHeaderFromResponse(nonceRes)}; ${migCookie}` }),
    env,
  } as never);
  assert.equal(linkRes.status, 200);
  const me2 = await sessionGet({ request: req('https://code-regalyon.pages.dev/api/auth/session', { headers: { Cookie: migCookie } }), env } as never);
  const me2Body = (await me2.json()) as { session: { scope: string } };
  assert.equal(me2Body.session.scope, 'full');

  const req2 = await recoveryPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/recovery', { action: 'request', email: 'rec@example.com', turnstileToken: 'turnstile-token-123' }),
    env,
  } as never);
  assert.equal(req2.status, 202);
  const token2 = hooks[1]!.applyUrl.split('recovery-apply=')[1]!;
  const cancelled = await recoveryPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/recovery', { action: 'cancel', token: token2 }),
    env,
  } as never);
  assert.equal(cancelled.status, 200);
  const applyAfterCancel = await recoveryPost({
    request: jsonReq('https://code-regalyon.pages.dev/api/auth/recovery', { action: 'apply', token: token2 }),
    env,
  } as never);
  assert.equal(applyAfterCancel.status, 400);
});

test('github stepup: fresh oauth grants step-up only for linked account', async () => {
  const { env } = makeEnv();
  installFetchStub(newFetchState());
  const user = await createUser(env, { displayName: 'octocat' });
  await db(env)
    .prepare('INSERT INTO auth_methods (id, user_id, type, subject, display, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(uuid(), user.id, 'github', 'github:4242', 'octocat', nowIso())
    .run();
  const issued = await createSession(env, user.id, req('https://code-regalyon.pages.dev/login'), 'full');
  const cookie = `__Host-code_session=${issued.accessToken}`;
  async function stepupState(state: string): Promise<void> {
    await db(env)
      .prepare(
        `INSERT INTO oauth_states (id, provider, state_hash, nonce, code_verifier, user_id, ref_code, ip_hash, expires_at, created_at)
       VALUES (?, 'github', ?, 'n', 'verifier', ?, 'stepup', 'ip', ?, ?)`,
      )
      .bind(uuid(), await sha256Hex(state), user.id, new Date(Date.now() + 600_000).toISOString(), nowIso())
      .run();
  }
  await stepupState('stepup-state-1');
  const noSession = await githubCallback({
    request: req('https://code-regalyon.pages.dev/api/auth/github/callback?code=code123&state=stepup-state-1'),
    env,
  } as never);
  assert.ok((noSession.headers.get('location') ?? '').includes('error=auth_failed'));
  await stepupState('stepup-state-2');
  const okRes = await githubCallback({
    request: req('https://code-regalyon.pages.dev/api/auth/github/callback?code=code123&state=stepup-state-2', { headers: { Cookie: cookie } }),
    env,
  } as never);
  assert.equal(okRes.status, 302);
  assert.ok((okRes.headers.get('location') ?? '').includes('/account?stepup=ok'));
  const grant = await db(env)
    .prepare("SELECT method_type FROM stepup_grants WHERE user_id = ? AND consumed_at IS NULL")
    .bind(user.id)
    .first<{ method_type: string }>();
  assert.equal(grant?.method_type, 'github');
});
