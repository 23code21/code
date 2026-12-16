import {
  ApiError,
  assertOrigin,
  audit,
  completeGoogleMigration,
  consumeStepup,
  createSession,
  createUser,
  db,
  errorResponse,
  findMethodBySubject,
  getSession,
  hashIp,
  linkMethod,
  nowIso,
  ok,
  parseCookies,
  promoteMigrateSessions,
  rateLimitOrThrow,
  readJson,
  sessionCookieHeaders,
  sha256Hex,
  timingSafeEqual,
  withCookies,
  type Env,
} from '../../../lib/core';
import { buildSiweMessage, parseSiweMessage, verifySiweSignature } from '../../../lib/siwe';
import { rpcUrlsForChain, chainById, type ChainKey } from '../../../lib/crypto-payments';
import { SIWE_SESSION_COOKIE } from './nonce';

interface NonceRow {
  nonce: string;
  address: string;
  chain_id: number;
  domain: string;
  uri: string;
  session_key_hash: string;
  ip_hash: string;
  issued_at: string;
  expires_at: string;
  consumed_at: string | null;
  user_id: string | null;
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const body = await readJson(request);
    const message = body.message;
    const signature = body.signature;
    if (typeof message !== 'string' || typeof signature !== 'string' || message.length > 8192 || signature.length !== 132) {
      throw new ApiError(400, 'invalid_request');
    }
    const parsed = parseSiweMessage(message);
    if (!parsed) throw new ApiError(401, 'unauthorized');
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `siwe-verify:${ipHash}`, 20, 300);

    const d = db(env);
    const row = await d.prepare('SELECT * FROM siwe_nonces WHERE nonce = ?').bind(parsed.nonce).first<NonceRow>();
    if (!row || row.consumed_at || new Date(row.expires_at).getTime() <= Date.now()) {
      throw new ApiError(401, 'unauthorized');
    }
    const cookies = parseCookies(request);
    const sessionKey = cookies[SIWE_SESSION_COOKIE] ?? '';
    const sessionKeyHash = sessionKey ? await sha256Hex(sessionKey) : '';
    if (!sessionKey || !timingSafeEqual(sessionKeyHash, row.session_key_hash)) {
      throw new ApiError(401, 'unauthorized');
    }
    const expected = buildSiweMessage({
      domain: row.domain,
      address: parsed.address,
      uri: row.uri,
      chainId: row.chain_id,
      nonce: row.nonce,
      issuedAt: row.issued_at,
      expirationTime: row.expires_at,
    });
    if (!timingSafeEqual(expected, message)) throw new ApiError(401, 'unauthorized');
    const claimed = await d
      .prepare('UPDATE siwe_nonces SET consumed_at = ? WHERE nonce = ? AND consumed_at IS NULL')
      .bind(nowIso(), row.nonce)
      .run();
    if (!claimed.success || claimed.meta?.changes === 0) throw new ApiError(401, 'unauthorized');

    const chainKey = chainById(parsed.chainId) as ChainKey | null;
    const rpcUrl = chainKey ? rpcUrlsForChain(env, chainKey)[0] : undefined;
    const valid = await verifySiweSignature(parsed.address, message, signature, rpcUrl);
    if (!valid) {
      await audit(env, null, 'siwe_verify_failed', request, { chainId: parsed.chainId });
      throw new ApiError(401, 'unauthorized');
    }

    const addressLower = parsed.address.toLowerCase();
    const subject = `wallet:${addressLower}`;

    let linkingUserId: string | null = null;
    let linkingScope: string | null = null;
    try {
      const auth = await getSession(env, request, { allowMigrate: true });
      linkingUserId = auth.user.id;
      linkingScope = auth.session.scope;
    } catch {
      linkingUserId = null;
    }
    if (body.link === true) {
      if (!linkingUserId) throw new ApiError(401, 'unauthorized');
      if (linkingScope === 'full' && !(await consumeStepup(env, linkingUserId))) {
        throw new ApiError(403, 'stepup_required');
      }
      const method = await linkMethod(env, {
        userId: linkingUserId,
        type: 'wallet',
        subject,
        display: parsed.address,
      });
      const user = await d.prepare('SELECT google_migration_pending FROM users WHERE id = ?').bind(linkingUserId).first<{ google_migration_pending: number }>();
      if (user?.google_migration_pending) await completeGoogleMigration(env, linkingUserId, request);
      else await promoteMigrateSessions(env, linkingUserId);
      await audit(env, linkingUserId, 'wallet_linked', request, { chainId: parsed.chainId });
      return ok({ linked: true, methodId: method.id });
    }

    let userId: string;
    const existing = await findMethodBySubject(env, 'wallet', subject);
    if (existing && !existing.revoked_at) {
      userId = existing.user_id;
      await d.prepare('UPDATE auth_methods SET last_used_at = ? WHERE id = ?').bind(nowIso(), existing.id).run();
    } else {
      const user = await createUser(env, { refCode: typeof body.ref === 'string' ? body.ref : null });
      userId = user.id;
      await linkMethod(env, { userId, type: 'wallet', subject, display: parsed.address });
      await audit(env, userId, 'signup_wallet', request, { chainId: parsed.chainId });
    }
    const issued = await createSession(env, userId, request, 'full');
    await audit(env, userId, 'wallet_login', request, { chainId: parsed.chainId });
    return withCookies(
      ok({ authenticated: true, userId }),
      sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken),
    );
  } catch (e) {
    return errorResponse(e);
  }
};
