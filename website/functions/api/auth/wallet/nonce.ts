import { getAddress } from 'viem';
import {
  ApiError,
  assertOrigin,
  audit,
  db,
  errorResponse,
  hashIp,
  ok,
  randomToken,
  rateLimitOrThrow,
  readJson,
  sha256Hex,
  verifyTurnstile,
  type Env,
} from '../../../lib/core';
import { buildSiweMessage, SIWE_CHAIN_IDS } from '../../../lib/siwe';

export const SIWE_SESSION_COOKIE = '__Host-code_siwe_sess';

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const rpId = env.WEBAUTHN_RP_ID || new URL(request.url).host;
    const body = await readJson(request);
    const rawAddress = body.address;
    if (typeof rawAddress !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(rawAddress)) {
      throw new ApiError(400, 'invalid_request');
    }
    let address: string;
    try {
      address = getAddress(rawAddress);
    } catch {
      throw new ApiError(400, 'invalid_request');
    }
    const chainId = body.chainId;
    if (typeof chainId !== 'number' || !(SIWE_CHAIN_IDS as readonly number[]).includes(chainId)) {
      throw new ApiError(400, 'invalid_request');
    }
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `siwe-nonce:${ipHash}`, 10, 300);
    await rateLimitOrThrow(env, `siwe-nonce-addr:${address.toLowerCase()}`, 10, 300);
    await verifyTurnstile(env, request, body.turnstileToken);

    const nonce = randomToken(24).replace(/[^A-Za-z0-9]/g, '').slice(0, 32);
    const sessionKey = randomToken(32);
    const now = new Date();
    const issuedAt = now.toISOString();
    const expirationTime = new Date(now.getTime() + 5 * 60 * 1000).toISOString();
    const origin = new URL(request.url).origin;
    const uri = `${origin}/login`;
    const message = buildSiweMessage({ domain: rpId, address, uri, chainId, nonce, issuedAt, expirationTime });
    await db(env)
      .prepare(
        `INSERT INTO siwe_nonces (nonce, address, chain_id, domain, uri, session_key_hash, ip_hash, issued_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(nonce, address.toLowerCase(), chainId, rpId, uri, await sha256Hex(sessionKey), ipHash, issuedAt, expirationTime)
      .run();
    await audit(env, null, 'siwe_nonce_issued', request, { chainId });
    const res = ok({ message, nonce, expiresAt: expirationTime });
    res.headers.append(
      'Set-Cookie',
      `${SIWE_SESSION_COOKIE}=${encodeURIComponent(sessionKey)}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300`,
    );
    return res;
  } catch (e) {
    return errorResponse(e);
  }
};

export function siweCookieHeader(sessionKey: string): string {
  return `${SIWE_SESSION_COOKIE}=${encodeURIComponent(sessionKey)}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300`;
}

