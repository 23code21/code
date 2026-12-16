import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { getAddress } from 'viem';
import {
  ApiError,
  assertOrigin,
  audit,
  b64urlDecodeToBytes,
  db,
  errorResponse,
  getSession,
  grantStepup,
  hashIp,
  isoAfter,
  nowIso,
  ok,
  randomToken,
  rateLimitOrThrow,
  readJson,
  requireRpConfig,
  sha256Hex,
  timingSafeEqual,
  uuid,
  verifyCsrfValue,
  type Env,
} from '../../lib/core';
import { buildSiweMessage, parseSiweMessage, verifySiweSignature, SIWE_CHAIN_IDS } from '../../lib/siwe';
import { chainById, rpcUrlsForChain, type ChainKey } from '../../lib/crypto-payments';

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const auth = await getSession(env, request, { allowMigrate: true });
    await verifyCsrfValue(request, auth.session);
    const body = await readJson(request);
    const d = db(env);
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `stepup:${ipHash}:${auth.user.id}`, 10, 300);

    if (body.action === 'passkey_options') {
      const { rpId } = requireRpConfig(env);
      const options = await generateAuthenticationOptions({ rpID: rpId, userVerification: 'required' });
      const challengeId = uuid();
      await d
        .prepare(
          `INSERT INTO webauthn_challenges (id, purpose, user_id, challenge, expires_at, created_at)
           VALUES (?, 'stepup', ?, ?, ?, ?)`,
        )
        .bind(challengeId, auth.user.id, options.challenge, isoAfter(5 * 60 * 1000), nowIso())
        .run();
      return ok({ challengeId, options });
    }

    if (body.action === 'passkey_verify') {
      const { rpId, origins } = requireRpConfig(env);
      const challengeId = body.challengeId;
      if (typeof challengeId !== 'string') throw new ApiError(400, 'invalid_request');
      const row = await d
        .prepare('SELECT * FROM webauthn_challenges WHERE id = ? AND purpose = ?')
        .bind(challengeId, 'stepup')
        .first<Record<string, unknown>>();
      await d.prepare('DELETE FROM webauthn_challenges WHERE id = ?').bind(challengeId).run();
      if (!row || String(row.user_id) !== auth.user.id || new Date(String(row.expires_at)).getTime() <= Date.now()) {
        throw new ApiError(400, 'invalid_request');
      }
      const credential = body.credential as { id?: unknown } | undefined;
      if (!credential || typeof credential.id !== 'string') throw new ApiError(400, 'invalid_request');
      const method = await d
        .prepare(
          `SELECT * FROM auth_methods WHERE type = 'passkey' AND credential_id = ? AND user_id = ? AND revoked_at IS NULL`,
        )
        .bind(credential.id, auth.user.id)
        .first<Record<string, unknown>>();
      if (!method || typeof method.public_key !== 'string') throw new ApiError(401, 'unauthorized');
      const verification = await verifyAuthenticationResponse({
        response: body.credential as never,
        expectedChallenge: String(row.challenge),
        expectedOrigin: origins,
        expectedRPID: rpId,
        credential: {
          id: credential.id,
          publicKey: b64urlDecodeToBytes(String(method.public_key)),
          counter: Number(method.counter ?? 0),
        },
        requireUserVerification: true,
      }).catch(() => null);
      if (!verification?.verified) throw new ApiError(401, 'unauthorized');
      const newCounter = verification.authenticationInfo.newCounter;
      if (newCounter !== 0 && newCounter <= Number(method.counter ?? 0)) {
        await audit(env, auth.user.id, 'stepup_clone_detected', request);
        throw new ApiError(401, 'unauthorized');
      }
      await d.prepare('UPDATE auth_methods SET counter = ?, last_used_at = ? WHERE id = ?').bind(newCounter, nowIso(), method.id).run();
      await grantStepup(env, auth.user.id, 'passkey');
      await d.prepare('UPDATE sessions SET stepped_up_at = ? WHERE id = ?').bind(nowIso(), auth.session.id).run();
      await audit(env, auth.user.id, 'stepup_passkey_ok', request);
      return ok({ steppedUp: true, expiresInSec: 300 });
    }

    if (body.action === 'wallet_nonce') {
      const rawAddress = body.address;
      if (typeof rawAddress !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(rawAddress)) throw new ApiError(400, 'invalid_request');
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
      const rpId = env.WEBAUTHN_RP_ID || new URL(request.url).host;
      const origin = new URL(request.url).origin;
      const uri = `${origin}/login`;
      const nonce = randomToken(24).replace(/[^A-Za-z0-9]/g, '').slice(0, 32);
      const now = new Date();
      const issuedAt = now.toISOString();
      const expirationTime = new Date(now.getTime() + 5 * 60 * 1000).toISOString();
      const sessionKeyHash = await sha256Hex(auth.session.id);
      await d
        .prepare(
          `INSERT INTO siwe_nonces (nonce, address, chain_id, domain, uri, session_key_hash, ip_hash, issued_at, expires_at, user_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(nonce, address.toLowerCase(), chainId, rpId, uri, sessionKeyHash, ipHash, issuedAt, expirationTime, auth.user.id)
        .run();
      const message = buildSiweMessage({ domain: rpId, address, uri, chainId, nonce, issuedAt, expirationTime });
      return ok({ message, nonce, expiresAt: expirationTime });
    }

    if (body.action === 'wallet_verify') {
      const message = body.message;
      const signature = body.signature;
      if (typeof message !== 'string' || typeof signature !== 'string' || signature.length !== 132) {
        throw new ApiError(400, 'invalid_request');
      }
      const parsed = parseSiweMessage(message);
      if (!parsed) throw new ApiError(401, 'unauthorized');
      const row = await d.prepare('SELECT * FROM siwe_nonces WHERE nonce = ?').bind(parsed.nonce).first<Record<string, unknown>>();
      if (!row || row.consumed_at || String(row.user_id) !== auth.user.id || new Date(String(row.expires_at)).getTime() <= Date.now()) {
        throw new ApiError(401, 'unauthorized');
      }
      const expected = buildSiweMessage({
        domain: String(row.domain),
        address: parsed.address,
        uri: String(row.uri),
        chainId: Number(row.chain_id),
        nonce: String(row.nonce),
        issuedAt: String(row.issued_at),
        expirationTime: String(row.expires_at),
      });
      if (!timingSafeEqual(expected, message)) throw new ApiError(401, 'unauthorized');
      const walletMethod = await d
        .prepare(`SELECT id FROM auth_methods WHERE type = 'wallet' AND subject = ? AND user_id = ? AND revoked_at IS NULL`)
        .bind(`wallet:${parsed.address.toLowerCase()}`, auth.user.id)
        .first();
      if (!walletMethod) throw new ApiError(401, 'unauthorized');
      const claimed = await d
        .prepare('UPDATE siwe_nonces SET consumed_at = ? WHERE nonce = ? AND consumed_at IS NULL')
        .bind(nowIso(), row.nonce)
        .run();
      if (!claimed.success || claimed.meta?.changes === 0) throw new ApiError(401, 'unauthorized');
      const chainKey = chainById(parsed.chainId) as ChainKey | null;
      const rpcUrl = chainKey ? rpcUrlsForChain(env, chainKey)[0] : undefined;
      if (!(await verifySiweSignature(parsed.address, message, signature, rpcUrl))) {
        throw new ApiError(401, 'unauthorized');
      }
      await grantStepup(env, auth.user.id, 'wallet');
      await d.prepare('UPDATE sessions SET stepped_up_at = ? WHERE id = ?').bind(nowIso(), auth.session.id).run();
      await audit(env, auth.user.id, 'stepup_wallet_ok', request);
      return ok({ steppedUp: true, expiresInSec: 300 });
    }

    throw new ApiError(400, 'invalid_request');
  } catch (e) {
    return errorResponse(e);
  }
};
