import { verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import {
  ApiError,
  assertOrigin,
  audit,
  b64urlDecodeToBytes,
  b64urlEncode,
  completeGoogleMigration,
  createSession,
  createUser,
  db,
  errorResponse,
  hashIp,
  linkMethod,
  nowIso,
  ok,
  promoteMigrateSessions,
  rateLimitOrThrow,
  readJson,
  requireRpConfig,
  revokeAllUserSessions,
  sessionCookieHeaders,
  withCookies,
  type Env,
} from '../../../lib/core';

interface ChallengeRow {
  id: string;
  purpose: string;
  user_id: string | null;
  challenge: string;
  rp_user_id_json: string | null;
  expires_at: string;
}

async function takeChallenge(env: Env, challengeId: unknown): Promise<ChallengeRow> {
  if (typeof challengeId !== 'string' || challengeId.length < 8 || challengeId.length > 128) {
    throw new ApiError(400, 'invalid_request');
  }
  const d = db(env);
  const row = await d
    .prepare('SELECT id, purpose, user_id, challenge, rp_user_id_json, expires_at FROM webauthn_challenges WHERE id = ?')
    .bind(challengeId)
    .first<ChallengeRow>();
  if (row) await d.prepare('DELETE FROM webauthn_challenges WHERE id = ?').bind(challengeId).run();
  if (!row || new Date(row.expires_at).getTime() <= Date.now()) throw new ApiError(400, 'invalid_request');
  return row;
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const { rpId, origins } = requireRpConfig(env);
    const body = await readJson(request);
    const action = body.action;
    if (action !== 'login' && action !== 'register') throw new ApiError(400, 'invalid_request');
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `passkey-verify:${ipHash}`, 20, 300);
    const challenge = await takeChallenge(env, body.challengeId);
    const d = db(env);

    if (action === 'login') {
      if (challenge.purpose !== 'login') throw new ApiError(400, 'invalid_request');
      const credential = body.credential as { id?: unknown } | undefined;
      if (!credential || typeof credential.id !== 'string') throw new ApiError(400, 'invalid_request');
      const method = await d
        .prepare('SELECT * FROM auth_methods WHERE type = ? AND credential_id = ? AND revoked_at IS NULL')
        .bind('passkey', credential.id)
        .first<Record<string, unknown>>();
      if (!method || typeof method.public_key !== 'string') throw new ApiError(401, 'unauthorized');
      const verification = await verifyAuthenticationResponse({
        response: body.credential as never,
        expectedChallenge: challenge.challenge,
        expectedOrigin: origins,
        expectedRPID: rpId,
        credential: {
          id: credential.id,
          publicKey: b64urlDecodeToBytes(String(method.public_key)),
          counter: Number(method.counter ?? 0),
        },
        requireUserVerification: true,
      }).catch(() => null);
      if (!verification || !verification.verified) {
        await audit(env, String(method.user_id), 'passkey_login_failed', request);
        throw new ApiError(401, 'unauthorized');
      }
      const newCounter = verification.authenticationInfo.newCounter;
      if (newCounter !== 0 && newCounter <= Number(method.counter ?? 0)) {
        await d
          .prepare('UPDATE auth_methods SET revoked_at = ? WHERE id = ?')
          .bind(nowIso(), method.id)
          .run();
        await revokeAllUserSessions(env, String(method.user_id));
        await audit(env, String(method.user_id), 'passkey_clone_detected', request);
        throw new ApiError(401, 'unauthorized');
      }
      await d
        .prepare('UPDATE auth_methods SET counter = ?, last_used_at = ? WHERE id = ?')
        .bind(newCounter, nowIso(), method.id)
        .run();
      const userId = String(method.user_id);
      const issued = await createSession(env, userId, request, 'full');
      await audit(env, userId, 'passkey_login', request);
      return withCookies(ok({ authenticated: true }), sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken));
    }

    if (challenge.purpose !== 'register' && challenge.purpose !== 'link') throw new ApiError(400, 'invalid_request');
    const verification = await verifyRegistrationResponse({
      response: body.credential as never,
      expectedChallenge: challenge.challenge,
      expectedOrigin: origins,
      expectedRPID: rpId,
      requireUserVerification: true,
    }).catch(() => null);
    if (!verification || !verification.verified || !verification.registrationInfo) {
      await audit(env, challenge.user_id, 'passkey_register_failed', request);
      throw new ApiError(400, 'invalid_request');
    }
    const info = verification.registrationInfo;
    const credentialId = info.credential.id;
    const publicKey = b64urlEncode(info.credential.publicKey);
    const deviceName = typeof body.deviceName === 'string' ? body.deviceName.slice(0, 80) : null;

    if (challenge.purpose === 'link' && challenge.user_id) {
      const method = await linkMethod(env, {
        userId: challenge.user_id,
        type: 'passkey',
        subject: credentialId,
        credentialId,
        publicKey,
        display: deviceName ?? 'Passkey',
      });
      await d.prepare('UPDATE auth_methods SET counter = ? WHERE id = ?').bind(info.credential.counter, method.id).run();
      const user = await d.prepare('SELECT google_migration_pending FROM users WHERE id = ?').bind(challenge.user_id).first<{ google_migration_pending: number }>();
      if (user?.google_migration_pending) await completeGoogleMigration(env, challenge.user_id, request);
      else await promoteMigrateSessions(env, challenge.user_id);
      await audit(env, challenge.user_id, 'passkey_linked', request);
      return ok({ linked: true, methodId: method.id });
    }

    const rpMeta = challenge.rp_user_id_json ? (JSON.parse(challenge.rp_user_id_json) as { ref?: string | null }) : {};
    const user = await createUser(env, { refCode: rpMeta.ref ?? null });
    const method = await linkMethod(env, {
      userId: user.id,
      type: 'passkey',
      subject: credentialId,
      credentialId,
      publicKey,
      display: deviceName ?? 'Passkey',
    });
    await d.prepare('UPDATE auth_methods SET counter = ? WHERE id = ?').bind(info.credential.counter, method.id).run();
    const issued = await createSession(env, user.id, request, 'full');
    await audit(env, user.id, 'signup_passkey', request);
    return withCookies(
      ok({ authenticated: true, userId: user.id }),
      sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken),
    );
  } catch (e) {
    return errorResponse(e);
  }
};
