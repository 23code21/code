import { generateAuthenticationOptions, generateRegistrationOptions } from '@simplewebauthn/server';
import {
  ApiError,
  assertOrigin,
  audit,
  b64urlEncode,
  consumeStepup,
  db,
  errorResponse,
  getSession,
  hashIp,
  nowIso,
  ok,
  pruneExpiredChallenges,
  rateLimitOrThrow,
  readJson,
  requireRpConfig,
  uuid,
  verifyTurnstile,
  type Env,
} from '../../../lib/core';

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const { rpId, rpName, origins } = requireRpConfig(env);
    if (origins.length === 0) throw new ApiError(503, 'not_configured');
    const body = await readJson(request);
    const action = body.action;
    if (action !== 'login' && action !== 'register') throw new ApiError(400, 'invalid_request');
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `passkey-options:${ipHash}`, 20, 300);
    await verifyTurnstile(env, request, body.turnstileToken);

    const d = db(env);
    await pruneExpiredChallenges(env);
    const challengeId = uuid();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();

    if (action === 'login') {
      const options = await generateAuthenticationOptions({ rpID: rpId, userVerification: 'required' });
      await d
        .prepare(
          `INSERT INTO webauthn_challenges (id, purpose, challenge, expires_at, created_at)
           VALUES (?, 'login', ?, ?, ?)`,
        )
        .bind(challengeId, options.challenge, expiresAt, nowIso())
        .run();
      return ok({ challengeId, options });
    }

    let userId: string | null = null;
    let userHandle: Uint8Array;
    let userName = 'code user';
    let purpose: 'register' | 'link' = 'register';
    const cookies = request.headers.get('Cookie') ?? '';
    if (cookies.includes('__Host-code_session')) {
      const auth = await getSession(env, request, { allowMigrate: true });
      if (auth.session.scope === 'full') {
        if (!(await consumeStepup(env, auth.user.id))) throw new ApiError(403, 'stepup_required');
      }
      userId = auth.user.id;
      purpose = 'link';
      userHandle = new TextEncoder().encode(auth.user.id);
      userName = auth.user.email ?? auth.user.id;
    } else {
      userHandle = crypto.getRandomValues(new Uint8Array(16));
    }
    const rpUserIdJson = JSON.stringify({
      id: b64urlEncode(userHandle),
      name: userName,
      ref: typeof body.ref === 'string' ? body.ref.slice(0, 32) : null,
    });
    const options = await generateRegistrationOptions({
      rpID: rpId,
      rpName,
      userID: userHandle,
      userName,
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'required', requireResidentKey: true },
      supportedAlgorithmIDs: [-7, -257],
    });
    await d
      .prepare(
        `INSERT INTO webauthn_challenges (id, purpose, user_id, challenge, user_handle, rp_user_id_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        challengeId, purpose, userId, options.challenge,
        b64urlEncode(userHandle), rpUserIdJson, expiresAt, nowIso(),
      )
      .run();
    await audit(env, userId, 'passkey_register_options', request);
    return ok({ challengeId, options });
  } catch (e) {
    return errorResponse(e);
  }
};
