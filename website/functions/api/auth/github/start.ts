import {
  ApiError,
  assertOrigin,
  audit,
  consumeStepup,
  db,
  errorResponse,
  getSession,
  hashIp,
  isoAfter,
  nowIso,
  ok,
  randomToken,
  rateLimitOrThrow,
  readJson,
  sha256Hex,
  uuid,
  verifyTurnstile,
  type Env,
} from '../../../lib/core';

function b64url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    if (!env.GITHUB_CLIENT_ID) throw new ApiError(503, 'not_configured');
    const body = await readJson(request);
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `github-start:${ipHash}`, 10, 300);
    await verifyTurnstile(env, request, body.turnstileToken);

    const link = body.link === true;
    const stepup = body.stepup === true;
    if (link && stepup) throw new ApiError(400, 'invalid_request');
    let userId: string | null = null;
    let refCode: string | null = null;
    if (stepup) {
      const auth = await getSession(env, request, { allowMigrate: true });
      userId = auth.user.id;
      refCode = 'stepup';
    } else if (link) {
      const auth = await getSession(env, request, { allowMigrate: true });
      if (auth.session.scope === 'full' && !(await consumeStepup(env, auth.user.id))) {
        throw new ApiError(403, 'stepup_required');
      }
      userId = auth.user.id;
    }

    const state = randomToken(32);
    const nonce = randomToken(16);
    const verifierBytes = crypto.getRandomValues(new Uint8Array(48));
    const codeVerifier = b64url(verifierBytes);
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(codeVerifier));
    const codeChallenge = b64url(new Uint8Array(digest));
    const origin = new URL(request.url).origin;
    const redirectUri = `${origin}/api/auth/github/callback`;
    await db(env)
      .prepare(
        `INSERT INTO oauth_states (id, provider, state_hash, nonce, code_verifier, user_id, ref_code, ip_hash, expires_at, created_at)
         VALUES (?, 'github', ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        uuid(), await sha256Hex(state), nonce, codeVerifier, userId,
        refCode ?? (typeof body.ref === 'string' ? body.ref.slice(0, 32) : null),
        ipHash, isoAfter(10 * 60 * 1000), nowIso(),
      )
      .run();
    const url = new URL('https://github.com/login/oauth/authorize');
    url.searchParams.set('client_id', env.GITHUB_CLIENT_ID);
    url.searchParams.set('redirect_uri', redirectUri);
    url.searchParams.set('scope', 'read:user');
    url.searchParams.set('state', state);
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('code_challenge', codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
    await audit(env, userId, 'github_oauth_start', request, { link });
    return ok({ url: url.toString() });
  } catch (e) {
    return errorResponse(e);
  }
};
