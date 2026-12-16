import {
  ApiError,
  assertOrigin,
  audit,
  createSession,
  db,
  errorResponse,
  findMethodBySubject,
  hashIp,
  rateLimitOrThrow,
  readJson,
  sessionCookieHeaders,
  withCookies,
  type Env,
} from '../../lib/core';

export async function signMigrationJwt(userId: string, email: string | null, secret: string): Promise<string> {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(
    JSON.stringify({
      sub: userId,
      email,
      scope: 'migration',
      exp: Math.floor(Date.now() / 1000) + 3600,
    }),
  );
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${header}.${body}`));
  return `${header}.${body}.${btoa(String.fromCharCode(...new Uint8Array(signature)))}`;
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  const closed = () =>
    Response.json({ error: { code: 'gone', message: 'Google sign-in is closed.' } }, { status: 410 });
  try {
    if (env.GOOGLE_MIGRATION_ENABLED !== 'true' || !env.GOOGLE_CLIENT_ID || !env.JWT_SECRET) return closed();
    assertOrigin(request, env);
    const body = await readJson(request);
    const idToken = body.id_token;
    if (typeof idToken !== 'string' || !idToken || idToken.length > 8192) throw new ApiError(400, 'invalid_request');
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `google-migrate:${ipHash}`, 10, 3600);

    const infoRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`).catch(() => null);
    if (!infoRes || !infoRes.ok) throw new ApiError(401, 'unauthorized');
    const claims = (await infoRes.json().catch(() => null)) as Record<string, unknown> | null;
    if (!claims || claims.aud !== env.GOOGLE_CLIENT_ID) throw new ApiError(401, 'unauthorized');
    if (!claims.exp || Number(claims.exp) < Math.floor(Date.now() / 1000)) throw new ApiError(401, 'unauthorized');
    if (claims.email_verified !== true && claims.email_verified !== 'true') throw new ApiError(401, 'unauthorized');
    if (typeof claims.sub !== 'string' || typeof claims.email !== 'string') throw new ApiError(401, 'unauthorized');

    const method = await findMethodBySubject(env, 'google_legacy', `google:${claims.sub}`);
    if (!method || method.revoked_at) return closed();
    const user = await db(env)
      .prepare('SELECT id, email, google_migration_pending, disabled_at FROM users WHERE id = ?')
      .bind(method.user_id)
      .first<{ id: string; email: string | null; google_migration_pending: number; disabled_at: string | null }>();
    if (!user || user.disabled_at || user.google_migration_pending !== 1) return closed();

    const issued = await createSession(env, user.id, request, 'migrate');
    const jwt = await signMigrationJwt(user.id, user.email ?? claims.email, env.JWT_SECRET);
    await audit(env, user.id, 'google_migration_started', request);
    return withCookies(
      Response.json({ token: jwt, migration_required: true, user: { id: user.id, email: user.email ?? claims.email } }),
      sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken),
    );
  } catch (e) {
    if (e instanceof ApiError && e.status === 410) return closed();
    return errorResponse(e);
  }
};
