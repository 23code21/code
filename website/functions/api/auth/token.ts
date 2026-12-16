// Google sign-in (restored): exchanges a Google ID token for a session.
// Same backend contract as the original implementation — POST {id_token},
// verified against Google's tokeninfo endpoint (audience, expiry, verified
// email), answered with the HS256 user JWT ({token, user}) that /api/v1
// clients use as their virtual API key. On top of that (and so the web
// login/account pages work with the same account), it issues the standard
// D1 session cookies every other method issues, and links the Google
// identity as a first-class 'google' auth method on the shared users table.
//
// Legacy exception: a user seeded with a 'google_legacy' method and
// google_migration_pending=1 still gets the one-time migration flow —
// migrate-scoped session + migration JWT — until they link a new method.

import {
  ApiError,
  assertOrigin,
  audit,
  createSession,
  createUser,
  db,
  errorResponse,
  findMethodBySubject,
  hashIp,
  linkMethod,
  nowIso,
  rateLimitOrThrow,
  readJson,
  sessionCookieHeaders,
  withCookies,
  type Env,
} from '../../lib/core';

async function signHs256(payload: Record<string, unknown>, secret: string, ttlSeconds: number): Promise<string> {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = btoa(
    JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + ttlSeconds }),
  );
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${header}.${body}`));
  return `${header}.${body}.${btoa(String.fromCharCode(...new Uint8Array(signature)))}`;
}

export async function signMigrationJwt(userId: string, email: string | null, secret: string): Promise<string> {
  return signHs256({ sub: userId, email, scope: 'migration' }, secret, 3600);
}

function notConfigured(): Response {
  return Response.json(
    { error: { code: 'not_configured', message: 'Google sign-in is not configured.' } },
    { status: 503 },
  );
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    if (!env.GOOGLE_CLIENT_ID) return notConfigured();
    assertOrigin(request, env);
    const body = await readJson(request);
    const idToken = body.id_token;
    if (typeof idToken !== 'string' || !idToken || idToken.length > 8192) throw new ApiError(400, 'invalid_request');
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `google-signin:${ipHash}`, 20, 3600);

    const infoRes = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`).catch(() => null);
    if (!infoRes || !infoRes.ok) throw new ApiError(401, 'unauthorized');
    const claims = (await infoRes.json().catch(() => null)) as Record<string, unknown> | null;
    if (!claims || claims.aud !== env.GOOGLE_CLIENT_ID) throw new ApiError(401, 'unauthorized');
    if (!claims.exp || Number(claims.exp) < Math.floor(Date.now() / 1000)) throw new ApiError(401, 'unauthorized');
    if (claims.email_verified !== true && claims.email_verified !== 'true') throw new ApiError(401, 'unauthorized');
    if (typeof claims.sub !== 'string' || typeof claims.email !== 'string') throw new ApiError(401, 'unauthorized');

    const subject = `google:${claims.sub}`;
    const display = typeof claims.name === 'string' && claims.name ? claims.name : claims.email;
    const d = db(env);

    // Legacy migration: seeded google_legacy identity + pending flag.
    const legacy = await findMethodBySubject(env, 'google_legacy', subject);
    if (legacy && !legacy.revoked_at) {
      const legacyUser = await d
        .prepare('SELECT id, email, google_migration_pending, disabled_at FROM users WHERE id = ?')
        .bind(legacy.user_id)
        .first<{ id: string; email: string | null; google_migration_pending: number; disabled_at: string | null }>();
      if (legacyUser && !legacyUser.disabled_at && legacyUser.google_migration_pending === 1) {
        const issued = await createSession(env, legacyUser.id, request, 'migrate');
        const jwt = env.JWT_SECRET ? await signMigrationJwt(legacyUser.id, legacyUser.email ?? claims.email, env.JWT_SECRET) : '';
        await audit(env, legacyUser.id, 'google_migration_started', request);
        return withCookies(
          Response.json({ token: jwt, migration_required: true, user: { id: legacyUser.id, email: legacyUser.email ?? claims.email } }),
          sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken),
        );
      }
    }

    // Normal Google sign-in: find-or-create the account, link the method.
    let userId: string;
    const existing = await findMethodBySubject(env, 'google', subject);
    if (existing && !existing.revoked_at) {
      userId = existing.user_id;
      await d.prepare('UPDATE auth_methods SET last_used_at = ?, display = ? WHERE id = ?').bind(nowIso(), display, existing.id).run();
    } else if (legacy && !legacy.revoked_at) {
      userId = legacy.user_id;
      await linkMethod(env, { userId, type: 'google', subject, display });
    } else {
      // Google-verified email: reattach to an existing account with that
      // email instead of failing on the unique index. The email is proven
      // by Google (email_verified), so this is identity confirmation,
      // not merge-by-address guessing.
      const byEmail = await d
        .prepare('SELECT id FROM users WHERE email = ? AND disabled_at IS NULL')
        .bind(claims.email)
        .first<{ id: string }>();
      if (byEmail) {
        userId = byEmail.id;
        await linkMethod(env, { userId, type: 'google', subject, display });
      } else {
        const user = await createUser(env, { email: claims.email, displayName: display });
        userId = user.id;
        await linkMethod(env, { userId, type: 'google', subject, display });
        await audit(env, userId, 'signup_google', request, { ipHashPresent: !!ipHash });
      }
    }

    const userRow = await d
      .prepare('SELECT id, email, disabled_at FROM users WHERE id = ?')
      .bind(userId)
      .first<{ id: string; email: string | null; disabled_at: string | null }>();
    if (!userRow || userRow.disabled_at) throw new ApiError(401, 'unauthorized');

    const issued = await createSession(env, userId, request, 'full');
    await audit(env, userId, 'google_login', request);
    const sub = `google_${claims.sub}`;
    const responseBody: Record<string, unknown> = {
      user: { id: userId, sub, email: userRow.email ?? claims.email, name: display },
    };
    if (env.JWT_SECRET) {
      responseBody.token = await signHs256({ sub, email: claims.email, name: display }, env.JWT_SECRET, 7 * 24 * 3600);
    }
    return withCookies(
      Response.json(responseBody),
      sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken),
    );
  } catch (e) {
    return errorResponse(e);
  }
};
