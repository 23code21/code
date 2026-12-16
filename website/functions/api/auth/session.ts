import {
  ApiError,
  assertOrigin,
  audit,
  clearSessionCookies,
  db,
  errorResponse,
  getSession,
  hashIp,
  listActiveMethods,
  ok,
  rateLimitOrThrow,
  readJson,
  revokeAllUserSessions,
  revokeFamily,
  rotateRefresh,
  sessionCookieHeaders,
  verifyCsrfValue,
  withCookies,
  type Env,
} from '../../lib/core';

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const auth = await getSession(env, request, { allowMigrate: true });
    const url = new URL(request.url);
    if (url.searchParams.get('list') === 'sessions') {
      const { results } = await db(env)
        .prepare(
          `SELECT id, created_at, last_used_at, access_expires_at, device_fp_hash, ip_hash, scope
           FROM sessions WHERE user_id = ? AND revoked_at IS NULL ORDER BY last_used_at DESC LIMIT 20`,
        )
        .bind(auth.user.id)
        .all<Record<string, unknown>>();
      return ok({
        sessions: results.map((s) => ({
          id: s.id,
          createdAt: s.created_at,
          lastUsedAt: s.last_used_at,
          expiresAt: s.access_expires_at,
          deviceFingerprint: typeof s.device_fp_hash === 'string' ? s.device_fp_hash.slice(0, 12) : null,
          current: s.id === auth.session.id,
        })),
      });
    }
    const methods = await listActiveMethods(env, auth.user.id);
    const sub = await db(env)
      .prepare('SELECT plan, status, period_end FROM subscriptions WHERE user_id = ?')
      .bind(auth.user.id)
      .first<Record<string, unknown>>();
    return ok({
      user: {
        id: auth.user.id,
        email: auth.user.email,
        displayName: auth.user.display_name,
        googleMigrationPending: auth.user.google_migration_pending === 1,
        createdAt: auth.user.created_at,
      },
      session: { id: auth.session.id, scope: auth.session.scope, expiresAt: auth.session.access_expires_at },
      methods: methods.map((m) => ({ id: m.id, type: m.type, display: m.display })),
      plan: sub ? { plan: sub.plan, status: sub.status, periodEnd: sub.period_end } : { plan: 'free', status: 'active', periodEnd: null },
    });
  } catch (e) {
    return errorResponse(e);
  }
};

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const body = await readJson(request);
    const action = body.action;
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `session:${ipHash}`, 60, 300);

    if (action === 'refresh') {
      const issued = await rotateRefresh(env, request);
      await audit(env, null, 'session_refreshed', request, { familyId: issued.familyId });
      return withCookies(ok({ refreshed: true }), sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken));
    }

    const auth = await getSession(env, request, { allowMigrate: true });
    await verifyCsrfValue(request, auth.session);

    if (action === 'logout') {
      await revokeFamily(env, auth.session.family_id);
      await audit(env, auth.user.id, 'logout', request);
      return withCookies(ok({ loggedOut: true }), clearSessionCookies());
    }
    if (action === 'sign_out_everywhere') {
      await revokeAllUserSessions(env, auth.user.id);
      await audit(env, auth.user.id, 'sign_out_everywhere', request);
      return withCookies(ok({ loggedOut: true, everywhere: true }), clearSessionCookies());
    }
    throw new ApiError(400, 'invalid_request');
  } catch (e) {
    return errorResponse(e);
  }
};

export const onRequestDelete: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const auth = await getSession(env, request, { allowMigrate: true });
    await verifyCsrfValue(request, auth.session);
    const url = new URL(request.url);
    const sessionId = url.searchParams.get('sessionId');
    if (!sessionId) throw new ApiError(400, 'invalid_request');
    const target = await db(env)
      .prepare('SELECT id, family_id FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL')
      .bind(sessionId, auth.user.id)
      .first<{ id: string; family_id: string }>();
    if (!target) throw new ApiError(404, 'not_found');
    await revokeFamily(env, target.family_id);
    await audit(env, auth.user.id, 'session_revoked', request, { sessionId });
    if (sessionId === auth.session.id) {
      return withCookies(ok({ revoked: true }), clearSessionCookies());
    }
    return ok({ revoked: true });
  } catch (e) {
    return errorResponse(e);
  }
};

