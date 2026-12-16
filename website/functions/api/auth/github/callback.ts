import {
  audit,
  completeGoogleMigration,
  createSession,
  createUser,
  db,
  findMethodBySubject,
  getSession,
  grantStepup,
  hashIp,
  linkMethod,
  nowIso,
  promoteMigrateSessions,
  sessionCookieHeaders,
  sha256Hex,
  type Env,
} from '../../../lib/core';

function fail(request: Request): Response {
  const url = new URL('/login?error=auth_failed', request.url);
  return Response.redirect(url.toString(), 302);
}

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  const incoming = new URL(request.url);
  const code = incoming.searchParams.get('code');
  const state = incoming.searchParams.get('state');
  if (!code || !state || !env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET || !env.DB) return fail(request);
  const d = db(env);
  const ipHash = await hashIp(env, request);
  const stateRow = await d
    .prepare('SELECT * FROM oauth_states WHERE provider = ? AND state_hash = ?')
    .bind('github', await sha256Hex(state))
    .first<Record<string, unknown>>();
  if (!stateRow || stateRow.consumed_at || new Date(String(stateRow.expires_at)).getTime() <= Date.now()) {
    return fail(request);
  }
  await d.prepare('UPDATE oauth_states SET consumed_at = ? WHERE id = ?').bind(nowIso(), stateRow.id).run();

  const origin = incoming.origin;
  const redirectUri = `${origin}/api/auth/github/callback`;
  const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: redirectUri,
      code_verifier: String(stateRow.code_verifier),
    }),
  }).catch(() => null);
  if (!tokenRes || !tokenRes.ok) return fail(request);
  const tokens = (await tokenRes.json().catch(() => null)) as { access_token?: string } | null;
  if (!tokens?.access_token) return fail(request);

  const userRes = await fetch('https://api.github.com/user', {
    headers: {
      Authorization: `Bearer ${tokens.access_token}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'code-auth',
      'X-GitHub-Api-Version': '2022-11-28',
    },
  }).catch(() => null);
  if (!userRes || !userRes.ok) return fail(request);
  const gh = (await userRes.json().catch(() => null)) as { id?: number; login?: string } | null;
  if (!gh || typeof gh.id !== 'number' || !gh.id || typeof gh.login !== 'string') return fail(request);

  const subject = `github:${gh.id}`;
  const successUrl = new URL(env.AUTH_SUCCESS_REDIRECT || '/dashboard', incoming.origin);
  const cookies: string[] = [];

  if (stateRow.user_id) {
    const userId = String(stateRow.user_id);
    if (stateRow.ref_code === 'stepup') {
      try {
        const auth = await getSession(env, request, { allowMigrate: true });
        if (auth.user.id !== userId) return fail(request);
      } catch {
        return fail(request);
      }
      const existing = await findMethodBySubject(env, 'github', subject);
      if (!existing || existing.revoked_at || existing.user_id !== userId) return fail(request);
      await grantStepup(env, userId, 'github');
      await audit(env, userId, 'stepup_github_ok', request);
      return Response.redirect(new URL('/account?stepup=ok', incoming.origin).toString(), 302);
    }
    try {
      await linkMethod(env, { userId, type: 'github', subject, display: gh.login });
    } catch {
      return fail(request);
    }
    const user = await d.prepare('SELECT google_migration_pending FROM users WHERE id = ?').bind(userId).first<{ google_migration_pending: number }>();
    if (user?.google_migration_pending) await completeGoogleMigration(env, userId, request);
    else await promoteMigrateSessions(env, userId);
    await audit(env, userId, 'github_linked', request);
    return Response.redirect(successUrl.toString(), 302);
  }

  let userId: string;
  const existing = await findMethodBySubject(env, 'github', subject);
  if (existing && !existing.revoked_at) {
    userId = existing.user_id;
    await d.prepare('UPDATE auth_methods SET last_used_at = ?, display = ? WHERE id = ?').bind(nowIso(), gh.login, existing.id).run();
  } else {
    const user = await createUser(env, { displayName: gh.login, refCode: stateRow.ref_code ?? null });
    userId = user.id;
    await linkMethod(env, { userId, type: 'github', subject, display: gh.login });
    await audit(env, userId, 'signup_github', request, { ipHashPresent: !!ipHash });
  }
  const issued = await createSession(env, userId, request, 'full');
  cookies.push(...sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken));
  await audit(env, userId, 'github_login', request);
  const res = new Response(null, { status: 302, headers: { Location: successUrl.toString() } });
  for (const c of cookies) res.headers.append('Set-Cookie', c);
  return res;
};
