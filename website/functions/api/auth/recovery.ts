import {
  ApiError,
  assertOrigin,
  audit,
  createSession,
  db,
  errorResponse,
  hashIp,
  isoAfter,
  nowIso,
  ok,
  randomToken,
  rateLimitOrThrow,
  readJson,
  sessionCookieHeaders,
  sha256Hex,
  timingSafeEqual,
  uuid,
  verifyTurnstile,
  withCookies,
  type Env,
} from '../../lib/core';

const ACCEPTED = { accepted: true };

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const body = await readJson(request);
    const action = body.action;
    const ipHash = await hashIp(env, request);
    await rateLimitOrThrow(env, `recovery:${ipHash}`, 20, 3600);
    const d = db(env);

    if (action === 'request') {
      await verifyTurnstile(env, request, body.turnstileToken);
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase().slice(0, 254) : '';
      if (!email.includes('@')) return ok(ACCEPTED, 202);
      const user = await d.prepare('SELECT id FROM users WHERE email = ? AND disabled_at IS NULL').bind(email).first<{ id: string }>();
      if (!user) {
        await audit(env, null, 'recovery_requested_unknown', request);
        return ok(ACCEPTED, 202);
      }
      const token = randomToken(32);
      const executeAt = isoAfter(48 * 3600 * 1000);
      const id = uuid();
      await d
        .prepare(
          `INSERT INTO recovery_requests (id, user_id, status, token_hash, execute_at, created_at)
           VALUES (?, ?, 'pending', ?, ?, ?)`,
        )
        .bind(id, user.id, await sha256Hex(token), executeAt, nowIso())
        .run();
      await d.prepare('UPDATE users SET recovery_hold_until = ? WHERE id = ?').bind(executeAt, user.id).run();
      await audit(env, user.id, 'recovery_requested', request, { executeAt });
      if (env.EMAIL_WEBHOOK_URL) {
        const origin = new URL(request.url).origin;
        await fetch(env.EMAIL_WEBHOOK_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            kind: 'recovery_requested',
            email,
            executeAt,
            cancelUrl: `${origin}/login#recovery-cancel=${token}`,
            applyUrl: `${origin}/login#recovery-apply=${token}`,
          }),
        }).catch(() => undefined);
      }
      return ok(ACCEPTED, 202);
    }

    if (action === 'cancel' || action === 'apply') {
      const token = body.token;
      if (typeof token !== 'string' || token.length < 20 || token.length > 256) throw new ApiError(400, 'invalid_request');
      const tokenHash = await sha256Hex(token);
      const row = await d
        .prepare('SELECT * FROM recovery_requests WHERE token_hash = ?')
        .bind(tokenHash)
        .first<Record<string, unknown>>();
      if (!row || !timingSafeEqual(String(row.token_hash), tokenHash) || row.status !== 'pending') {
        throw new ApiError(400, 'invalid_request');
      }
      if (action === 'cancel') {
        await d
          .prepare("UPDATE recovery_requests SET status = 'cancelled', decided_at = ? WHERE id = ?")
          .bind(nowIso(), row.id)
          .run();
        await audit(env, String(row.user_id), 'recovery_cancelled', request);
        return ok({ cancelled: true });
      }
      if (new Date(String(row.execute_at)).getTime() > Date.now()) {
        return ok({ pending: true, executeAt: row.execute_at });
      }
      await d
        .prepare("UPDATE recovery_requests SET status = 'applied', decided_at = ? WHERE id = ? AND status = 'pending'")
        .bind(nowIso(), row.id)
        .run();
      const issued = await createSession(env, String(row.user_id), request, 'migrate');
      await audit(env, String(row.user_id), 'recovery_applied', request);
      return withCookies(
        ok({ applied: true, recovered: true }),
        sessionCookieHeaders(issued.accessToken, issued.refreshToken, issued.csrfToken),
      );
    }

    throw new ApiError(400, 'invalid_request');
  } catch (e) {
    return errorResponse(e);
  }
};
