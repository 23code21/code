import { db, errorResponse, getSession, ok, type Env } from '../../lib/core';

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const auth = await getSession(env, request);
    const { results } = await db(env)
      .prepare(
        `SELECT id, event, meta_json, created_at FROM audit_log
         WHERE user_id = ? ORDER BY created_at DESC LIMIT 100`,
      )
      .bind(auth.user.id)
      .all<Record<string, unknown>>();
    return ok({
      events: results.map((r) => ({
        id: r.id,
        event: r.event,
        meta: typeof r.meta_json === 'string' ? safeParse(r.meta_json) : null,
        createdAt: r.created_at,
      })),
    });
  } catch (e) {
    return errorResponse(e);
  }
};

function safeParse(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}
