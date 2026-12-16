import {
  ApiError,
  assertOrigin,
  audit,
  consumeStepup,
  db,
  errorResponse,
  getSession,
  listActiveMethods,
  nowIso,
  ok,
  readJson,
  verifyCsrfValue,
  type Env,
} from '../../lib/core';

function maskMethod(m: { type: string; display: string | null; subject: string }) {
  if (m.type === 'wallet') return { label: m.display ?? m.subject.replace('wallet:', '') };
  if (m.type === 'github') return { label: m.display ?? 'GitHub' };
  if (m.type === 'passkey') return { label: m.display ?? 'Passkey' };
  return { label: 'Google (legacy)' };
}

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  try {
    const auth = await getSession(env, request, { allowMigrate: true });
    const methods = await listActiveMethods(env, auth.user.id);
    return ok({
      methods: methods.map((m) => ({
        id: m.id,
        type: m.type,
        label: maskMethod(m).label,
        createdAt: m.created_at,
        lastUsedAt: m.last_used_at,
      })),
      methodCount: methods.length,
      warning: methods.length < 2 ? 'Link a second sign-in method. Losing your only passkey or wallet means losing access.' : null,
    });
  } catch (e) {
    return errorResponse(e);
  }
};

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  try {
    assertOrigin(request, env);
    const auth = await getSession(env, request);
    await verifyCsrfValue(request, auth.session);
    const body = await readJson(request);
    if (body.action !== 'unlink') throw new ApiError(400, 'invalid_request');
    const methodId = body.methodId;
    if (typeof methodId !== 'string' || !methodId) throw new ApiError(400, 'invalid_request');
    if (!(await consumeStepup(env, auth.user.id))) throw new ApiError(403, 'stepup_required');
    const methods = await listActiveMethods(env, auth.user.id);
    const target = methods.find((m) => m.id === methodId);
    if (!target) throw new ApiError(404, 'not_found');
    if (methods.length <= 2) throw new ApiError(409, 'method_minimum');
    await db(env)
      .prepare('UPDATE auth_methods SET revoked_at = ? WHERE id = ? AND user_id = ?')
      .bind(nowIso(), methodId, auth.user.id)
      .run();
    await audit(env, auth.user.id, 'method_unlinked', request, { methodType: target.type });
    return ok({ unlinked: true, methodCount: methods.length - 1 });
  } catch (e) {
    return errorResponse(e);
  }
};
