// DeepSeek Free proxy health: ok only when the app key matches AND
// the server-side DeepSeek key has spendable balance. The desktop
// probes this once per session; until the key is funded, the free
// tier stays on the local Ollama fallback instead of failing every
// run with 402.

type Env = {
  DEEPSEEK_API_KEY?: string;
  FREE_APP_KEY?: string;
};

function appKeyOk(request: Request, env: Env): boolean {
  if (!env.FREE_APP_KEY) return false;
  const bearer = request.headers.get('Authorization')?.replace(/^Bearer\s+/i, '');
  return bearer === env.FREE_APP_KEY || request.headers.get('x-code-free-key') === env.FREE_APP_KEY;
}

export const onRequestGet: PagesFunction<Env> = async ({ request, env }) => {
  if (!appKeyOk(request, env)) {
    return Response.json({ ok: false, error: 'unauthorized' }, { status: 401 });
  }
  if (!env.DEEPSEEK_API_KEY) {
    return Response.json({ ok: false, error: 'upstream not configured' }, { status: 503 });
  }
  try {
    const res = await fetch('https://api.deepseek.com/user/balance', {
      headers: { Authorization: `Bearer ${env.DEEPSEEK_API_KEY}` },
    });
    if (!res.ok) {
      return Response.json({ ok: false, error: 'upstream unavailable' }, { status: 503 });
    }
    const data: any = await res.json();
    const ok = data?.is_available === true;
    return Response.json({ ok }, { status: ok ? 200 : 503 });
  } catch {
    return Response.json({ ok: false, error: 'upstream unavailable' }, { status: 503 });
  }
};
