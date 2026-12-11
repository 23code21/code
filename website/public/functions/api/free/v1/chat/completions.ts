// DeepSeek Free proxy: forwards OpenAI-compatible chat-completion
// requests to the DeepSeek cloud API with the server-side key. The
// desktop app's free tier points here instead of a local model, so
// "DeepSeek Free" is the real cloud model — fast and tools-capable —
// behind the same 50-requests/day allowance the client enforces.
// The model id and the output cap are forced server-side so a leaked
// app key cannot be turned into premium-model spend.

type Env = {
  DEEPSEEK_API_KEY?: string;
  FREE_APP_KEY?: string;
  FREE_MODEL?: string;
  FREE_KV?: {
    get(key: string): Promise<string | null>;
    put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
  };
};

const UPSTREAM = 'https://api.deepseek.com/chat/completions';
const MAX_OUTPUT_TOKENS = 8192;
const GLOBAL_DAILY_CAP = 5000;

function appKeyOk(request: Request, env: Env): boolean {
  if (!env.FREE_APP_KEY) return false;
  const bearer = request.headers.get('Authorization')?.replace(/^Bearer\s+/i, '');
  return bearer === env.FREE_APP_KEY || request.headers.get('x-code-free-key') === env.FREE_APP_KEY;
}

function berlinDateKey(d = new Date()): string {
  // Europe/Berlin calendar date, matching the client-side free tier.
  return d.toLocaleDateString('en-CA', { timeZone: 'Europe/Berlin' });
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  if (!appKeyOk(request, env)) {
    return Response.json({ error: { message: 'unauthorized' } }, { status: 401 });
  }
  if (!env.DEEPSEEK_API_KEY) {
    return Response.json({ error: { message: 'free upstream not configured' } }, { status: 503 });
  }
  // Global wallet guardrail (only when KV is bound): caps total daily
  // upstream spend if the app key ever leaks. Per-device fairness is
  // enforced by the client's own 50/day ledger.
  if (env.FREE_KV) {
    const key = `free-global-${berlinDateKey()}`;
    const used = parseInt((await env.FREE_KV.get(key)) || '0', 10);
    if (used >= GLOBAL_DAILY_CAP) {
      return Response.json({ error: { message: 'free allowance exhausted for today' } }, { status: 429 });
    }
    await env.FREE_KV.put(key, String(used + 1), { expirationTtl: 60 * 60 * 36 });
  }
  let body: any;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: { message: 'invalid JSON body' } }, { status: 400 });
  }
  body.model = env.FREE_MODEL || 'deepseek-v4-flash-1017';
  if (typeof body.max_tokens === 'number' && body.max_tokens > MAX_OUTPUT_TOKENS) {
    body.max_tokens = MAX_OUTPUT_TOKENS;
  }
  const upstream = await fetch(UPSTREAM, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${env.DEEPSEEK_API_KEY}`,
    },
    body: JSON.stringify(body),
  });
  const headers = new Headers();
  const ct = upstream.headers.get('content-type');
  if (ct) headers.set('content-type', ct);
  return new Response(upstream.body, { status: upstream.status, headers });
};
