// Per-user paid chat proxy. The desktop app signs in with Google, the
// backend issues a JWT (see functions/api/index.ts), and paid models
// are called through this endpoint with that JWT as the bearer key —
// the desktop's openai_compat transport already speaks this shape
// (set CODE_DEEPSEEK_BASE_URL to <origin>/api/v1 and the user JWT as
// CODE_DEEPSEEK_KEY). The real provider key never leaves the server.
//
// Billing: every request is checked against the user's credit balance
// in KV, metered from the upstream usage payload, and settled at
// provider cost x (1 + PROXY_MARKUP_BPS/10000). A ledger event is kept
// per settled request. Denied requests (401/402/400) are free.

type KV = {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
};

type Env = {
  JWT_SECRET?: string;
  DEEPSEEK_API_KEY?: string;
  PROXY_MARKUP_BPS?: string;
  FREE_KV?: KV;
};

const UPSTREAM = 'https://api.deepseek.com/chat/completions';
const MAX_OUTPUT_TOKENS = 8192;

// Micros per 1M tokens, mirroring the desktop model catalog.
const PRICES: Record<string, { in: number; out: number }> = {
  'deepseek-v4-flash-1017': { in: 70000, out: 280000 },
  'deepseek-v4-flash': { in: 70000, out: 280000 },
};

function jsonError(status: number, message: string): Response {
  return Response.json({ error: { message } }, { status });
}

async function verifyJwt(token: string, secret: string): Promise<Record<string, any>> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('malformed token');
  const [header, body, sig] = parts;
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${header}.${body}`));
  const expected = btoa(String.fromCharCode(...new Uint8Array(mac)));
  if (sig !== expected) throw new Error('invalid signature');
  const payload = JSON.parse(atob(body));
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) throw new Error('expired token');
  if (!payload.sub) throw new Error('token without subject');
  return payload;
}

async function getCredits(env: Env, sub: string): Promise<number> {
  const raw = await env.FREE_KV!.get(`user:${sub}:credits`);
  const n = parseInt(raw || '0', 10);
  return Number.isFinite(n) ? n : 0;
}

async function appendLedger(env: Env, sub: string, event: Record<string, any>): Promise<void> {
  const key = `user:${sub}:ledger`;
  let events: any[] = [];
  try {
    const raw = await env.FREE_KV!.get(key);
    events = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(events)) events = [];
  } catch {
    events = [];
  }
  events.push(event);
  if (events.length > 100) events = events.slice(-100);
  await env.FREE_KV!.put(key, JSON.stringify(events));
}

function costMicros(model: string, tokensIn: number, tokensOut: number, markupBps: number): number {
  const price = PRICES[model];
  const base = (tokensIn * price.in + tokensOut * price.out) / 1_000_000;
  return Math.ceil(base * (1 + markupBps / 10000));
}

function usageFromText(text: string): { in: number; out: number } | null {
  const re = /"prompt_tokens"\s*:\s*(\d+)[\s\S]*?"completion_tokens"\s*:\s*(\d+)/g;
  let last: { in: number; out: number } | null = null;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    last = { in: parseInt(m[1], 10), out: parseInt(m[2], 10) };
  }
  return last;
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env, waitUntil }) => {
  if (!env.FREE_KV) return jsonError(503, 'ledger not configured');
  if (!env.JWT_SECRET) return jsonError(503, 'auth not configured');

  const bearer = request.headers.get('Authorization')?.replace(/^Bearer\s+/i, '');
  if (!bearer) return jsonError(401, 'unauthorized');
  let user: Record<string, any>;
  try {
    user = await verifyJwt(bearer, env.JWT_SECRET);
  } catch {
    return jsonError(401, 'unauthorized');
  }
  const sub = String(user.sub);
  if (user.scope === 'migration') return jsonError(403, 'migration required');

  let body: any;
  try {
    body = await request.json();
  } catch {
    return jsonError(400, 'invalid JSON body');
  }
  const model = typeof body.model === 'string' ? body.model : '';
  if (!PRICES[model]) return jsonError(400, `unsupported model: ${model || '(none)'}`);

  const markupBps = parseInt(env.PROXY_MARKUP_BPS || '4000', 10) || 0;
  const balance = await getCredits(env, sub);
  if (balance <= 0) return jsonError(402, 'insufficient balance');

  const cappedOut = Math.min(
    typeof body.max_tokens === 'number' ? body.max_tokens : 1024,
    MAX_OUTPUT_TOKENS,
  );
  const promptChars = JSON.stringify(body.messages || []).length;
  const estIn = Math.ceil(promptChars / 4);
  if (costMicros(model, estIn, cappedOut, markupBps) > balance) {
    return jsonError(402, 'insufficient balance');
  }

  if (!env.DEEPSEEK_API_KEY) return jsonError(503, 'provider not configured');

  body.model = model;
  body.max_tokens = cappedOut;
  if (body.stream) body.stream_options = { include_usage: true };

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
  if (!upstream.body) return new Response(null, { status: upstream.status, headers });

  const reader = upstream.body.getReader();
  const decoder = new TextDecoder();
  let tail = '';
  const billable = upstream.ok;
  const settle = async () => {
    if (!billable) return;
    const usage = usageFromText(tail);
    const tokensIn = usage ? usage.in : estIn;
    const tokensOut = usage ? usage.out : cappedOut;
    const cost = costMicros(model, tokensIn, tokensOut, markupBps);
    const current = await getCredits(env, sub);
    const after = current - cost;
    await env.FREE_KV!.put(`user:${sub}:credits`, String(after));
    await appendLedger(env, sub, {
      ts: new Date().toISOString(),
      type: 'debit',
      model,
      tokens_in: tokensIn,
      tokens_out: tokensOut,
      cost_micros: cost,
      balance_after: after,
    });
  };
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) {
        waitUntil(settle());
        controller.close();
        return;
      }
      tail = (tail + decoder.decode(value, { stream: true })).slice(-131072);
      controller.enqueue(value);
    },
    cancel() {
      reader.cancel().catch(() => {});
    },
  });
  return new Response(stream, { status: upstream.status, headers });
};
