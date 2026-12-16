// Free-tier chat proxy.
//
// Auth: a per-device virtual key (see api/free/adopt) — every install,
// signed in or not, gets its own key and its own daily allowance, so
// no single user (or leaked key) can drain the shared pool and
// thousands of anonymous users share it fairly.
//
// Upstream (both free for the operator):
//   1. Groq, when GROQ_API_KEY is set as a Pages secret — OpenAI-
//      compatible, tools + streaming, free tier ≈ 14,400 req/day.
//   2. Cloudflare Workers AI via the AI binding otherwise —
//      llama-3.1-8b-instruct-fp8-fast on the account's free daily
//      neuron pool. No key, no card, no per-request cost until the
//      pool guard below stops the day (budget sized under the free
//      allocation so a free-plan account never hard-fails).
//
// The model and output cap are forced server-side; the client model
// field is ignored. Usage settles a per-device Berlin-day counter
// (requests + tokens) and the global pool counter.

type KV = {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
};

type Env = {
  FREE_KV?: KV;
  GROQ_API_KEY?: string;
  GROQ_MODEL?: string;
  FREE_REQ_PER_DAY?: string;
  FREE_TOK_PER_DAY?: string;
  FREE_NEURON_BUDGET_PER_DAY?: string;
  FREE_GROQ_REQ_BUDGET_PER_DAY?: string;
  AI?: { run(model: string, input: Record<string, unknown>): Promise<any> };
};

const WORKERS_AI_MODEL = '@cf/meta/llama-3.1-8b-instruct-fp8-fast';
const MODEL_LABEL = 'llama-3.1-8b';
// llama-3.1-8b-fp8-fast neuron rates per 1M tokens (Workers AI pricing).
const NEURONS_IN_PER_M = 4119;
const NEURONS_OUT_PER_M = 34868;
const MAX_OUTPUT_TOKENS = 4096;
const COUNTER_TTL = 60 * 60 * 36;

function jsonError(status: number, message: string): Response {
  return Response.json({ error: { message } }, { status });
}

function berlinDateKey(d = new Date()): string {
  return d.toLocaleDateString('en-CA', { timeZone: 'Europe/Berlin' });
}

function utcDateKey(d = new Date()): string {
  return d.toISOString().slice(0, 10);
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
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

type UsageCounters = { req: number; tok: number };

async function getUsage(env: Env, deviceId: string): Promise<UsageCounters> {
  const raw = await env.FREE_KV!.get(`freeusage:${deviceId}:${berlinDateKey()}`);
  try {
    const parsed = raw ? JSON.parse(raw) : null;
    return {
      req: Number(parsed?.req) || 0,
      tok: Number(parsed?.tok) || 0,
    };
  } catch {
    return { req: 0, tok: 0 };
  }
}

async function putUsage(env: Env, deviceId: string, usage: UsageCounters): Promise<void> {
  await env.FREE_KV!.put(
    `freeusage:${deviceId}:${berlinDateKey()}`,
    JSON.stringify(usage),
    { expirationTtl: COUNTER_TTL },
  );
}

function neuronsFor(tokensIn: number, tokensOut: number): number {
  return (tokensIn * NEURONS_IN_PER_M + tokensOut * NEURONS_OUT_PER_M) / 1_000_000;
}

function normalizeArgs(raw: unknown): string {
  let v: any = raw;
  if (typeof v === 'string') {
    try { v = JSON.parse(v); } catch { return v; }
  }
  if (v && typeof v === 'object' && !Array.isArray(v) && typeof v.tasks === 'string') {
    try {
      const t = JSON.parse(v.tasks);
      if (Array.isArray(t)) v = { ...v, tasks: t };
    } catch {}
  }
  return JSON.stringify(v ?? {});
}

export const onRequestPost: PagesFunction<Env> = async (ctx) => {
  try {
    return await onRequestPostImpl(ctx);
  } catch (e: any) {
    return jsonError(502, `free proxy error: ${String(e?.message || e)}`);
  }
};

const onRequestPostImpl: PagesFunction<Env> = async ({ request, env, waitUntil }) => {
  if (!env.FREE_KV) return jsonError(503, 'free tier not configured');

  // --- auth: per-device virtual key -------------------------------------
  const bearer = request.headers.get('Authorization')?.replace(/^Bearer\s+/i, '') || '';
  if (!bearer) return jsonError(401, 'unauthorized');
  const deviceId = await env.FREE_KV.get(`freevkey:${await sha256Hex(bearer)}`);
  if (!deviceId) return jsonError(401, 'unauthorized');

  // --- body -------------------------------------------------------------
  let body: any;
  try {
    body = await request.json();
  } catch {
    return jsonError(400, 'invalid JSON body');
  }
  const messages = Array.isArray(body.messages) ? body.messages : [];
  if (!messages.length) return jsonError(400, 'messages required');
  const cappedOut = Math.min(
    typeof body.max_tokens === 'number' && body.max_tokens > 0 ? body.max_tokens : 1024,
    MAX_OUTPUT_TOKENS,
  );
  const estIn = Math.ceil(JSON.stringify(messages).length / 4);

  // --- per-device daily limits -------------------------------------------
  const reqPerDay = parseInt(env.FREE_REQ_PER_DAY || '50', 10) || 50;
  const tokPerDay = parseInt(env.FREE_TOK_PER_DAY || '200000', 10) || 200000;
  const usage = await getUsage(env, deviceId);
  if (usage.req >= reqPerDay || usage.tok >= tokPerDay) {
    return jsonError(
      429,
      `Daily free limit reached (${reqPerDay} requests/day on the free tier). ` +
        'It resets at midnight Europe/Berlin. Sign in with Google for a larger allowance.',
    );
  }

  const useGroq = !!env.GROQ_API_KEY;
  const poolKey = useGroq
    ? `freepool-groq-req:${utcDateKey()}`
    : `freepool-neurons:${utcDateKey()}`;
  const poolBudget = useGroq
    ? parseInt(env.FREE_GROQ_REQ_BUDGET_PER_DAY || '13000', 10) || 13000
    : parseInt(env.FREE_NEURON_BUDGET_PER_DAY || '9000', 10) || 9000;
  const poolUsed = parseFloat((await env.FREE_KV.get(poolKey)) || '0') || 0;
  const reserve = useGroq ? 1 : neuronsFor(estIn, cappedOut);
  if (poolUsed + reserve > poolBudget) {
    return jsonError(
      429,
      'Free capacity for today is fully used. It resets at 00:00 UTC — please try again later.',
    );
  }

  // Count the request now; tokens settle when the response lands.
  await putUsage(env, deviceId, { req: usage.req + 1, tok: usage.tok });

  const settle = async (tokensIn: number, tokensOut: number) => {
    const current = await getUsage(env, deviceId);
    await putUsage(env, deviceId, { req: current.req, tok: current.tok + tokensIn + tokensOut });
    const spent = parseFloat((await env.FREE_KV!.get(poolKey)) || '0') || 0;
    const add = useGroq ? 1 : neuronsFor(tokensIn, tokensOut);
    await env.FREE_KV!.put(poolKey, String(spent + add), { expirationTtl: COUNTER_TTL });
  };

  // --- upstream 1: Groq (free tier, OpenAI-compatible, streamed)---------
  if (useGroq) {
    const upstream = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${env.GROQ_API_KEY}`,
      },
      body: JSON.stringify({
        model: env.GROQ_MODEL || 'llama-3.1-8b-instant',
        messages,
        tools: Array.isArray(body.tools) && body.tools.length ? body.tools : undefined,
        tool_choice: body.tool_choice,
        temperature: typeof body.temperature === 'number' ? body.temperature : undefined,
        max_tokens: cappedOut,
        stream: true,
        stream_options: { include_usage: true },
      }),
    });
    const headers = new Headers();
    const ct = upstream.headers.get('content-type');
    if (ct) headers.set('content-type', ct);
    if (!upstream.body) return new Response(null, { status: upstream.status, headers });
    const reader = upstream.body.getReader();
    const decoder = new TextDecoder();
    let tail = '';
    const billable = upstream.ok;
    const stream = new ReadableStream<Uint8Array>({
      async pull(controller) {
        const { done, value } = await reader.read();
        if (done) {
          if (billable) {
            const u = usageFromText(tail);
            waitUntil(settle(u ? u.in : estIn, u ? u.out : cappedOut).catch(() => {}));
          }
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
  }

  // --- upstream 2: Workers AI binding (free daily neuron pool)----------
  if (!env.AI) return jsonError(503, 'free model not configured');
  let result: any;
  try {
    result = await env.AI.run(WORKERS_AI_MODEL, {
      messages,
      tools: Array.isArray(body.tools) && body.tools.length ? body.tools : undefined,
      temperature: typeof body.temperature === 'number' ? body.temperature : undefined,
      max_tokens: cappedOut,
    });
  } catch (e: any) {
    return jsonError(502, `free model unavailable: ${String(e?.message || e)}`);
  }

  const content = typeof result?.response === 'string' ? result.response : '';
  const toolCalls: any[] = Array.isArray(result?.tool_calls) ? result.tool_calls : [];
  const usageIn = Number(result?.usage?.prompt_tokens) || estIn;
  const usageOut = Number(result?.usage?.completion_tokens) || Math.ceil(content.length / 4);
  waitUntil(settle(usageIn, usageOut).catch(() => {}));

  // Synthesize the OpenAI SSE shape the desktop transport speaks.
  const encoder = new TextEncoder();
  const frame = (data: Record<string, unknown>) => `data: ${JSON.stringify(data)}\n\n`;
  const base = { id: 'chatcmpl-free', object: 'chat.completion.chunk', created: 0, model: MODEL_LABEL };
  let payload = '';
  if (toolCalls.length) {
    payload += frame({
      ...base,
      choices: [{
        index: 0,
        delta: {
          tool_calls: toolCalls.map((call: any, i: number) => {
            const fn = call?.function && typeof call.function === 'object' ? call.function : {};
            return {
              index: i,
              id: typeof call?.id === 'string' ? call.id : `call_${i}`,
              type: 'function',
              function: {
                name: typeof call?.name === 'string' ? call.name : typeof fn.name === 'string' ? fn.name : '',
                arguments: normalizeArgs(fn.arguments ?? call?.arguments),
              },
            };
          }),
        },
        finish_reason: null,
      }],
    });
    payload += frame({
      ...base,
      choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
    });
  } else {
    payload += frame({
      ...base,
      choices: [{ index: 0, delta: { content }, finish_reason: null }],
    });
    payload += frame({
      ...base,
      choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
    });
  }
  payload += frame({
    ...base,
    choices: [],
    usage: {
      prompt_tokens: usageIn,
      completion_tokens: usageOut,
      total_tokens: usageIn + usageOut,
    },
  });
  payload += 'data: [DONE]\n\n';

  return new Response(payload, {
    status: 200,
    headers: {
      'content-type': 'text/event-stream',
      'cache-control': 'no-store',
    },
  });
};
