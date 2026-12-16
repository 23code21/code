type KV = {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
};

type Env = {
  FREE_KV?: KV;
  AI?: { run(model: string, input: Record<string, unknown>): Promise<any> };
};

const FREE_MODEL = '@cf/openai/whisper-large-v3-turbo';
const FREE_REQ_LIMIT = 50;
const FREE_TOKEN_LIMIT = 200000;
const MAX_AUDIO_BYTES = 8 * 1024 * 1024;
const COUNTER_TTL = 60 * 60 * 36;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function berlinDateKey(d = new Date()): string {
  return d.toLocaleDateString('en-CA', { timeZone: 'Europe/Berlin' });
}

type UsageCounters = { req: number; tok: number };

async function getUsage(env: Env, deviceId: string): Promise<UsageCounters> {
  const raw = await env.FREE_KV!.get(`freeusage:${deviceId}:${berlinDateKey()}`);
  if (!raw) return { req: 0, tok: 0 };
  try {
    const v = JSON.parse(raw) as { req?: number; tok?: number };
    return { req: Number(v.req) || 0, tok: Number(v.tok) || 0 };
  } catch {
    return { req: 0, tok: 0 };
  }
}

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// Speech-to-text for voice mode: the desktop records with MediaRecorder and
// posts the clip here; Workers AI Whisper transcribes it. Auth mirrors the
// chat proxy exactly (per-device virtual key in FREE_KV), and the clip
// counts against the same daily request allowance.
export const onRequestPost: PagesFunction<Env> = async (ctx) => {
  const { request, env } = ctx;
  if (!env.FREE_KV) return json({ error: { message: 'Free tier storage is not configured.', type: 'configuration_error' } }, 503);
  if (!env.AI) return json({ error: { message: 'Speech recognition is not configured on this server.', type: 'configuration_error' } }, 503);

  const auth = request.headers.get('Authorization') || '';
  const key = auth.replace(/^Bearer\s+/i, '').trim();
  if (!key) return json({ error: { message: 'Missing device key.', type: 'invalid_request_error' } }, 401);
  const deviceId = await env.FREE_KV.get(`freevkey:${await sha256Hex(key)}`);
  if (!deviceId) return json({ error: { message: 'Invalid device key.', type: 'invalid_request_error' } }, 401);

  const usage = await getUsage(env, deviceId);
  if (usage.req >= FREE_REQ_LIMIT || usage.tok >= FREE_TOKEN_LIMIT) {
    return json({ error: { message: 'Daily free limit reached.', type: 'rate_limit_error' } }, 429);
  }

  let body: { audio_base64?: string } = {};
  try {
    body = await request.json();
  } catch {
    return json({ error: { message: 'Expected JSON with audio_base64.', type: 'invalid_request_error' } }, 400);
  }
  const b64 = typeof body.audio_base64 === 'string' ? body.audio_base64 : '';
  if (!b64) return json({ error: { message: 'audio_base64 is required.', type: 'invalid_request_error' } }, 400);

  let bytes: Uint8Array;
  try {
    bytes = decodeBase64(b64);
  } catch {
    return json({ error: { message: 'audio_base64 is not valid base64.', type: 'invalid_request_error' } }, 400);
  }
  if (bytes.length === 0) return json({ error: { message: 'Empty audio.', type: 'invalid_request_error' } }, 400);
  if (bytes.length > MAX_AUDIO_BYTES) return json({ error: { message: 'Audio clip too large.', type: 'invalid_request_error' } }, 413);

  try {
    const result = await env.AI.run(FREE_MODEL, { audio: Array.from(bytes) });
    const text = typeof result?.text === 'string' ? result.text.trim() : '';
    const approxTokens = Math.min(2000, Math.max(50, Math.round(bytes.length / 32)));
    const current = await getUsage(env, deviceId);
    await env.FREE_KV.put(
      `freeusage:${deviceId}:${berlinDateKey()}`,
      JSON.stringify({ req: current.req + 1, tok: current.tok + approxTokens }),
      { expirationTtl: COUNTER_TTL },
    );
    return json({ text });
  } catch (e) {
    const msg = e instanceof Error ? e.message : 'Transcription failed.';
    return json({ error: { message: msg, type: 'provider_error' } }, 502);
  }
};
