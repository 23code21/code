// Anonymous free-tier adoption: issues a per-device virtual API key.
//
// The desktop sends a 64-hex device id (SHA-256 of its local device
// key — the key itself never leaves the machine). First adopt creates
// the user record and a random virtual key; a later adopt (lost local
// copy) rotates it. Only the SHA-256 hash of the key is stored, plus a
// hash → device reverse index the chat proxy authenticates against.
// No account, no email, no payment involved on either side.
//
// Limits are enforced per device in the chat proxy (daily request and
// token counters), plus a global daily budget guard, so one device —
// or one leaked key — cannot drain the shared free pool.

type KV = {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
};

type Env = {
  FREE_KV?: KV;
  GROQ_API_KEY?: string;
  FREE_REQ_PER_DAY?: string;
  FREE_TOK_PER_DAY?: string;
};

const ADOPT_IP_CAP_PER_DAY = 100;

function jsonError(status: number, message: string): Response {
  return Response.json({ error: { message } }, { status });
}

function utcDateKey(d = new Date()): string {
  return d.toISOString().slice(0, 10);
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomKey(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `code_free_${hex}`;
}

export const onRequestPost: PagesFunction<Env> = async ({ request, env }) => {
  if (!env.FREE_KV) return jsonError(503, 'free tier not configured');

  let body: any;
  try {
    body = await request.json();
  } catch {
    return jsonError(400, 'invalid JSON body');
  }
  const deviceId = typeof body?.device_id === 'string' ? body.device_id : '';
  if (!/^[a-f0-9]{64}$/.test(deviceId)) {
    return jsonError(400, 'device_id must be 64 lowercase hex chars');
  }

  // Soft anti-abuse: cap adoptions per IP per UTC day. NATed users
  // share an IP, so the cap is generous; the global pool budget in
  // the chat proxy is the hard backstop either way.
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const ipKey = `free-adopt-ip:${ip}:${utcDateKey()}`;
  const ipCount = parseInt((await env.FREE_KV.get(ipKey)) || '0', 10) || 0;
  if (ipCount >= ADOPT_IP_CAP_PER_DAY) {
    return jsonError(429, 'too many free-tier adoptions from this network today');
  }
  await env.FREE_KV.put(ipKey, String(ipCount + 1), { expirationTtl: 60 * 60 * 36 });

  const userKey = `freeuser:${deviceId}`;
  const previousRaw = await env.FREE_KV.get(userKey);
  let createdAt = new Date().toISOString();
  if (previousRaw) {
    try {
      const prev = JSON.parse(previousRaw);
      if (typeof prev?.created_at === 'string') createdAt = prev.created_at;
    } catch { /* start fresh below */ }
  }

  const key = randomKey();
  const keyHash = await sha256Hex(key);
  await env.FREE_KV.put(userKey, JSON.stringify({ k: keyHash, created_at: createdAt }));
  await env.FREE_KV.put(`freevkey:${keyHash}`, deviceId);

  const reqPerDay = parseInt(env.FREE_REQ_PER_DAY || '25', 10) || 25;
  const tokPerDay = parseInt(env.FREE_TOK_PER_DAY || '150000', 10) || 150000;
  const model = env.GROQ_API_KEY ? 'llama-3.1-8b-instant' : 'llama-3.1-8b';

  return Response.json({
    key,
    model,
    limits: {
      requests_per_day: reqPerDay,
      tokens_per_day: tokPerDay,
      max_output_tokens: 4096,
    },
  });
};
