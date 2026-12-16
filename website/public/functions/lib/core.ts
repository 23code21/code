export interface D1StmtLike {
  bind(...values: unknown[]): D1StmtLike;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1Like {
  prepare(query: string): D1StmtLike;
}

export interface KVLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
}

export interface Env {
  DB?: unknown;
  FREE_KV?: KVLike;
  JWT_SECRET?: string;
  AUTH_HASH_PEPPER?: string;
  TURNSTILE_SECRET_KEY?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  WEBAUTHN_RP_ID?: string;
  WEBAUTHN_RP_NAME?: string;
  WEBAUTHN_ORIGIN?: string;
  AUTH_EXTRA_ORIGINS?: string;
  AUTH_SUCCESS_REDIRECT?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_MIGRATION_ENABLED?: string;
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  TREASURY_XPUB?: string;
  PLATFORM_FEE_BPS?: string;
  AFFILIATE_BPS?: string;
  AFFILIATE_MANUAL_THRESHOLD_EUR_CENTS?: string;
  SCREENING_API_URL?: string;
  SCREENING_API_KEY?: string;
  EMAIL_WEBHOOK_URL?: string;
  CARD_PAUSED?: string;
  CRYPTO_PAUSED?: string;
  RPC_ETHEREUM?: string;
  RPC_BASE?: string;
  RPC_ARBITRUM?: string;
  RPC_POLYGON?: string;
  CODE_API_URL?: string;
  [key: string]: unknown;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

const ERROR_MESSAGES: Record<string, string> = {
  invalid_request: 'Invalid request.',
  unauthorized: 'Authentication required.',
  forbidden: 'Forbidden.',
  stepup_required: 'Step-up authentication required.',
  migration_required: 'Complete account migration first.',
  rate_limited: 'Too many requests. Try again later.',
  not_configured: 'Service not configured.',
  conflict: 'Conflict.',
  not_found: 'Not found.',
  payment_paused: 'Payments are paused.',
  depeg_paused: 'Crypto checkout is paused.',
  turnstile_failed: 'Verification failed.',
  origin_failed: 'Origin check failed.',
  csrf_failed: 'CSRF check failed.',
  method_in_use: 'This sign-in method is already linked to another account.',
  method_minimum: 'At least two sign-in methods must remain linked.',
  invoice_expired: 'Quote expired. Create a new invoice.',
};

export function errorResponse(e: unknown): Response {
  if (e instanceof ApiError) {
    return Response.json(
      { error: { code: e.code, message: ERROR_MESSAGES[e.code] ?? 'Request failed.' } },
      { status: e.status },
    );
  }
  console.error('unhandled error', e instanceof Error ? e.message : 'unknown');
  return Response.json({ error: { code: 'invalid_request', message: 'Request failed.' } }, { status: 500 });
}

export function ok(data: unknown, status = 200): Response {
  return Response.json(data, { status });
}

export function db(env: Env): D1Like {
  if (!env.DB) throw new ApiError(503, 'not_configured');
  return env.DB as D1Like;
}

export function uuid(): string {
  return crypto.randomUUID();
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function isoAfter(ms: number, from = new Date()): string {
  return new Date(from.getTime() + ms).toISOString();
}

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecodeToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomToken(bytes = 32): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function readJson(request: Request, maxBytes = 16_384): Promise<Record<string, unknown>> {
  const text = await request.text();
  if (text.length > maxBytes) throw new ApiError(400, 'invalid_request');
  if (!text.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ApiError(400, 'invalid_request');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new ApiError(400, 'invalid_request');
  }
  return parsed as Record<string, unknown>;
}

export function clientIp(request: Request): string {
  return request.headers.get('CF-Connecting-IP')?.trim() || '';
}

function pepper(env: Env): string {
  return env.AUTH_HASH_PEPPER || env.JWT_SECRET || '';
}

export async function hashIp(env: Env, request: Request): Promise<string> {
  return sha256Hex(`${clientIp(request)}|${pepper(env)}`);
}

export async function hashUserAgent(request: Request): Promise<string> {
  return sha256Hex(request.headers.get('User-Agent') ?? '');
}

export async function deviceFingerprintHash(request: Request): Promise<string> {
  const ua = request.headers.get('User-Agent') ?? '';
  const lang = request.headers.get('Accept-Language') ?? '';
  return sha256Hex(`${ua}|${lang}`);
}

export async function audit(
  env: Env,
  userId: string | null,
  event: string,
  request: Request | null,
  meta?: Record<string, unknown>,
): Promise<void> {
  try {
    const d = db(env);
    await d
      .prepare('INSERT INTO audit_log (id, user_id, event, ip_hash, meta_json, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(uuid(), userId, event, request ? await hashIp(env, request) : null, meta ? JSON.stringify(meta) : null, nowIso())
      .run();
  } catch {
    console.error('audit write failed', event);
  }
}

export async function rateLimit(
  env: Env,
  bucket: string,
  limit: number,
  windowSec: number,
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const d = db(env);
  const nowSec = Math.floor(Date.now() / 1000);
  const windowStart = nowSec - (nowSec % windowSec);
  const row = await d
    .prepare(
      `INSERT INTO rate_counters (bucket, count, window_start) VALUES (?, 1, ?)
       ON CONFLICT(bucket) DO UPDATE SET
         count = CASE WHEN rate_counters.window_start < ? THEN 1 ELSE rate_counters.count + 1 END,
         window_start = CASE WHEN rate_counters.window_start < ? THEN ? ELSE rate_counters.window_start END
       RETURNING count, window_start`,
    )
    .bind(bucket, windowStart, windowStart, windowStart, windowStart)
    .first<{ count: number; window_start: number }>();
  const count = row?.count ?? 1;
  const allowed = count <= limit;
  const retryAfterSec = allowed ? 0 : Math.max(1, windowStart + windowSec - nowSec);
  return { allowed, retryAfterSec };
}

export async function rateLimitOrThrow(
  env: Env,
  bucket: string,
  limit: number,
  windowSec: number,
): Promise<void> {
  const r = await rateLimit(env, bucket, limit, windowSec);
  if (!r.allowed) throw new ApiError(429, 'rate_limited');
}

export async function verifyTurnstile(
  env: Env,
  request: Request,
  token: unknown,
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  if (!env.TURNSTILE_SECRET_KEY) throw new ApiError(503, 'not_configured');
  if (typeof token !== 'string' || token.length < 10 || token.length > 4096) {
    throw new ApiError(403, 'turnstile_failed');
  }
  const form = new FormData();
  form.append('secret', env.TURNSTILE_SECRET_KEY);
  form.append('response', token);
  const ip = clientIp(request);
  if (ip) form.append('remoteip', ip);
  let res: Response;
  try {
    res = await fetchImpl('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: form,
    });
  } catch {
    throw new ApiError(403, 'turnstile_failed');
  }
  if (!res.ok) throw new ApiError(403, 'turnstile_failed');
  const data = (await res.json().catch(() => null)) as { success?: boolean } | null;
  if (!data || data.success !== true) throw new ApiError(403, 'turnstile_failed');
}

export function assertOrigin(request: Request, env: Env): void {
  const origin = request.headers.get('Origin');
  if (!origin) throw new ApiError(403, 'origin_failed');
  const allowed = new Set<string>();
  if (env.WEBAUTHN_ORIGIN) allowed.add(env.WEBAUTHN_ORIGIN);
  for (const extra of (env.AUTH_EXTRA_ORIGINS ?? '').split(',')) {
    const t = extra.trim();
    if (t) allowed.add(t);
  }
  try {
    allowed.add(new URL(request.url).origin);
  } catch {
    throw new ApiError(403, 'origin_failed');
  }
  if (!allowed.has(origin)) throw new ApiError(403, 'origin_failed');
}

export function parseCookies(request: Request): Record<string, string> {
  const header = request.headers.get('Cookie') ?? '';
  const out: Record<string, string> = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

export const ACCESS_COOKIE = '__Host-code_session';
export const REFRESH_COOKIE = '__Host-code_refresh';
export const CSRF_COOKIE = '__Host-code_csrf';

function cookieHeader(name: string, value: string, maxAgeSec: number, httpOnly: boolean): string {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'Secure', 'SameSite=Strict', `Max-Age=${maxAgeSec}`];
  if (httpOnly) parts.push('HttpOnly');
  return parts.join('; ');
}

export function sessionCookieHeaders(accessToken: string, refreshToken: string, csrfToken: string): string[] {
  return [
    cookieHeader(ACCESS_COOKIE, accessToken, 600, true),
    cookieHeader(REFRESH_COOKIE, refreshToken, 30 * 24 * 3600, true),
    cookieHeader(CSRF_COOKIE, csrfToken, 600, false),
  ];
}

export function clearSessionCookies(): string[] {
  return [
    cookieHeader(ACCESS_COOKIE, '', 0, true),
    cookieHeader(REFRESH_COOKIE, '', 0, true),
    cookieHeader(CSRF_COOKIE, '', 0, false),
  ];
}

export function withCookies(res: Response, cookies: string[]): Response {
  for (const c of cookies) res.headers.append('Set-Cookie', c);
  return res;
}

export interface UserRow {
  id: string;
  email: string | null;
  display_name: string | null;
  google_migration_pending: number;
  disabled_at: string | null;
  created_at: string;
}

export interface SessionRow {
  id: string;
  user_id: string;
  family_id: string;
  scope: string;
  csrf_hash: string | null;
  device_fp_hash: string | null;
  created_at: string;
  access_expires_at: string;
  refresh_expires_at: string;
  last_used_at: string;
  revoked_at: string | null;
}

const REFERRAL_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

async function newReferralCode(env: Env): Promise<string> {
  const d = db(env);
  for (let attempt = 0; attempt < 8; attempt++) {
    const bytes = crypto.getRandomValues(new Uint8Array(8));
    const code = Array.from(bytes).map((b) => REFERRAL_ALPHABET[b % REFERRAL_ALPHABET.length]).join('');
    const existing = await d.prepare('SELECT id FROM users WHERE referral_code = ?').bind(code).first();
    if (!existing) return code;
  }
  throw new ApiError(500, 'invalid_request');
}

export async function resolveReferralCode(env: Env, code: unknown): Promise<string | null> {
  if (typeof code !== 'string' || code.length < 4 || code.length > 32) return null;
  const row = await db(env)
    .prepare('SELECT id FROM users WHERE referral_code = ? AND disabled_at IS NULL')
    .bind(code.toUpperCase())
    .first<{ id: string }>();
  return row?.id ?? null;
}

export async function createUser(
  env: Env,
  opts: { email?: string | null; displayName?: string | null; refCode?: unknown },
): Promise<UserRow> {
  const d = db(env);
  const id = uuid();
  const referralCode = await newReferralCode(env);
  const referrerId = opts.refCode ? await resolveReferralCode(env, opts.refCode) : null;
  const createdAt = nowIso();
  await d
    .prepare(
      'INSERT INTO users (id, email, display_name, referral_code, referred_by, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    )
    .bind(id, opts.email ?? null, opts.displayName ?? null, referralCode, referrerId && referrerId !== id ? referrerId : null, createdAt)
    .run();
  if (referrerId && referrerId !== id) {
    await d
      .prepare('INSERT OR IGNORE INTO referrals (user_id, referrer_user_id, created_at) VALUES (?, ?, ?)')
      .bind(id, referrerId, createdAt)
      .run();
  }
  const user = await getUserById(env, id);
  if (!user) throw new ApiError(500, 'invalid_request');
  return user;
}

export async function getUserById(env: Env, userId: string): Promise<UserRow | null> {
  return db(env)
    .prepare('SELECT id, email, display_name, google_migration_pending, disabled_at, created_at FROM users WHERE id = ?')
    .bind(userId)
    .first<UserRow>();
}

export interface MethodRow {
  id: string;
  user_id: string;
  type: string;
  subject: string;
  credential_id: string | null;
  public_key: string | null;
  counter: number;
  display: string | null;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}

export async function findMethodBySubject(env: Env, type: string, subject: string): Promise<MethodRow | null> {
  return db(env)
    .prepare('SELECT * FROM auth_methods WHERE type = ? AND subject = ?')
    .bind(type, subject)
    .first<MethodRow>();
}

export async function linkMethod(
  env: Env,
  opts: {
    userId: string;
    type: 'passkey' | 'github' | 'wallet' | 'google' | 'google_legacy';
    subject: string;
    display?: string | null;
    credentialId?: string | null;
    publicKey?: string | null;
  },
): Promise<MethodRow> {
  const d = db(env);
  const existing = await findMethodBySubject(env, opts.type, opts.subject);
  if (existing && existing.user_id !== opts.userId && !existing.revoked_at) {
    throw new ApiError(409, 'method_in_use');
  }
  const now = nowIso();
  if (existing && existing.user_id === opts.userId) {
    await d
      .prepare(
        `UPDATE auth_methods SET revoked_at = NULL, credential_id = COALESCE(?, credential_id),
           public_key = COALESCE(?, public_key), display = COALESCE(?, display), last_used_at = ?
         WHERE id = ?`,
      )
      .bind(opts.credentialId ?? null, opts.publicKey ?? null, opts.display ?? null, now, existing.id)
      .run();
    const updated = await d.prepare('SELECT * FROM auth_methods WHERE id = ?').bind(existing.id).first<MethodRow>();
    if (updated) return updated;
  }
  const id = uuid();
  try {
    await d
      .prepare(
        `INSERT INTO auth_methods (id, user_id, type, subject, credential_id, public_key, display, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, opts.userId, opts.type, opts.subject, opts.credentialId ?? null, opts.publicKey ?? null, opts.display ?? null, now, now)
      .run();
  } catch {
    throw new ApiError(409, 'method_in_use');
  }
  const row = await d.prepare('SELECT * FROM auth_methods WHERE id = ?').bind(id).first<MethodRow>();
  if (!row) throw new ApiError(500, 'invalid_request');
  return row;
}

export async function listActiveMethods(env: Env, userId: string): Promise<MethodRow[]> {
  const { results } = await db(env)
    .prepare('SELECT * FROM auth_methods WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at')
    .bind(userId)
    .all<MethodRow>();
  return results;
}

export async function touchMethod(env: Env, methodId: string): Promise<void> {
  await db(env).prepare('UPDATE auth_methods SET last_used_at = ? WHERE id = ?').bind(nowIso(), methodId).run();
}

export interface IssuedSession {
  accessToken: string;
  refreshToken: string;
  csrfToken: string;
  sessionId: string;
  familyId: string;
  scope: string;
}

export async function createSession(
  env: Env,
  userId: string,
  request: Request,
  scope: 'full' | 'migrate' = 'full',
): Promise<IssuedSession> {
  const d = db(env);
  const accessToken = randomToken(32);
  const refreshToken = randomToken(32);
  const csrfToken = randomToken(32);
  const sessionId = uuid();
  const familyId = uuid();
  const now = new Date();
  const accessHash = await sha256Hex(accessToken);
  const csrfHash = await sha256Hex(csrfToken);
  const fp = await deviceFingerprintHash(request);
  await d
    .prepare(
      `INSERT INTO sessions (id, user_id, family_id, scope, access_hash, csrf_hash, device_fp_hash, ip_hash, ua_hash,
         created_at, access_expires_at, refresh_expires_at, last_used_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      sessionId, userId, familyId, scope, accessHash, csrfHash, fp,
      await hashIp(env, request), await hashUserAgent(request),
      nowIso(), isoAfter(10 * 60 * 1000, now), isoAfter(30 * 24 * 3600 * 1000, now), nowIso(),
    )
    .run();
  await d
    .prepare(
      `INSERT INTO refresh_tokens (id, family_id, user_id, token_hash, status, expires_at, created_at)
       VALUES (?, ?, ?, ?, 'active', ?, ?)`,
    )
    .bind(uuid(), familyId, userId, await sha256Hex(refreshToken), isoAfter(30 * 24 * 3600 * 1000, now), nowIso())
    .run();
  return { accessToken, refreshToken, csrfToken, sessionId, familyId, scope };
}

export async function revokeFamily(env: Env, familyId: string): Promise<void> {
  const d = db(env);
  const now = nowIso();
  await d.prepare('UPDATE sessions SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL').bind(now, familyId).run();
  await d.prepare("UPDATE refresh_tokens SET status = 'revoked' WHERE family_id = ? AND status = 'active'").bind(familyId).run();
}

export async function revokeAllUserSessions(env: Env, userId: string, exceptSessionId?: string): Promise<void> {
  const d = db(env);
  const now = nowIso();
  if (exceptSessionId) {
    await d
      .prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND id != ?')
      .bind(now, userId, exceptSessionId)
      .run();
  } else {
    await d.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').bind(now, userId).run();
  }
  await d
    .prepare(
      `UPDATE refresh_tokens SET status = 'revoked' WHERE user_id = ? AND status = 'active' AND family_id IN (
         SELECT family_id FROM sessions WHERE user_id = ? AND revoked_at IS NOT NULL
       )`,
    )
    .bind(userId, userId)
    .run();
}

export interface AuthContext {
  session: SessionRow;
  user: UserRow;
}

export async function getSession(env: Env, request: Request, opts?: { allowMigrate?: boolean }): Promise<AuthContext> {
  const cookies = parseCookies(request);
  const token = cookies[ACCESS_COOKIE];
  if (!token) throw new ApiError(401, 'unauthorized');
  const d = db(env);
  const row = await d
    .prepare(
      `SELECT s.id, s.user_id, s.family_id, s.scope, s.csrf_hash, s.device_fp_hash, s.created_at,
              s.access_expires_at, s.refresh_expires_at, s.last_used_at, s.revoked_at,
              u.id AS u_id, u.email, u.display_name, u.google_migration_pending, u.disabled_at, u.created_at AS u_created_at
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.access_hash = ?`,
    )
    .bind(await sha256Hex(token))
    .first<Record<string, unknown>>();
  if (!row || row.revoked_at) throw new ApiError(401, 'unauthorized');
  const nowMs = Date.now();
  if (new Date(String(row.access_expires_at)).getTime() <= nowMs) throw new ApiError(401, 'unauthorized');
  if (new Date(String(row.refresh_expires_at)).getTime() <= nowMs) throw new ApiError(401, 'unauthorized');
  if (nowMs - new Date(String(row.last_used_at)).getTime() > 30 * 60 * 1000) {
    await revokeFamily(env, String(row.family_id));
    throw new ApiError(401, 'unauthorized');
  }
  if (row.scope === 'migrate' && !opts?.allowMigrate) throw new ApiError(403, 'migration_required');
  if (row.disabled_at) throw new ApiError(401, 'unauthorized');
  if (nowMs - new Date(String(row.last_used_at)).getTime() > 60_000) {
    await d.prepare('UPDATE sessions SET last_used_at = ? WHERE id = ?').bind(nowIso(), row.id).run();
  }
  const session: SessionRow = {
    id: String(row.id), user_id: String(row.user_id), family_id: String(row.family_id),
    scope: String(row.scope), csrf_hash: (row.csrf_hash as string | null) ?? null,
    device_fp_hash: (row.device_fp_hash as string | null) ?? null,
    created_at: String(row.created_at), access_expires_at: String(row.access_expires_at),
    refresh_expires_at: String(row.refresh_expires_at), last_used_at: String(row.last_used_at),
    revoked_at: null,
  };
  const user: UserRow = {
    id: String(row.u_id), email: (row.email as string | null) ?? null,
    display_name: (row.display_name as string | null) ?? null,
    google_migration_pending: Number(row.google_migration_pending ?? 0),
    disabled_at: null, created_at: String(row.u_created_at),
  };
  return { session, user };
}

export async function rotateRefresh(env: Env, request: Request): Promise<IssuedSession> {
  const cookies = parseCookies(request);
  const token = cookies[REFRESH_COOKIE];
  if (!token) throw new ApiError(401, 'unauthorized');
  const d = db(env);
  const tokenHash = await sha256Hex(token);
  const row = await d
    .prepare('SELECT * FROM refresh_tokens WHERE token_hash = ?')
    .bind(tokenHash)
    .first<Record<string, unknown>>();
  if (!row) throw new ApiError(401, 'unauthorized');
  if (row.status === 'replaced' || row.status === 'revoked') {
    await revokeFamily(env, String(row.family_id));
    await audit(env, String(row.user_id), 'refresh_reuse_detected', request, { familyId: String(row.family_id) });
    throw new ApiError(401, 'unauthorized');
  }
  const now = new Date();
  if (new Date(String(row.expires_at)).getTime() <= now.getTime()) throw new ApiError(401, 'unauthorized');
  const session = await d
    .prepare('SELECT * FROM sessions WHERE family_id = ? AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1')
    .bind(row.family_id)
    .first<Record<string, unknown>>();
  if (!session) throw new ApiError(401, 'unauthorized');
  const familyStart = new Date(String(session.created_at)).getTime();
  const absoluteCap = familyStart + 90 * 24 * 3600 * 1000;
  if (now.getTime() > absoluteCap) throw new ApiError(401, 'unauthorized');
  const newRefreshToken = randomToken(32);
  const newRefreshId = uuid();
  const newExpires = new Date(Math.min(now.getTime() + 30 * 24 * 3600 * 1000, absoluteCap));
  await d
    .prepare("UPDATE refresh_tokens SET status = 'replaced', replaced_by = ?, used_at = ? WHERE id = ? AND status = 'active'")
    .bind(newRefreshId, nowIso(), row.id)
    .run();
  await d
    .prepare(
      `INSERT INTO refresh_tokens (id, family_id, user_id, token_hash, status, expires_at, created_at)
       VALUES (?, ?, ?, ?, 'active', ?, ?)`,
    )
    .bind(newRefreshId, row.family_id, row.user_id, await sha256Hex(newRefreshToken), newExpires.toISOString(), nowIso())
    .run();
  const accessToken = randomToken(32);
  const csrfToken = randomToken(32);
  await d
    .prepare(
      `UPDATE sessions SET access_hash = ?, csrf_hash = ?, access_expires_at = ?, refresh_expires_at = ?, last_used_at = ?
       WHERE id = ? AND revoked_at IS NULL`,
    )
    .bind(
      await sha256Hex(accessToken), await sha256Hex(csrfToken),
      isoAfter(10 * 60 * 1000, now), newExpires.toISOString(), nowIso(), session.id,
    )
    .run();
  return {
    accessToken, refreshToken: newRefreshToken, csrfToken,
    sessionId: String(session.id), familyId: String(row.family_id), scope: String(session.scope),
  };
}

export async function verifyCsrfValue(request: Request, session: SessionRow): Promise<void> {
  const cookies = parseCookies(request);
  const headerToken = request.headers.get('x-csrf-token') ?? '';
  const cookieToken = cookies[CSRF_COOKIE] ?? '';
  if (!headerToken || !timingSafeEqual(headerToken, cookieToken) || !session.csrf_hash) {
    throw new ApiError(403, 'csrf_failed');
  }
  const hash = await sha256Hex(headerToken);
  if (!timingSafeEqual(hash, session.csrf_hash)) throw new ApiError(403, 'csrf_failed');
}

export async function consumeStepup(env: Env, userId: string): Promise<boolean> {
  const d = db(env);
  const now = nowIso();
  const grant = await d
    .prepare(
      `SELECT id FROM stepup_grants WHERE user_id = ? AND consumed_at IS NULL AND expires_at > ?
       ORDER BY created_at DESC LIMIT 1`,
    )
    .bind(userId, now)
    .first<{ id: string }>();
  if (!grant) return false;
  const res = await d
    .prepare('UPDATE stepup_grants SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL')
    .bind(now, grant.id)
    .run();
  return !!res.success && res.meta?.changes !== 0;
}

export async function grantStepup(env: Env, userId: string, methodType: string): Promise<void> {
  await db(env)
    .prepare('INSERT INTO stepup_grants (id, user_id, method_type, expires_at, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(uuid(), userId, methodType, isoAfter(5 * 60 * 1000), nowIso())
    .run();
}

export function assertNotPaused(env: Env, kind: 'card' | 'crypto'): void {
  if (kind === 'card' && env.CARD_PAUSED === 'true') throw new ApiError(503, 'payment_paused');
  if (kind === 'crypto' && env.CRYPTO_PAUSED === 'true') throw new ApiError(503, 'payment_paused');
}

export async function completeGoogleMigration(env: Env, userId: string, request: Request): Promise<void> {
  const d = db(env);
  const now = nowIso();
  await d
    .prepare("UPDATE auth_methods SET revoked_at = ? WHERE user_id = ? AND type = 'google_legacy' AND revoked_at IS NULL")
    .bind(now, userId)
    .run();
  await d.prepare('UPDATE users SET google_migration_pending = 0 WHERE id = ?').bind(userId).run();
  await d
    .prepare("UPDATE sessions SET scope = 'full' WHERE user_id = ? AND scope = 'migrate' AND revoked_at IS NULL")
    .bind(userId)
    .run();
  await audit(env, userId, 'google_migration_completed', request);
}

export async function promoteMigrateSessions(env: Env, userId: string): Promise<void> {
  await db(env)
    .prepare("UPDATE sessions SET scope = 'full' WHERE user_id = ? AND scope = 'migrate' AND revoked_at IS NULL")
    .bind(userId)
    .run();
}

export async function pruneExpiredChallenges(env: Env): Promise<void> {
  try {
    await db(env).prepare('DELETE FROM webauthn_challenges WHERE expires_at < ?').bind(nowIso()).run();
  } catch {
    // best effort
  }
}

export function webauthnOrigins(env: Env): string[] {
  const origins = new Set<string>();
  if (env.WEBAUTHN_ORIGIN) origins.add(env.WEBAUTHN_ORIGIN);
  for (const extra of (env.AUTH_EXTRA_ORIGINS ?? '').split(',')) {
    const t = extra.trim();
    if (t) origins.add(t);
  }
  return [...origins];
}

export function requireRpConfig(env: Env): { rpId: string; rpName: string; origins: string[] } {
  const origins = webauthnOrigins(env);
  if (!env.WEBAUTHN_RP_ID || origins.length === 0) throw new ApiError(503, 'not_configured');
  return { rpId: env.WEBAUTHN_RP_ID, rpName: env.WEBAUTHN_RP_NAME || 'code', origins };
}

