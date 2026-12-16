import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import type { D1Like, D1StmtLike, Env } from '../functions/lib/core';

const here = path.dirname(fileURLToPath(import.meta.url));

function cleanValue(v: unknown): unknown {
  if (v === undefined) return null;
  if (typeof v === 'boolean') return v ? 1 : 0;
  return v;
}

class SqliteStmt implements D1StmtLike {
  constructor(
    private readonly db: DatabaseSync,
    private readonly sql: string,
    private readonly params: unknown[] = [],
  ) {}

  bind(...values: unknown[]): D1StmtLike {
    return new SqliteStmt(this.db, this.sql, values.map(cleanValue));
  }

  first<T = Record<string, unknown>>(): Promise<T | null> {
    const row = this.db.prepare(this.sql).get(...(this.params as never[])) as Record<string, unknown> | undefined;
    return Promise.resolve(row ? ({ ...row } as T) : null);
  }

  all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const rows = this.db.prepare(this.sql).all(...(this.params as never[])) as Record<string, unknown>[];
    return Promise.resolve({ results: rows.map((r) => ({ ...r }) as T) });
  }

  run(): Promise<{ success: boolean; meta?: { changes?: number } }> {
    const res = this.db.prepare(this.sql).run(...(this.params as never[])) as { changes: number | bigint };
    return Promise.resolve({ success: true, meta: { changes: Number(res.changes) } });
  }
}

export class SqliteD1 implements D1Like {
  readonly db = new DatabaseSync(':memory:');
  constructor() {
    const sql = readFileSync(path.join(here, '..', 'migrations', '0001_auth_payments.sql'), 'utf8');
    this.db.exec(sql);
    const sql2 = readFileSync(path.join(here, '..', 'migrations', '0002_google_method.sql'), 'utf8');
    this.db.exec(sql2);
  }
  prepare(query: string): D1StmtLike {
    return new SqliteStmt(this.db, query);
  }
  exec(sql: string): void {
    this.db.exec(sql);
  }
}

export class FakeKV {
  readonly map = new Map<string, string>();
  get(key: string): Promise<string | null> {
    return Promise.resolve(this.map.get(key) ?? null);
  }
  put(key: string, value: string): Promise<void> {
    this.map.set(key, value);
    return Promise.resolve();
  }
}

export interface FetchRouteState {
  tipByUrl: Map<string, number>;
  logsByUrl: Map<string, unknown[]>;
  receiptsByTx: Map<string, unknown>;
  txBlockByHash: Map<string, number>;
  coinbasePrices: Map<string, number>;
  tokeninfo: Record<string, unknown> | null;
  githubTokenOk: boolean;
  githubUser: Record<string, unknown> | null;
}

export function newFetchState(): FetchRouteState {
  return {
    tipByUrl: new Map(),
    logsByUrl: new Map(),
    receiptsByTx: new Map(),
    txBlockByHash: new Map(),
    coinbasePrices: new Map([
      ['USDC-USD', 1],
      ['USDT-USD', 1],
      ['USDC-EUR', 0.92],
      ['USDT-EUR', 0.92],
    ]),
    tokeninfo: null,
    githubTokenOk: true,
    githubUser: { id: 4242, login: 'octocat' },
  };
}

function rpcResult(obj: unknown): Response {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: obj }), {
    headers: { 'Content-Type': 'application/json' },
  });
}

export function installFetchStub(state: FetchRouteState): void {
  const original = globalThis.fetch;
  void original;
  globalThis.fetch = (async (input: unknown, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : (input as Request).url;
    const u = new URL(url);
    if (u.hostname === 'challenges.cloudflare.com') {
      return Response.json({ success: true });
    }
    if (u.hostname === 'oauth2.googleapis.com') {
      if (state.tokeninfo) return Response.json(state.tokeninfo);
      return new Response('bad', { status: 400 });
    }
    if (u.hostname === 'api.coinbase.com') {
      const pair = u.pathname.split('/')[3] ?? '';
      const amount = state.coinbasePrices.get(pair);
      if (amount === undefined) return new Response('nf', { status: 404 });
      return Response.json({ data: { amount: String(amount) } });
    }
    if (u.hostname === 'github.com') {
      if (!state.githubTokenOk) return new Response('bad', { status: 400 });
      return Response.json({ access_token: 'gho_testtoken' });
    }
    if (u.hostname === 'api.github.com') {
      return Response.json(state.githubUser ?? {});
    }
    if (u.hostname.includes('publicnode') || u.hostname.includes('drpc')) {
      const body = JSON.parse(String(init?.body ?? '{}')) as { method?: string; params?: unknown[] };
      switch (body.method) {
        case 'eth_blockNumber': {
          const tip = state.tipByUrl.get(url) ?? 200;
          return rpcResult('0x' + tip.toString(16));
        }
        case 'eth_getLogs':
          return rpcResult(state.logsByUrl.get(url) ?? []);
        case 'eth_getTransactionReceipt': {
          const tx = String(body.params?.[0] ?? '').toLowerCase();
          const receipt = state.receiptsByTx.get(tx);
          return rpcResult(receipt === undefined ? { status: '0x1', transactionHash: tx } : receipt);
        }
        case 'eth_getTransactionByHash': {
          const tx = String(body.params?.[0] ?? '').toLowerCase();
          const block = state.txBlockByHash.get(tx);
          return rpcResult(block === undefined ? null : { blockNumber: '0x' + block.toString(16), hash: tx });
        }
        default:
          return rpcResult(null);
      }
    }
    if (u.hostname.includes('screening')) {
      return Response.json({ sanctioned: false, blocked: false });
    }
    if (u.hostname === 'hooks.example') {
      const box = state as unknown as { emailHooks: unknown[] };
      box.emailHooks ??= [];
      try {
        box.emailHooks.push(JSON.parse(String(init?.body ?? '{}')));
      } catch {
        box.emailHooks.push(null);
      }
      return new Response('ok');
    }
    throw new Error(`unstubbed fetch: ${url}`);
  }) as typeof fetch;
}

export function makeEnv(overrides: Partial<Env> = {}): { env: Env; d1: SqliteD1; kv: FakeKV } {
  const d1 = new SqliteD1();
  const kv = new FakeKV();
  const env: Env = {
    DB: d1,
    FREE_KV: kv,
    JWT_SECRET: 'test-jwt-secret',
    AUTH_HASH_PEPPER: 'test-pepper',
    TURNSTILE_SECRET_KEY: 'test-turnstile-secret',
    GITHUB_CLIENT_ID: 'gh-client-id',
    GITHUB_CLIENT_SECRET: 'gh-client-secret',
    WEBAUTHN_RP_ID: 'code-regalyon.pages.dev',
    WEBAUTHN_RP_NAME: 'code',
    WEBAUTHN_ORIGIN: 'https://code-regalyon.pages.dev',
    AUTH_SUCCESS_REDIRECT: '/account',
    STRIPE_SECRET_KEY: 'sk_test_dummy',
    STRIPE_WEBHOOK_SECRET: 'fixture-webhook-secret',
    ...overrides,
  };
  return { env, d1, kv };
}

function allSetCookies(res: Response): string[] {
  const h = res.headers as Headers & { getSetCookie?: () => string[] };
  return h.getSetCookie ? h.getSetCookie() : [];
}

export function cookieHeaderFromResponse(res: Response): string {
  return allSetCookies(res).map((c: string) => c.split(';')[0]).join('; ');
}

export function setCookieValue(res: Response, name: string): string {
  for (const c of allSetCookies(res)) {
    if (c.startsWith(`${name}=`)) return c.split(';')[0]!.slice(name.length + 1);
  }
  return '';
}

export function transferLog(opts: {
  token: string;
  from: string;
  to: string;
  value: bigint;
  txHash: string;
  logIndex: number;
  blockNumber: number;
  topic0: string;
}): Record<string, unknown> {
  const pad = (addr: string) => '0x' + addr.toLowerCase().replace('0x', '').padStart(64, '0');
  return {
    address: opts.token,
    topics: [opts.topic0, pad(opts.from), pad(opts.to)],
    data: '0x' + opts.value.toString(16).padStart(64, '0'),
    transactionHash: opts.txHash,
    logIndex: '0x' + opts.logIndex.toString(16),
    blockNumber: '0x' + opts.blockNumber.toString(16),
  };
}

export async function stripeSignatureHeader(secret: string, payload: string, ts: number): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${ts}.${payload}`));
  const hex = Array.from(new Uint8Array(mac)).map((b) => b.toString(16).padStart(2, '0')).join('');
  return `t=${ts},v1=${hex}`;
}
