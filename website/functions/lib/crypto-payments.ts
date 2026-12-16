import { HDKey } from '@scure/bip32';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { getAddress, keccak256, toHex, type Address } from 'viem';
import type { Env } from './core';

export const TRANSFER_TOPIC0 = keccak256(toHex('Transfer(address,address,uint256)'));

export type ChainKey = 'ethereum' | 'base' | 'arbitrum' | 'polygon';

export interface ChainConfig {
  chainId: number;
  confirmations: number;
  rpcEnvKey: string;
  defaultRpcs: string[];
}

export const CHAINS: Record<ChainKey, ChainConfig> = {
  ethereum: {
    chainId: 1,
    confirmations: 12,
    rpcEnvKey: 'RPC_ETHEREUM',
    defaultRpcs: ['https://ethereum-rpc.publicnode.com', 'https://eth.drpc.org'],
  },
  base: {
    chainId: 8453,
    confirmations: 10,
    rpcEnvKey: 'RPC_BASE',
    defaultRpcs: ['https://base-rpc.publicnode.com', 'https://base.drpc.org'],
  },
  arbitrum: {
    chainId: 42161,
    confirmations: 12,
    rpcEnvKey: 'RPC_ARBITRUM',
    defaultRpcs: ['https://arbitrum-rpc.publicnode.com', 'https://arbitrum.drpc.org'],
  },
  polygon: {
    chainId: 137,
    confirmations: 64,
    rpcEnvKey: 'RPC_POLYGON',
    defaultRpcs: ['https://polygon-bor-rpc.publicnode.com', 'https://polygon.drpc.org'],
  },
};

export type TokenSymbol = 'USDC' | 'USDT';

interface TokenConfig {
  address: string;
  decimals: number;
}

export const TOKENS: Record<ChainKey, Record<TokenSymbol, TokenConfig>> = {
  ethereum: {
    USDC: { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', decimals: 6 },
    USDT: { address: '0xdAC17F958D2ee523a2a3bb30d9a5b6a5485628e7', decimals: 6 },
  },
  base: {
    USDC: { address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', decimals: 6 },
    USDT: { address: '0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2', decimals: 6 },
  },
  arbitrum: {
    USDC: { address: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831', decimals: 6 },
    USDT: { address: '0xFd086bC7CD5C481DCC9C85fE478A719cbe2b', decimals: 6 },
  },
  polygon: {
    USDC: { address: '0x3c499c542cEF5E3811e1192ce70d8cc03d5c3359', decimals: 6 },
    USDT: { address: '0xc2132D05D31c914a87C2311C50B4C94D21780d', decimals: 6 },
  },
};

export function chainById(chainId: number): ChainKey | null {
  for (const [key, cfg] of Object.entries(CHAINS) as [ChainKey, ChainConfig][]) {
    if (cfg.chainId === chainId) return key;
  }
  return null;
}

export function isChainKey(v: unknown): v is ChainKey {
  return typeof v === 'string' && v in CHAINS;
}

export function isTokenSymbol(v: unknown): v is TokenSymbol {
  return v === 'USDC' || v === 'USDT';
}

export function allowedToken(chain: ChainKey, symbol: TokenSymbol): TokenConfig {
  return TOKENS[chain][symbol];
}

export function rpcUrlsForChain(env: Env, chain: ChainKey): string[] {
  const cfg = CHAINS[chain];
  const envUrl = env[cfg.rpcEnvKey] as string | undefined;
  const urls = envUrl ? [envUrl, ...cfg.defaultRpcs] : [...cfg.defaultRpcs];
  return urls.slice(0, 2);
}

export interface TransferLog {
  from: string;
  to: string;
  value: bigint;
  txHash: string;
  logIndex: number;
  blockNumber: number;
}

export interface RawLog {
  address?: string;
  topics?: string[];
  data?: string;
  transactionHash?: string;
  logIndex?: string;
  blockNumber?: string;
}

function padToAddress(topic: string): string {
  const hex = topic.slice(2).toLowerCase();
  return '0x' + hex.slice(-40);
}

export function decodeTransferLog(log: RawLog, expectedToken: string): TransferLog | null {
  if (!log.topics || log.topics.length !== 3) return null;
  if (log.topics[0]?.toLowerCase() !== TRANSFER_TOPIC0.toLowerCase()) return null;
  if (!log.address || log.address.toLowerCase() !== expectedToken.toLowerCase()) return null;
  if (!log.transactionHash || !log.data || !/^0x[0-9a-fA-F]+$/.test(log.data)) return null;
  let value: bigint;
  try {
    value = BigInt(log.data);
  } catch {
    return null;
  }
  return {
    from: getAddress(padToAddress(log.topics[1]!)),
    to: getAddress(padToAddress(log.topics[2]!)),
    value,
    txHash: log.transactionHash.toLowerCase(),
    logIndex: parseInt(log.logIndex ?? '0x0', 16),
    blockNumber: parseInt(log.blockNumber ?? '0x0', 16),
  };
}

export interface ClassifiedTransfers {
  entries: (TransferLog & { confirmed: boolean })[];
  confirmedTotal: bigint;
  pendingTotal: bigint;
}

export function classifyTransfers(
  transfers: TransferLog[],
  recipient: string,
  latestBlock: number,
  confirmationsRequired: number,
): ClassifiedTransfers {
  const toLower = recipient.toLowerCase();
  const entries = transfers
    .filter((t) => t.to.toLowerCase() === toLower)
    .sort((a, b) => a.blockNumber - b.blockNumber || a.logIndex - b.logIndex)
    .map((t) => ({ ...t, confirmed: latestBlock - t.blockNumber + 1 >= confirmationsRequired }));
  let confirmedTotal = 0n;
  let pendingTotal = 0n;
  for (const e of entries) {
    if (e.confirmed) confirmedTotal += e.value;
    else pendingTotal += e.value;
  }
  return { entries, confirmedTotal, pendingTotal };
}

async function rpcCall(url: string, method: string, params: unknown[], fetchImpl: typeof fetch): Promise<unknown> {
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error('rpc http error');
  const data = (await res.json()) as { result?: unknown; error?: unknown };
  if (data.error) throw new Error('rpc error');
  return data.result;
}

export async function chainTip(urls: string[], fetchImpl: typeof fetch = fetch): Promise<number> {
  for (const url of urls) {
    try {
      const result = await rpcCall(url, 'eth_blockNumber', [], fetchImpl);
      if (typeof result === 'string') return parseInt(result, 16);
    } catch {
      continue;
    }
  }
  throw new Error('all rpc providers failed');
}

export async function fetchTransferLogsDual(
  urls: string[],
  tokenAddress: string,
  recipient: string,
  fromBlock: number,
  toBlock: number,
  fetchImpl: typeof fetch = fetch,
): Promise<{ transfers: TransferLog[]; providersAgree: boolean }> {
  const topic = '0x' + recipient.toLowerCase().replace('0x', '').padStart(64, '0');
  const params = [
    {
      address: tokenAddress,
      fromBlock: '0x' + fromBlock.toString(16),
      toBlock: '0x' + toBlock.toString(16),
      topics: [TRANSFER_TOPIC0, null, topic],
    },
  ];
  const results: TransferLog[][] = [];
  for (const url of urls) {
    try {
      const raw = await rpcCall(url, 'eth_getLogs', params, fetchImpl);
      const logs = Array.isArray(raw) ? (raw as RawLog[]) : [];
      const decoded = logs
        .map((l) => decodeTransferLog(l, tokenAddress))
        .filter((t): t is TransferLog => t !== null);
      results.push(decoded);
    } catch {
      results.push([]);
    }
  }
  if (results.length < 2) return { transfers: results[0] ?? [], providersAgree: false };
  const key = (t: TransferLog) => `${t.txHash}:${t.logIndex}:${t.value.toString()}`;
  const setA = new Set((results[0] ?? []).map(key));
  const setB = new Set((results[1] ?? []).map(key));
  const agree = setA.size === setB.size && [...setA].every((k) => setB.has(k));
  return { transfers: results[0] ?? [], providersAgree: agree };
}

export async function receiptSucceeded(urls: string[], txHash: string, fetchImpl: typeof fetch = fetch): Promise<boolean> {
  for (const url of urls) {
    try {
      const receipt = (await rpcCall(url, 'eth_getTransactionReceipt', [txHash], fetchImpl)) as {
        status?: string;
      } | null;
      if (receipt && receipt.status === '0x1') return true;
      if (receipt && receipt.status === '0x0') return false;
    } catch {
      continue;
    }
  }
  return false;
}

async function coinbaseBuyPrice(pair: string, fetchImpl: typeof fetch): Promise<number | null> {
  try {
    const res = await fetchImpl(`https://api.coinbase.com/v2/prices/${pair}/buy`);
    if (!res.ok) return null;
    const data = (await res.json()) as { data?: { amount?: string } };
    const n = parseFloat(data?.data?.amount ?? '');
    return Number.isFinite(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

export async function isDepegged(fetchImpl: typeof fetch = fetch): Promise<boolean> {
  const usdc = await coinbaseBuyPrice('USDC-USD', fetchImpl);
  const usdt = await coinbaseBuyPrice('USDT-USD', fetchImpl);
  if (usdc === null || usdt === null) return true;
  return Math.abs(usdc - 1) > 0.01 || Math.abs(usdt - 1) > 0.01;
}

export async function eurPerToken(symbol: TokenSymbol, fetchImpl: typeof fetch = fetch): Promise<number | null> {
  return coinbaseBuyPrice(`${symbol}-EUR`, fetchImpl);
}

export function eurCentsToBaseUnits(eurCents: number, eurPerTokenValue: number, decimals: number): bigint {
  const tokens = eurCents / 100 / eurPerTokenValue;
  return BigInt(Math.ceil(tokens * 10 ** decimals));
}

export function deriveDepositAddress(xpub: string, depositIndex: number): string {
  if (!Number.isSafeInteger(depositIndex) || depositIndex < 0 || depositIndex >= 2 ** 31) {
    throw new Error('invalid deposit index');
  }
  const node = HDKey.fromExtendedKey(xpub);
  const child = node.deriveChild(0).deriveChild(depositIndex);
  if (!child.publicKey) throw new Error('xpub derivation failed');
  const point = secp256k1.Point.fromHex(child.publicKey);
  const uncompressed = point.toRawBytes(false);
  const hash = keccak256(('0x' + Array.from(uncompressed.slice(1)).map((b) => b.toString(16).padStart(2, '0')).join('')) as Address);
  return getAddress('0x' + hash.slice(-40));
}

export type ScreeningDecision = 'clear' | 'blocked' | 'unknown';

export async function screenAddress(
  env: Env,
  address: string,
  fetchImpl: typeof fetch = fetch,
): Promise<ScreeningDecision> {
  if (!env.SCREENING_API_URL) return 'unknown';
  try {
    const res = await fetchImpl(env.SCREENING_API_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(env.SCREENING_API_KEY ? { Authorization: `Bearer ${env.SCREENING_API_KEY}` } : {}),
      },
      body: JSON.stringify({ address }),
    });
    if (!res.ok) return 'blocked';
    const data = (await res.json()) as { sanctioned?: boolean; blocked?: boolean; risk?: string; decision?: string };
    if (data.sanctioned === true || data.blocked === true) return 'blocked';
    if (typeof data.risk === 'string' && ['high', 'severe', 'critical'].includes(data.risk.toLowerCase())) return 'blocked';
    if (typeof data.decision === 'string' && data.decision.toLowerCase() !== 'clear' && data.decision.toLowerCase() !== 'allow') return 'blocked';
    if (data.sanctioned === false || data.blocked === false || typeof data.risk === 'string' || typeof data.decision === 'string') return 'clear';
    return 'blocked';
  } catch {
    return 'blocked';
  }
}
