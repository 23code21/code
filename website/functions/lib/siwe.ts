import { createPublicClient, getAddress, http, recoverMessageAddress, type Address, type Hex } from 'viem';
import { verifyMessage } from 'viem/actions';

export const SIWE_STATEMENT = 'Sign in to code.';
export const SIWE_CHAIN_IDS = [1, 10, 8453, 42161, 137] as const;

export interface SiweBuildInput {
  domain: string;
  address: string;
  uri: string;
  chainId: number;
  nonce: string;
  issuedAt: string;
  expirationTime: string;
}

export function buildSiweMessage(input: SiweBuildInput): string {
  return [
    `${input.domain} wants you to sign in with your Ethereum account:`,
    input.address,
    '',
    SIWE_STATEMENT,
    '',
    `URI: ${input.uri}`,
    'Version: 1',
    `Chain ID: ${input.chainId}`,
    `Nonce: ${input.nonce}`,
    `Issued At: ${input.issuedAt}`,
    `Expiration Time: ${input.expirationTime}`,
  ].join('\n');
}

export interface SiweParsed {
  domain: string;
  address: string;
  uri: string;
  chainId: number;
  nonce: string;
  issuedAt: string;
  expirationTime: string;
}

const SIWE_RE =
  /^([^\n]+) wants you to sign in with your Ethereum account:\n(0x[0-9a-fA-F]{40})\n\nSign in to code\.\n\nURI: ([^\n]+)\nVersion: 1\nChain ID: (\d+)\nNonce: ([A-Za-z0-9]{8,64})\nIssued At: ([^\n]+)\nExpiration Time: ([^\n]+)$/;

export function parseSiweMessage(message: string): SiweParsed | null {
  const m = SIWE_RE.exec(message);
  if (!m) return null;
  const address = m[2]!;
  let checksummed: string;
  try {
    checksummed = getAddress(address);
  } catch {
    return null;
  }
  if (checksummed !== address) return null;
  return {
    domain: m[1]!,
    address,
    uri: m[3]!,
    chainId: parseInt(m[4]!, 10),
    nonce: m[5]!,
    issuedAt: m[6]!,
    expirationTime: m[7]!,
  };
}

export async function verifySiweSignature(
  address: string,
  message: string,
  signature: string,
  rpcUrl?: string,
): Promise<boolean> {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) return false;
  const addr = address as Address;
  const sig = signature as Hex;
  try {
    const recovered = await recoverMessageAddress({ message, signature: sig });
    if (recovered.toLowerCase() === addr.toLowerCase()) return true;
  } catch {
    // fall through to contract-wallet verification
  }
  if (!rpcUrl) return false;
  try {
    const client = createPublicClient({ transport: http(rpcUrl) });
    return await verifyMessage(client, { address: addr, message, signature: sig });
  } catch {
    return false;
  }
}
