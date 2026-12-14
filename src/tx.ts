import { keccak_256 } from '@noble/hashes/sha3.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';

/** A blockchain transaction, kept simple: who it goes to, how much, and on which chain. */
export interface Transaction {
  chainId: number;
  nonce: number;
  to: string; // 0x + 40 hex characters
  value: bigint; // in the chain's smallest unit (wei, satoshi...)
  data?: string; // 0x-prefixed hex, optional call data
}

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HEX = /^0x([0-9a-fA-F]{2})*$/;

/** Checks a transaction and throws a plain message when something is wrong. */
export function checkTx(tx: Transaction): void {
  if (!Number.isSafeInteger(tx.chainId) || tx.chainId <= 0) throw new Error('chainId must be a positive whole number');
  if (!Number.isSafeInteger(tx.nonce) || tx.nonce < 0) throw new Error('nonce must be a whole number, zero or more');
  if (!ADDRESS.test(tx.to)) throw new Error('to must be an address: 0x followed by 40 hex characters');
  if (typeof tx.value !== 'bigint' || tx.value < 0n) throw new Error('value must be zero or more');
  if (tx.data !== undefined && !HEX.test(tx.data)) throw new Error('data must be 0x-prefixed hex');
}

/**
 * The exact bytes that are signed. Fixed field order, numbers as decimal strings, addresses lower-cased, and a domain tag, so the
 * same transaction always gives the same bytes and a signature for one chain or purpose cannot be replayed on another.
 */
export function encodeTx(tx: Transaction): Uint8Array {
  checkTx(tx);
  const fields = ['pq-wallet-signer/tx/v1', String(tx.chainId), String(tx.nonce), tx.to.toLowerCase(), tx.value.toString(10), (tx.data ?? '0x').toLowerCase()];
  return utf8ToBytes(fields.join('\n'));
}

/** The 32-byte transaction hash (Keccak-256, as Ethereum uses). */
export const txHash = (tx: Transaction): Uint8Array => keccak_256(encodeTx(tx));

/** JSON cannot hold a bigint: value is written as a decimal string. */
export const txToJson = (tx: Transaction) => JSON.stringify({ ...tx, value: tx.value.toString(10) }, null, 2);
export function txFromJson(text: string): Transaction {
  const o = JSON.parse(text) as Record<string, unknown>;
  const tx: Transaction = { chainId: Number(o.chainId), nonce: Number(o.nonce), to: String(o.to), value: BigInt(String(o.value)), ...(o.data !== undefined ? { data: String(o.data) } : {}) };
  checkTx(tx);
  return tx;
}
