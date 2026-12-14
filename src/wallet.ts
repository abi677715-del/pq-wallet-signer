import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { addressOf, scheme, type Scheme, type SchemeId } from './schemes.ts';
import { txFromJson, txHash, txToJson, type Transaction } from './tx.ts';

/** A wallet: one scheme and its key pair. The secret key never leaves the file it is saved in (written readable by the owner only). */
export interface Wallet { scheme: SchemeId; address: string; publicKey: string; secretKey: string }
/** A signed transaction: everything someone else needs to check it, and nothing secret. */
export interface Signed { scheme: SchemeId; address: string; publicKey: string; hash: string; signature: string; tx: unknown }

export function newWallet(id: string, seed?: Uint8Array): Wallet {
  const s = scheme(id);
  const k = s.keygen(seed);
  return { scheme: s.id, address: addressOf(s, k.publicKey), publicKey: bytesToHex(k.publicKey), secretKey: bytesToHex(k.secretKey) };
}

export function signTx(w: Wallet, tx: Transaction): Signed {
  const s = scheme(w.scheme);
  const hash = txHash(tx);
  const signature = s.sign(hash, hexToBytes(w.secretKey));
  return { scheme: s.id, address: w.address, publicKey: w.publicKey, hash: bytesToHex(hash), signature: bytesToHex(signature), tx: JSON.parse(txToJson(tx)) };
}

/**
 * Checks a signed transaction from scratch: the hash is worked out again from the transaction (never trusted from the file), the
 * address must belong to the public key, and the signature must be valid for that key.
 */
export function verifySigned(x: Signed): { valid: boolean; reason?: string } {
  let s: Scheme;
  try { s = scheme(x.scheme); } catch (e) { return { valid: false, reason: (e as Error).message }; }
  let tx: Transaction;
  try { tx = txFromJson(JSON.stringify(x.tx)); } catch (e) { return { valid: false, reason: `bad transaction: ${(e as Error).message}` }; }
  const hash = txHash(tx);
  if (bytesToHex(hash) !== x.hash) return { valid: false, reason: 'the hash does not match the transaction' };
  let pk: Uint8Array, sig: Uint8Array;
  try { pk = hexToBytes(x.publicKey); sig = hexToBytes(x.signature); } catch { return { valid: false, reason: 'public key or signature is not hex' }; }
  if (addressOf(s, pk) !== x.address.toLowerCase()) return { valid: false, reason: 'the address does not belong to this public key' };
  return s.verify(sig, hash, pk) ? { valid: true } : { valid: false, reason: 'the signature is not valid' };
}
