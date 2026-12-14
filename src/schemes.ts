import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

/** A signature scheme a wallet can use: make keys, sign a 32-byte transaction hash, check a signature. */
export interface Scheme {
  id: SchemeId;
  name: string;
  quantumSafe: boolean;
  /** Keys from a 32-byte seed (the same seed always gives the same keys), or from fresh randomness. */
  keygen(seed?: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array };
  sign(hash: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, hash: Uint8Array, publicKey: Uint8Array): boolean;
}
export type SchemeId = 'ecdsa' | 'ml-dsa' | 'slh-dsa' | 'hybrid';

// Each scheme signs with its own context string, so a signature made for one purpose is never valid for another (FIPS 204/205 contexts).
const CONTEXT = utf8ToBytes('pq-wallet-signer/v1');
const seed32 = (seed?: Uint8Array) => {
  const s = seed ?? randomBytes(32);
  if (s.length !== 32) throw new Error('seed must be 32 bytes');
  return s;
};
/** Stretches a 32-byte seed to `len` bytes for one purpose (Keccak-256 of tag, counter and seed). Different tags give unrelated outputs. */
function expand(seed: Uint8Array, tag: string, len: number): Uint8Array {
  const out: Uint8Array[] = [];
  for (let i = 0; out.length * 32 < len; i++) out.push(keccak_256(concatBytes(utf8ToBytes(`${tag}/${i}`), seed32(seed))));
  return concatBytes(...out).subarray(0, len);
}
const safe = (f: () => boolean) => { try { return f(); } catch { return false; } }; // a malformed signature or key is simply "not valid"

/** Today's blockchains: ECDSA on secp256k1 (Bitcoin, Ethereum). Broken by Shor's algorithm on a large quantum computer. */
export const ecdsa: Scheme = {
  id: 'ecdsa', name: 'ECDSA secp256k1', quantumSafe: false,
  keygen: (seed) => secp256k1.keygen(seed ? expand(seed, 'ecdsa', 48) : undefined), // the curve wants 48 bytes, to make a key without bias
  sign: (hash, sk) => secp256k1.sign(hash, sk, { prehash: false }), // the hash is already Keccak-256
  verify: (sig, hash, pk) => safe(() => secp256k1.verify(sig, hash, pk, { prehash: false })),
};

/** ML-DSA-65 (FIPS 204, from CRYSTALS-Dilithium): lattice-based, NIST security level 3. */
export const mlDsa: Scheme = {
  id: 'ml-dsa', name: 'ML-DSA-65 (FIPS 204)', quantumSafe: true,
  keygen: (seed) => ml_dsa65.keygen(seed ? seed32(seed) : undefined),
  sign: (hash, sk) => ml_dsa65.sign(hash, sk, { context: CONTEXT }),
  verify: (sig, hash, pk) => safe(() => ml_dsa65.verify(sig, hash, pk, { context: CONTEXT })),
};

/** SLH-DSA-SHA2-128s (FIPS 205, from SPHINCS+): hash-based, the most conservative choice; small keys, large and slow signatures. */
export const slhDsa: Scheme = {
  id: 'slh-dsa', name: 'SLH-DSA-SHA2-128s (FIPS 205)', quantumSafe: true,
  keygen: (seed) => slh_dsa_sha2_128s.keygen(seed ? expand(seed, 'slh-dsa', 48) : undefined), // SLH-DSA wants a 48-byte seed
  sign: (hash, sk) => slh_dsa_sha2_128s.sign(hash, sk, { context: CONTEXT }),
  verify: (sig, hash, pk) => safe(() => slh_dsa_sha2_128s.verify(sig, hash, pk, { context: CONTEXT })),
};

/**
 * Hybrid: ECDSA and ML-DSA together, and a signature is valid only if BOTH parts are. It stays safe while either scheme holds:
 * against a quantum computer (ML-DSA) and against a flaw found in the new lattice maths (ECDSA). This is how browsers and Signal
 * are moving today. Layout: [2-byte ECDSA length][ECDSA][ML-DSA]; the keys are the two keys joined, ECDSA first.
 */
const EC_SK = 32, EC_PK = 33;
export const hybrid: Scheme = {
  id: 'hybrid', name: 'Hybrid ECDSA + ML-DSA-65', quantumSafe: true,
  keygen: (seed) => {
    const s = seed32(seed);
    // two independent seeds from one: a leak of one key's seed says nothing about the other
    const a = ecdsa.keygen(keccak_256(concatBytes(utf8ToBytes('hybrid/ecdsa'), s)));
    const b = mlDsa.keygen(keccak_256(concatBytes(utf8ToBytes('hybrid/ml-dsa'), s)));
    return { secretKey: concatBytes(a.secretKey, b.secretKey), publicKey: concatBytes(a.publicKey, b.publicKey) };
  },
  sign: (hash, sk) => {
    const a = ecdsa.sign(hash, sk.subarray(0, EC_SK));
    const b = mlDsa.sign(hash, sk.subarray(EC_SK));
    return concatBytes(new Uint8Array([a.length >> 8, a.length & 255]), a, b);
  },
  verify: (sig, hash, pk) => safe(() => {
    if (sig.length < 2) return false;
    const n = (sig[0] << 8) | sig[1];
    if (sig.length < 2 + n) return false;
    const a = sig.subarray(2, 2 + n), b = sig.subarray(2 + n);
    return ecdsa.verify(a, hash, pk.subarray(0, EC_PK)) && mlDsa.verify(b, hash, pk.subarray(EC_PK));
  }),
};

export const SCHEMES: Record<SchemeId, Scheme> = { ecdsa, 'ml-dsa': mlDsa, 'slh-dsa': slhDsa, hybrid };
export function scheme(id: string): Scheme {
  const s = SCHEMES[id as SchemeId];
  if (!s) throw new Error(`Unknown scheme "${id}". Use one of: ${Object.keys(SCHEMES).join(', ')}`);
  return s;
}

/** A 20-byte address from any public key, the way Ethereum makes one (last 20 bytes of Keccak-256), with the scheme in front so two schemes never share an address. */
export const addressOf = (s: Scheme, publicKey: Uint8Array) => `0x${bytesToHex(keccak_256(concatBytes(utf8ToBytes(s.id + ':'), publicKey)).subarray(12))}`;
