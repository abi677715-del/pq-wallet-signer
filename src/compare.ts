import { SCHEMES } from './schemes.ts';
import { txHash } from './tx.ts';

export interface Row { scheme: string; quantumSafe: boolean; publicKey: number; secretKey: number; signature: number; signMs: number; verifyMs: number }

const time = (n: number, f: () => unknown) => { f(); const t = performance.now(); for (let i = 0; i < n; i++) f(); return (performance.now() - t) / n; };

/** Sizes in bytes and average milliseconds per signature and per check, for every scheme, on one sample transaction. */
export function compare(rounds = 20): Row[] {
  const hash = txHash({ chainId: 1, nonce: 0, to: '0x000000000000000000000000000000000000dEaD', value: 10n ** 18n });
  return Object.values(SCHEMES).map((s) => {
    const k = s.keygen();
    const sig = s.sign(hash, k.secretKey);
    const n = s.id === 'slh-dsa' ? Math.max(2, Math.floor(rounds / 10)) : rounds; // SLH-DSA signs slowly: fewer rounds
    return { scheme: s.name, quantumSafe: s.quantumSafe, publicKey: k.publicKey.length, secretKey: k.secretKey.length, signature: sig.length, signMs: time(n, () => s.sign(hash, k.secretKey)), verifyMs: time(rounds, () => s.verify(sig, hash, k.publicKey)) };
  });
}

/** The comparison as a Markdown table (for the README and the terminal). */
export function table(rows: Row[]): string {
  const ec = rows.find((r) => r.scheme.startsWith('ECDSA'))!;
  const head = '| Scheme | Quantum-safe | Public key | Signature | vs ECDSA | Sign | Verify |\n|---|:---:|---:|---:|---:|---:|---:|';
  const body = rows.map((r) => `| ${r.scheme} | ${r.quantumSafe ? '✅' : '❌'} | ${r.publicKey.toLocaleString('en-US')} B | ${r.signature.toLocaleString('en-US')} B | ${(r.signature / ec.signature).toFixed(0)}× | ${r.signMs.toFixed(2)} ms | ${r.verifyMs.toFixed(2)} ms |`);
  return [head, ...body].join('\n');
}
