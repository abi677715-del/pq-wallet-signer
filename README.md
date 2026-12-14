<h1 align="center">🔐 pq-wallet-signer</h1>
<p align="center"><b>Sign blockchain transactions with post-quantum signatures, and see what it costs.</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/ML--DSA-FIPS%20204-22d3ee?style=for-the-badge" alt="ML-DSA FIPS 204">
  <img src="https://img.shields.io/badge/SLH--DSA-FIPS%20205-a855f7?style=for-the-badge" alt="SLH-DSA FIPS 205">
  <img src="https://img.shields.io/badge/Hybrid-ECDSA%20%2B%20ML--DSA-86efac?style=for-the-badge" alt="Hybrid ECDSA + ML-DSA">
  <img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript">
</p>

Bitcoin and Ethereum sign every transaction with **ECDSA on secp256k1**. A large quantum computer running **Shor's algorithm** could work out a private key from its public key, and every coin at an exposed address would be at risk. This project signs the same kind of transaction with the **NIST post-quantum standards published in 2024**, and with a **hybrid** that needs both the old and the new signature to agree, then measures the price in bytes and milliseconds.

## The four schemes

| Scheme | What it is |
|---|---|
| **ECDSA secp256k1** | Today's blockchains. Small and fast, **not** quantum-safe. |
| **ML-DSA-65** (FIPS 204) | Lattice-based, from CRYSTALS-Dilithium. NIST's main post-quantum signature, security level 3. |
| **SLH-DSA-SHA2-128s** (FIPS 205) | Hash-based, from SPHINCS+. Relies only on SHA-2: the most conservative choice. |
| **Hybrid ECDSA + ML-DSA-65** | Both signatures; valid only if **both** check. Safe while *either* holds: against a quantum computer, and against a flaw found later in the new lattice maths. This is how browsers and Signal are migrating. |

## What it costs (measured on one machine; run `npm run compare` on yours)

| Scheme | Quantum-safe | Public key | Signature | vs ECDSA | Sign | Verify |
|---|:---:|---:|---:|---:|---:|---:|
| ECDSA secp256k1 | ❌ | 33 B | 64 B | 1× | 1.00 ms | 2.18 ms |
| ML-DSA-65 (FIPS 204) | ✅ | 1,952 B | 3,309 B | 52× | 8.79 ms | 2.32 ms |
| SLH-DSA-SHA2-128s (FIPS 205) | ✅ | 32 B | 7,856 B | 123× | 1905.97 ms | 1.59 ms |
| Hybrid ECDSA + ML-DSA-65 | ✅ | 1,985 B | 3,375 B | 53× | 8.01 ms | 3.34 ms |

**What the numbers say:**
- Post-quantum signatures are **50–120× bigger** than ECDSA. On a blockchain that is block space and fees, which is why chains are looking at signature aggregation, account abstraction and storing proofs off-chain.
- **Checking** a post-quantum signature is about as fast as checking ECDSA, which matters most, since every node checks every transaction.
- **ML-DSA** is the practical choice for wallets. **SLH-DSA** signs very slowly but rests only on a hash function, a good emergency backup key.

## Use it

Requires Node.js 22.18 or newer (it runs the TypeScript directly).

```bash
npm install
```

```bash
node src/cli.ts keygen --scheme hybrid --out wallet.json
```

```bash
node src/cli.ts sign --wallet wallet.json --tx tx.json --out signed.json
```

```bash
node src/cli.ts verify --signed signed.json
```

```bash
npm run compare
```

`tx.json` looks like `{ "chainId": 1, "nonce": 0, "to": "0x…", "value": "1000000000000000000" }`. Schemes: `ecdsa`, `ml-dsa`, `slh-dsa`, `hybrid`.

## How it is built

- **One transaction encoding**, with a version tag and the chain id inside, so the same transaction always gives the same bytes and a signature for one chain cannot be replayed on another. Hashed with **Keccak-256**, as on Ethereum.
- **Context strings** (FIPS 204/205) on every post-quantum signature, so a signature made here is never valid for anything else.
- **Addresses** are the last 20 bytes of Keccak-256 of the public key, with the scheme mixed in, so one key never has the same address under two schemes.
- **Verification starts from scratch**: the hash is worked out again from the transaction, the address must belong to the key, and only then is the signature checked. A malformed signature is just "not valid", never a crash.
- **Wallet files** are written readable by their owner only, and `.gitignore` keeps them out of git.
- Built on the audited, dependency-free [`@noble`](https://paulmillr.com/noble/) libraries, with exact versions pinned.

## Tests

```bash
npm test
```

12 tests: every scheme signs and verifies; a changed amount, another chain, the wrong key or a key that does not match the address are all refused; garbled signatures never crash; a hybrid signature with **either** half forged is refused; and transactions survive JSON with very large values.

## Disclaimer

This is a learning and research project, not an audited wallet. Do not use it to hold real funds.

## License

MIT © 2026 Hav Tsegayea
