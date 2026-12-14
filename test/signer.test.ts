import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { ecdsa, hybrid, mlDsa, SCHEMES } from '../src/schemes.ts';
import { encodeTx, txFromJson, txHash, txToJson, type Transaction } from '../src/tx.ts';
import { newWallet, signTx, verifySigned } from '../src/wallet.ts';

const TX: Transaction = { chainId: 1, nonce: 7, to: '0x000000000000000000000000000000000000dEaD', value: 10n ** 18n };
const seed = (n: number) => new Uint8Array(32).fill(n);

describe('every scheme', () => {
  for (const s of Object.values(SCHEMES)) {
    it(`${s.name}: signs, verifies, and refuses a changed transaction or the wrong key`, () => {
      const w = newWallet(s.id, seed(1));
      const signed = signTx(w, TX);
      assert.deepEqual(verifySigned(signed), { valid: true });
      // the amount changed after signing: the hash no longer matches
      assert.equal(verifySigned({ ...signed, tx: { ...(signed.tx as object), value: '2000000000000000000' } }).valid, false);
      // the hash changed too, to match: the signature is then for another transaction
      const other = { ...TX, value: 2n * 10n ** 18n };
      assert.equal(verifySigned({ ...signed, tx: JSON.parse(txToJson(other)), hash: Buffer.from(txHash(other)).toString('hex') }).reason, 'the signature is not valid');
      // someone else's key and address: still not valid
      const mallory = newWallet(s.id, seed(2));
      assert.equal(verifySigned({ ...signed, publicKey: mallory.publicKey, address: mallory.address }).valid, false);
      // a key that does not belong to the address
      assert.equal(verifySigned({ ...signed, publicKey: mallory.publicKey }).reason, 'the address does not belong to this public key');
    });
  }
  it('the same seed always gives the same wallet; another seed another one', () => {
    for (const s of Object.values(SCHEMES)) {
      assert.equal(newWallet(s.id, seed(3)).address, newWallet(s.id, seed(3)).address);
      assert.notEqual(newWallet(s.id, seed(3)).address, newWallet(s.id, seed(4)).address);
    }
  });
  it('one key never has the same address under two schemes', () => {
    const addrs = Object.values(SCHEMES).map((s) => newWallet(s.id, seed(5)).address);
    assert.equal(new Set(addrs).size, addrs.length);
  });
  it('a garbled signature is simply "not valid", never a crash', () => {
    for (const s of Object.values(SCHEMES)) {
      const k = s.keygen(seed(6));
      const h = txHash(TX);
      const sig = s.sign(h, k.secretKey);
      const bad = sig.slice(); bad[bad.length >> 1] ^= 1;
      assert.equal(s.verify(bad, h, k.publicKey), false);
      assert.equal(s.verify(new Uint8Array(0), h, k.publicKey), false);
      assert.equal(s.verify(sig.subarray(0, 10), h, k.publicKey), false);
    }
  });
});

describe('hybrid ECDSA + ML-DSA', () => {
  const h = txHash(TX);
  const k = hybrid.keygen(seed(9));
  const sig = hybrid.sign(h, k.secretKey);
  const ecLen = (sig[0] << 8) | sig[1];
  it('is valid only when both halves are', () => {
    assert.equal(hybrid.verify(sig, h, k.publicKey), true);
    // the ECDSA half replaced by a forgery (say, a quantum attacker): refused, ML-DSA still protects it
    const forgedEc = sig.slice(); forgedEc[2 + 5] ^= 1;
    assert.equal(hybrid.verify(forgedEc, h, k.publicKey), false);
    // the ML-DSA half broken (say, a flaw found in lattices): refused, ECDSA still protects it
    const forgedPq = sig.slice(); forgedPq[2 + ecLen + 100] ^= 1;
    assert.equal(hybrid.verify(forgedPq, h, k.publicKey), false);
  });
  it('the halves on their own are the plain ECDSA and ML-DSA signatures of the two halves of the key', () => {
    const ecSig = sig.subarray(2, 2 + ecLen), pqSig = sig.subarray(2 + ecLen);
    assert.equal(ecdsa.verify(ecSig, h, k.publicKey.subarray(0, 33)), true);
    assert.equal(mlDsa.verify(pqSig, h, k.publicKey.subarray(33)), true);
  });
});

describe('transactions', () => {
  it('encode the same way every time, whatever the case of the address', () => {
    assert.deepEqual(encodeTx(TX), encodeTx({ ...TX, to: TX.to.toLowerCase() }));
    assert.notDeepEqual(encodeTx(TX), encodeTx({ ...TX, chainId: 56 })); // a signature for one chain is not one for another
  });
  it('survive a trip through JSON, big values included', () => {
    const big = { ...TX, value: 123456789012345678901234567890n, data: '0xa9059cbb' };
    assert.deepEqual(txFromJson(txToJson(big)), big);
  });
  it('refuse bad fields with a plain message', () => {
    assert.throws(() => encodeTx({ ...TX, to: '0x1234' }), /to must be an address/);
    assert.throws(() => encodeTx({ ...TX, value: -1n }), /value must be zero or more/);
    assert.throws(() => encodeTx({ ...TX, nonce: 1.5 }), /nonce/);
    assert.throws(() => encodeTx({ ...TX, data: '0xzz' }), /data must be/);
  });
});
