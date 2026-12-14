#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { compare, table } from './compare.ts';
import { SCHEMES } from './schemes.ts';
import { txFromJson } from './tx.ts';
import { newWallet, signTx, verifySigned, type Signed, type Wallet } from './wallet.ts';

const HELP = `pqsign: sign blockchain transactions with post-quantum signatures

  pqsign keygen  --scheme <${Object.keys(SCHEMES).join('|')}> --out wallet.json
  pqsign sign    --wallet wallet.json --tx tx.json --out signed.json
  pqsign verify  --signed signed.json
  pqsign compare [--rounds 20]

tx.json: { "chainId": 1, "nonce": 0, "to": "0x…40 hex…", "value": "1000000000000000000" }`;

const args = process.argv.slice(2);
const cmd = args[0];
const opt = (name: string) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : undefined; };
const need = (name: string) => { const v = opt(name); if (!v) { console.error(`Missing --${name}\n\n${HELP}`); process.exit(2); } return v; };

try {
  if (cmd === 'keygen') {
    const w = newWallet(need('scheme'));
    writeFileSync(need('out'), JSON.stringify(w, null, 2), { mode: 0o600 }); // the secret key: readable by the owner only
    console.log(`New ${w.scheme} wallet ${w.address} saved to ${opt('out')} (keep it secret)`);
  } else if (cmd === 'sign') {
    const w = JSON.parse(readFileSync(need('wallet'), 'utf8')) as Wallet;
    const signed = signTx(w, txFromJson(readFileSync(need('tx'), 'utf8')));
    writeFileSync(need('out'), JSON.stringify(signed, null, 2));
    console.log(`Signed with ${w.scheme}: ${signed.signature.length / 2} byte signature, saved to ${opt('out')}`);
  } else if (cmd === 'verify') {
    const r = verifySigned(JSON.parse(readFileSync(need('signed'), 'utf8')) as Signed);
    console.log(r.valid ? '✔ valid signature' : `✘ not valid: ${r.reason}`);
    process.exit(r.valid ? 0 : 1);
  } else if (cmd === 'compare') {
    console.log(table(compare(Number(opt('rounds') ?? 20))));
  } else {
    console.log(HELP);
    process.exit(cmd ? 2 : 0);
  }
} catch (e) {
  console.error(`Error: ${(e as Error).message}`);
  process.exit(1);
}
