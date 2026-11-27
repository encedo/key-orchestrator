#!/usr/bin/env node
// Checks a KO1 ceremony record without the service:  node verify.mjs ko1-<cid>.json [--offline]
// --offline skips the device certificates (the one network call: the Encedo CA certificates).
import { readFileSync } from 'node:fs';
import { Attest, entropyToMnemonic } from './vendor/hem-sdk/hem-sdk.browser.js';
import { verifyRecord } from './core/verify.mjs';

const args = process.argv.slice(2);
const file = args.find((a) => !a.startsWith('--'));
if (!file) { console.error('usage: node verify.mjs <record.json> [--offline]'); process.exit(2); }
const rec = JSON.parse(readFileSync(file, 'utf8'));
const r = await verifyRecord(rec, { Attest, attest: args.includes('--offline') ? null : new Attest(), entropyToMnemonic });

const mark = (ok) => (ok === true ? 'ok  ' : ok === false ? 'FAIL' : '--  ');
for (const c of r.checks) {
  console.log(`${mark(c.ok)}  ${c.title.padEnd(18)} ${c.sub}`);
  for (const p of c.problems) console.log(`        ✗ ${p}`);
  for (const n of c.notes) console.log(`        · ${n}`);
}
if (r.words) console.log(`\nwords   ${r.words.join(' ')}`);
console.log(r.ok ? `\nVALID   ${rec.result?.kid} in ${rec.P?.n} modules` : '\nINVALID');
process.exit(r.ok ? 0 : 1);
