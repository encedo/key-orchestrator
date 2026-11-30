#!/usr/bin/env node
// Checks a KO1 ceremony record without the service:  node verify.mjs ko1-<cid>.json [--privacy|--offline]
// By default each module is checked by attest.encedo.com (certificate path, registry, revocation).
// --privacy  checks the device certificates here, up to the pinned Encedo root and against the Encedo
//            CRLs: only the CA certificates and the CRLs are fetched (pki.encedo.com), attest.encedo.com is not asked.
// --offline  no network at all: the device check is skipped.
import { readFileSync } from 'node:fs';
import { Attest, entropyToMnemonic } from './vendor/hem-sdk/hem-sdk.browser.js';
import { verifyRecord } from './core/verify.mjs';

const args = process.argv.slice(2);
const file = args.find((a) => !a.startsWith('--'));
if (!file) { console.error('usage: node verify.mjs <record.json> [--privacy|--offline]'); process.exit(2); }
const rec = JSON.parse(readFileSync(file, 'utf8'));
const r = await verifyRecord(rec, { Attest, attest: args.includes('--offline') ? null : new Attest(), privacy: args.includes('--privacy'), entropyToMnemonic });

const mark = (ok) => (ok === true ? 'ok  ' : ok === false ? 'FAIL' : '--  ');
for (const c of r.checks) {
  console.log(`${mark(c.ok)}  ${c.title.padEnd(18)} ${c.sub}`);
  for (const p of c.problems) console.log(`        ✗ ${p}`);
  for (const n of c.notes) console.log(`        · ${n}`);
}
if (r.words) console.log(`\nwords   ${r.words.join(' ')}`);
console.log(r.ok ? `\nVALID   ${rec.result?.kid} in ${rec.P?.n} modules` : '\nINVALID');
process.exit(r.ok ? 0 : 1);
