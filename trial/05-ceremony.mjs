// Step 3: a whole KO1 ceremony without a browser, on the playground instances, in-memory board.
// Run: node trial/05-ceremony.mjs <n> [resultType] [mode]     e.g.  node trial/05-ceremony.mjs 5 AES256
// KO_PRIVACY=on: privacy mode (device certificates checked locally, not by attest.encedo.com)
import { writeFileSync, mkdirSync } from 'node:fs';
import { HEM, Attest, entropyToMnemonic } from '../../hem-sdk-js/hem-sdk.js';
import { URLS, USER } from './instances.mjs';
import { makeParams } from '../core/ko1.mjs';
import { Participant } from '../core/ceremony.mjs';
import { MemoryBoard } from '../core/board-memory.mjs';

const n = Number(process.argv[2] ?? 3);
const type = process.argv[3] ?? 'AES256';
const mode = process.argv[4] ?? null;   // e.g. ECDH,ExDSA for ED25519 or a NIST curve
const board = new MemoryBoard();
const attestSvc = new Attest();
const t0 = Date.now();
const ms = () => `${((Date.now() - t0) / 1000).toFixed(1)}s`;

const people = URLS.slice(0, n).map((url, i) => {
  const hem = new HEM(url);
  let logins = 0;
  const p = new Participant({
    hem, Attest, attestSvc, entropyToMnemonic, board,
    authorize: (scopes, why) => { logins++; return hem.authorizePassword(USER, scopes); },
    confirm: async (view) => { console.log(`  [${i + 1}] fingerprint: ${view.words.join(' ')}`); return true; },
    onState: (s, info) => console.log(`  ${ms()} [${i + 1}] ${s} ${Object.keys(info).length ? JSON.stringify(info).slice(0, 160) : ''}`),
  });
  p.logins = () => logins;
  return p;
});

const P = makeParams({ n, result: { type, label: `KO trial ${type} n${n}`, descr: 'KO1 trial on hem-playground', ...(mode ? { mode } : {}) },
  accept: { levels: ['soft'], trial: true, privacy: process.env.KO_PRIVACY === 'on' }, origin: 'https://orchestrator.encedo.com' });
console.log(`== KO1 n=${n} result=${type} cid=${P.cid}`);

const link = await people[0].open(P);
console.log(`  link ${link.replace(/#.*/, '#…')}`);
for (const p of people.slice(1)) { await p.join(link); await p.accept(); }
const records = await Promise.all(people.map((p) => p.run()));

const kids = new Set(records.map((r) => r.result.kid));
const words = new Set(records.map((r) => r.words.join(' ')));
console.log(`\nresult kid: ${[...kids].join(', ')}   same in all ${n}: ${kids.size === 1}`);
console.log(`fingerprint the same everywhere: ${words.size === 1}`);
console.log(`chains: ${records.map((r) => `seat ${r.chain.seat}: ${r.chain.keys.map((k) => k.of).join(' > ')}`).join(' | ')}`);
console.log(`logins per participant: ${people.map((p) => p.logins()).join(', ')}   time ${ms()}`);
mkdirSync(new URL('./records/', import.meta.url), { recursive: true });
const file = new URL(`./records/${P.cid}.json`, import.meta.url);
writeFileSync(file, JSON.stringify(records[0], null, 1));
console.log(`record: trial/records/${P.cid}.json`);
