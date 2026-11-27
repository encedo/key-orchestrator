// Step 3, negative cases on the playground:
//  A  a ceremony that is not a trial refuses the playground modules (test key, no fw_cid);
//  B  one participant does not confirm the fingerprint -> every participant stops, the keys are listed.
// Run: node trial/06-negative.mjs > trial/06-negative.out.txt
import { HEM, Attest, entropyToMnemonic } from '../../hem-sdk-js/hem-sdk.js';
import { URLS, USER } from './instances.mjs';
import { makeParams } from '../core/ko1.mjs';
import { Participant } from '../core/ceremony.mjs';
import { MemoryBoard } from '../core/board-memory.mjs';

const attestSvc = new Attest();

async function ceremony(name, n, accept, decline = 0) {
  console.log(`\n== ${name}`);
  const board = new MemoryBoard();
  const people = URLS.slice(0, n).map((url, i) => {
    const hem = new HEM(url);
    return new Participant({
      hem, Attest, attestSvc, entropyToMnemonic, board,
      authorize: (scopes) => hem.authorizePassword(USER, scopes),
      confirm: async () => i + 1 !== decline,
      onState: (s, info) => { if (s === 'stopped') console.log(`  [${i + 1}] stopped: ${info.reason}\n      left in the module: ${info.left.map((k) => k.what).join(', ')}`); },
    });
  });
  const P = makeParams({ n, result: { type: 'AES256', label: `KO negative ${n}` }, accept, origin: 'https://orchestrator.encedo.com' });
  const link = await people[0].open(P);
  for (const p of people.slice(1)) { await p.join(link); await p.accept(); }
  const out = await Promise.allSettled(people.map((p) => p.run()));
  console.log(`  outcome: ${out.map((o) => (o.status === 'fulfilled' ? 'sealed' : `${o.reason.code}`)).join(', ')}`);
}

await ceremony('A: not a trial, hard only, on playground modules', 2, { levels: ['hard'] });
await ceremony('B: seat 3 does not confirm the fingerprint', 3, { levels: ['soft'], trial: true }, 3);
