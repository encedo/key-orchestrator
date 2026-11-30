// Step 4: the same ceremony through the contact box over HTTP, with the device gate on.
// Starts the server in this process on a free port. Run: node trial/07-ceremony-http.mjs <n>
process.env.KO_GATE ??= 'on';
process.env.KO_TRIAL ??= 'on';
const { server } = await import('../server/server.mjs');
const { HEM, Attest, entropyToMnemonic } = await import('../../hem-sdk-js/hem-sdk.js');
const { URLS, USER } = await import('./instances.mjs');
const { makeParams } = await import('../core/ko1.mjs');
const { Participant } = await import('../core/ceremony.mjs');
const { HttpBoard } = await import('../core/board-http.mjs');

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
const n = Number(process.argv[2] ?? 3);
const attestSvc = new Attest();
const t0 = Date.now();

console.log(`== KO1 over HTTP ${base}, n=${n}`);
const people = URLS.slice(0, n).map((url, i) => {
  const hem = new HEM(url);
  return new Participant({
    hem, Attest, attestSvc, entropyToMnemonic, board: new HttpBoard(base),      // one client per participant, as in separate browsers
    authorize: (scopes) => hem.authorizePassword(USER, scopes),
    confirm: async () => true,
    onState: (s, info) => { if (['seated', 'sealed', 'stopped'].includes(s)) console.log(`  ${((Date.now() - t0) / 1000).toFixed(1)}s [${i + 1}] ${s} ${JSON.stringify(info).slice(0, 140)}`); },
  });
});

// The gate refuses a seat without a device attestation.
const bare = await fetch(`${base}/api/v1/c`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ cid: 'ab'.repeat(16), n: 2 }) });
console.log(`  seat without an attestation: HTTP ${bare.status} ${(await bare.json()).error}`);

const P = makeParams({ n, result: { type: 'ED25519', label: `KO http n${n}` }, accept: { levels: ['soft'], trial: true }, origin: base });
const link = await people[0].open(P);
for (const p of people.slice(1)) { await p.join(link); await p.accept(); }
const records = await Promise.all(people.map((p) => p.run()));
const st = await new HttpBoard(base).status(P.cid);
console.log(`\nresult kid ${records[0].result.kid}, same in all: ${new Set(records.map((r) => r.result.kid)).size === 1}, pubkey ${records[0].result.pubkey}`);
console.log(`server saw: ${JSON.stringify(st)}`);
server.close();
process.exit(0);
