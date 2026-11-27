// Step 1 probe on two instances: what create / derive / attest / HPKE answer on the playground.
// Run: node trial/02-probe.mjs > trial/02-probe.out.txt
import { HEM, Attest } from '../../hem-sdk-js/hem-sdk.js';
import { URLS, USER } from './instances.mjs';

const hex = (b) => Buffer.from(b).toString('hex');
const sha256 = async (...parts) => new Uint8Array(await crypto.subtle.digest('SHA-256', Buffer.concat(parts.map((p) => Buffer.from(p)))));
const tag = `probe-${Date.now().toString(36)}`;
const aud = `ko1:${tag}`;
const attestSvc = new Attest();

async function attestKey(hem, token, kid, label) {
  const { request, state } = await Attest.prepare({ aud, kid, includeMetadata: true });
  const jwt = await hem.attest(token, request);
  const local = await Attest.verify(jwt, state);
  const { crt } = await hem.getAttestation(token);
  const remote = await attestSvc.validate(jwt, { crt });
  const c = local.claims;
  console.log(`  [${label}] local ok=${local.ok} failed=${local.failed.join(',') || '-'}  remote=${JSON.stringify(remote)}`);
  console.log(`    skid=${local.skid}`);
  console.log(`    device=${JSON.stringify(c.device)}`);
  console.log(`    key=${JSON.stringify({ kid: c.key?.kid, type: c.key?.type, modes: c.key?.modes, properties: c.key?.properties, label: c.key?.label })}`);
  console.log(`    auth=${JSON.stringify(c.auth)}`);
  return { jwt, local, remote };
}

const mods = [];
for (const url of URLS.slice(0, 2)) {
  const hem = new HEM(url);
  const v = await hem.getVersion();
  console.log(`\n== ${url}  fwv=${v.fwv}  hwv=${v.hwv}`);
  const t1 = await hem.authorizePassword(USER, 'keymgmt:gen');
  const s = await hem.createKeyPair(t1, `KO session ${tag}`, 'CURVE448', { descr: `KO1:S:${tag}`, returnPubkey: true });
  const m = await hem.createKeyPair(t1, `KO pq ${tag}`, 'MLKEM768', { descr: `KO1:Q:${tag}`, mode: 'HPKE', returnPubkey: true });
  console.log(`  session kid=${s.kid} flags=${s.flags} pub=${s.pubkey?.length} B`);
  console.log(`  mlkem   kid=${m.kid} flags=${m.flags} pub=${m.pubkey?.length} B`);
  const t2 = await hem.authorizePassword(USER, ['keymgmt:gen', `keymgmt:use:${s.kid}`, `keymgmt:use:${m.kid}`]);
  await attestKey(hem, t2, s.kid, 'session');
  await attestKey(hem, t2, m.kid, 'mlkem');
  mods.push({ url, hem, s, m, t2 });
}

// Derive one shared X448 node key in both modules.
const [A, B] = mods;
const salt = await sha256('KO1/node', tag);
console.log('\n== derive CURVE448 from the pair');
const dA = await A.hem.deriveKey(A.t2, `KO node ${tag} 1`, 'CURVE448', A.s.kid, { pubkey: B.s.pubkey, hkdfSalt: salt, descr: `KO1:N:${tag}`, returnPubkey: true });
const dB = await B.hem.deriveKey(B.t2, `KO node ${tag} 1`, 'CURVE448', B.s.kid, { pubkey: A.s.pubkey, hkdfSalt: salt, descr: `KO1:N:${tag}`, returnPubkey: true });
console.log(`  A kid=${dA.kid} flags=${dA.flags}`);
console.log(`  B kid=${dB.kid} flags=${dB.flags}`);
console.log(`  same kid: ${dA.kid === dB.kid}   same pubkey: ${hex(dA.pubkey) === hex(dB.pubkey)}`);
const tA = await A.hem.authorizePassword(USER, ['keymgmt:gen', `keymgmt:use:${dA.kid}`]);
await attestKey(A.hem, tA, dA.kid, 'node A');

// HPKE with ML-KEM-768: A seals 32 B to B's key, B opens.
console.log('\n== HPKE MLKEM768 A -> B');
const S = await A.hem.random(A.t2, 32);
const info = Buffer.from(`KO1/pq${tag}`);
const aad = await sha256('aad', tag);
const sealed = await A.hem.hpkeSeal(A.t2, { pubkey: B.m.pubkey, kem: 'MLKEM768' }, S, { info, aad });
console.log(`  suite=${sealed.suite} kem=${sealed.kem} kdf=${sealed.kdf} aead=${sealed.aead} enc=${sealed.enc.length} B ct=${sealed.ct.length} B`);
const opened = await B.hem.hpkeOpen(B.t2, B.m.kid, sealed.enc, sealed.ct, { info, aad });
console.log(`  opened equals sent: ${hex(opened) === hex(S)}`);

console.log(`\nkeys left in the modules carry the label tag ${tag}`);
