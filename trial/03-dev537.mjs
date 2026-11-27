// Step 2: reproduce DEV-537 on the playground (R&D instances 1..3, no raw_ecdh_enabled policy).
// Tree ((1,2),3): modules 1 and 2 share node key w12; the next level is derive(w12, pub(M3)).
// Check: module 1 derives w12 again with mode ECDH_RAW -> same KID; its raw ECDH with pub(M3)
// reproduces the key module 2 derives honestly from w12 and pub(M3).
// Run: node trial/03-dev537.mjs > trial/03-dev537.out.txt
import { hkdfSync, createHash } from 'node:crypto';
import { HEM, HemError } from '../../hem-sdk-js/hem-sdk.js';
import { URLS, USER } from './instances.mjs';

const hex = (b) => Buffer.from(b).toString('hex');
const tag = `d537-${Date.now().toString(36)}`;
const sha256 = (s) => createHash('sha256').update(s).digest();
const [h1, h2, h3] = URLS.slice(0, 3).map((u) => new HEM(u));

const gen = (h) => h.authorizePassword(USER, 'keymgmt:gen');
const M = [];
for (const h of [h1, h2, h3]) M.push(await h.createKeyPair(await gen(h), `KO session ${tag}`, 'CURVE448', { returnPubkey: true }));
console.log(`session keys: ${M.map((k) => k.kid).join(' ')}  flags ${M[0].flags}`);

// Round 1: w12 in modules 1 and 2.
const s12 = sha256(`KO1/node ${tag} 12`);
const t1 = await h1.authorizePassword(USER, ['keymgmt:gen', `keymgmt:use:${M[0].kid}`]);
const t2 = await h2.authorizePassword(USER, ['keymgmt:gen', `keymgmt:use:${M[1].kid}`]);
const w1 = await h1.deriveKey(t1, `KO node ${tag}`, 'CURVE448', M[0].kid, { pubkey: M[1].pubkey, hkdfSalt: s12, returnPubkey: true });
const w2 = await h2.deriveKey(t2, `KO node ${tag}`, 'CURVE448', M[1].kid, { pubkey: M[0].pubkey, hkdfSalt: s12, returnPubkey: true });
console.log(`w12: module1 ${w1.kid} ${w1.flags}   module2 ${w2.kid} ${w2.flags}   same=${w1.kid === w2.kid}`);

// Raw ECDH on the honest w12 is refused.
const u1 = await h1.authorizePassword(USER, [`keymgmt:use:${w1.kid}`, 'keymgmt:gen', 'keymgmt:del', `keymgmt:use:${M[0].kid}`]);
try { await h1.ecdh(u1, w1.kid, { pubkey: M[2].pubkey }); console.log('raw ecdh on w12: 200 (unexpected)'); }
catch (e) { console.log(`raw ecdh on w12: ${e instanceof HemError ? e.code : e.message} (expected 403)`); }

// Round 2, honest, in module 2: the next-level key as AES256 (KID = SHA-1 of the secret).
const sRoot = sha256(`KO1/root ${tag}`);
const t2b = await h2.authorizePassword(USER, ['keymgmt:gen', `keymgmt:use:${w2.kid}`]);
const k2 = await h2.deriveKey(t2b, `KO result ${tag}`, 'AES256', w2.kid, { pubkey: M[2].pubkey, hkdfSalt: sRoot });
console.log(`result in module 2: ${k2.kid} ${k2.flags}`);

// Module 1: delete w12, derive it again with mode ECDH_RAW, read raw Z with pub(M3).
await h1.deleteKey(u1, w1.kid);
const w1r = await h1.deriveKey(u1, `KO node ${tag} raw`, 'CURVE448', M[0].kid, { pubkey: M[1].pubkey, hkdfSalt: s12, mode: 'ECDH_RAW', returnPubkey: true });
console.log(`w12 again with ECDH_RAW: ${w1r.kid} ${w1r.flags}   same KID as before=${w1r.kid === w1.kid}   same pubkey=${hex(w1r.pubkey) === hex(w1.pubkey)}`);
const z = await h1.ecdh(u1, w1r.kid, { pubkey: M[2].pubkey });
console.log(`raw ecdh on the re-derived w12: ${z.length} B`);

// Outside the module: HKDF-SHA512(Z, sRoot, info) -> 32 B; its KID vs module 2's result.
const okm = Buffer.from(hkdfSync('sha512', z, sRoot, 'encedo-derive:v1:aes256', 32));
const kid = createHash('sha1').update(okm).digest().subarray(0, 16).toString('hex');
console.log(`KID computed outside: ${kid}   equals module 2 result: ${kid === k2.kid}`);
console.log(`\nDEV-537 ${kid === k2.kid ? 'CONFIRMED' : 'NOT reproduced'} on ${URLS[0]} (${tag})`);
