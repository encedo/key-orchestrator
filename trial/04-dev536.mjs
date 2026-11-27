// Step 2b: the DEV-536 case on the playground. Modules 1 and 2 hold w12; both derive the next
// level not from the honest sibling, but from a peer key x*G whose scalar x is known outside.
// The result is attested as an ordinary derived key, and its value is computable outside.
// Run: node trial/04-dev536.mjs > trial/04-dev536.out.txt
import { hkdfSync, createHash, generateKeyPairSync, diffieHellman, createPublicKey } from 'node:crypto';
import { HEM, Attest } from '../../hem-sdk-js/hem-sdk.js';
import { URLS, USER } from './instances.mjs';

const tag = `d536-${Date.now().toString(36)}`;
const sha256 = (s) => createHash('sha256').update(s).digest();
const [h1, h2] = URLS.slice(0, 2).map((u) => new HEM(u));
const b64u = (b) => Buffer.from(b).toString('base64url');

const M = [];
for (const h of [h1, h2]) M.push(await h.createKeyPair(await h.authorizePassword(USER, 'keymgmt:gen'), `KO session ${tag}`, 'CURVE448', { returnPubkey: true }));
const s12 = sha256(`KO1/node ${tag} 12`);
const W = [];
for (const [i, h] of [[0, h1], [1, h2]]) {
  const t = await h.authorizePassword(USER, ['keymgmt:gen', `keymgmt:use:${M[i].kid}`]);
  W.push(await h.deriveKey(t, `KO node ${tag}`, 'CURVE448', M[i].kid, { pubkey: M[1 - i].pubkey, hkdfSalt: s12, returnPubkey: true }));
}
console.log(`w12 ${W[0].kid} = ${W[1].kid}: ${W[0].kid === W[1].kid}`);

// A peer key generated outside the modules.
const x = generateKeyPairSync('x448');
const xPub = Buffer.from(x.publicKey.export({ format: 'jwk' }).x, 'base64url');

const sRoot = sha256(`KO1/root ${tag}`);
const K = [];
for (const [i, h] of [[0, h1], [1, h2]]) {
  const t = await h.authorizePassword(USER, ['keymgmt:gen', `keymgmt:use:${W[i].kid}`]);
  K.push(await h.deriveKey(t, `KO result ${tag}`, 'AES256', W[i].kid, { pubkey: xPub, hkdfSalt: sRoot }));
}
console.log(`result from x*G: module1 ${K[0].kid}  module2 ${K[1].kid}  same=${K[0].kid === K[1].kid}`);

// Its attestation looks like any derived key.
const t = await h1.authorizePassword(USER, `keymgmt:use:${K[0].kid}`);
const { request, state } = await Attest.prepare({ aud: `ko1:${tag}`, kid: K[0].kid });
const v = await Attest.verify(await h1.attest(t, request), state);
console.log(`attestation ok=${v.ok} key=${JSON.stringify({ type: v.claims.key?.type, modes: v.claims.key?.modes, properties: v.claims.key?.properties })}`);

// Outside: Z = X448(x, pub(w12)), then the same HKDF.
const wPub = createPublicKey({ key: { kty: 'OKP', crv: 'X448', x: b64u(W[0].pubkey) }, format: 'jwk' });
const z = diffieHellman({ privateKey: x.privateKey, publicKey: wPub });
const kid = createHash('sha1').update(Buffer.from(hkdfSync('sha512', z, sRoot, 'encedo-derive:v1:aes256', 32))).digest().subarray(0, 16).toString('hex');
console.log(`KID computed outside: ${kid}  equals: ${kid === K[0].kid}`);
console.log(`\nDEV-536 case ${kid === K[0].kid ? 'CONFIRMED' : 'NOT reproduced'} (${tag})`);
