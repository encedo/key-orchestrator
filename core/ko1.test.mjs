// Unit tests of the protocol core (no device, no network). Run: node --test core/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as K from './ko1.mjs';

test('tree: left-balanced, depth ceil(log2 n), every seat once', () => {
  for (let n = 2; n <= K.MAX_SEATS; n++) {
    const t = K.buildTree(n);
    assert.equal(t.h, Math.ceil(Math.log2(n)), `depth n=${n}`);
    assert.deepEqual(K.members(t), Array.from({ length: n }, (_, i) => i + 1));
    for (let s = 1; s <= n; s++) {
      const p = K.pathOf(t, s);
      assert.equal(p.at(-1).node, t, 'a path ends at the root');
      for (const step of p) assert.ok(K.members(step.mine).includes(s) && !K.members(step.sibling).includes(s));
    }
  }
  assert.equal(K.buildTree(5).left.id, '1-4');
  assert.equal(K.buildTree(5).right.id, '5');
  assert.equal(K.buildTree(6).right.id, '5-6');
  assert.deepEqual(K.innerNodes(K.buildTree(5)).map((v) => v.id).sort(), ['1-2', '1-4', '3-4']);
  assert.deepEqual(K.innerNodes(K.buildTree(2)), []);
});

test('canon sorts keys at every level', () => {
  assert.equal(K.canon({ b: 1, a: { d: [2, { y: 1, x: 0 }], c: 'x' } }), '{"a":{"c":"x","d":[2,{"x":0,"y":1}]},"b":1}');
});

test('H is length-prefixed: moving a byte between parts changes it', async () => {
  assert.notDeepEqual(await K.H('x', 'ab', 'c'), await K.H('x', 'a', 'bc'));
});

test('params: limits', () => {
  const ok = { n: 3, result: { type: 'AES256', label: 'k' }, accept: { levels: ['hard'] }, origin: 'https://o' };
  const P = K.makeParams(ok);
  assert.equal(P.v, 'KO1');
  assert.equal(P.accept.fw_min, '1.3.0');
  assert.match(P.cid, /^[0-9a-f]{32}$/);
  assert.throws(() => K.makeParams({ ...ok, n: 17 }));
  assert.throws(() => K.makeParams({ ...ok, n: 1 }));
  assert.throws(() => K.makeParams({ ...ok, result: { type: 'MLKEM768', label: 'k' } }));
  assert.throws(() => K.makeParams({ ...ok, result: { type: 'AES256', label: 'ż' } }));
  assert.ok(K.makeParams({ ...ok, ttl: 99 * 3600 }).expires - P.opened <= 12 * 3600);
});

test('board: a record opens only under its own seat and ceremony', async () => {
  const t = K.random(32), cid = K.toHex(K.random(16));
  const key = await K.boardKey(t, cid);
  const rec = await K.seal(key, cid, 2, { t: 'seat', seat: 2 });
  assert.deepEqual(await K.open(key, cid, 2, rec), { seat: 2, t: 'seat' });
  await assert.rejects(K.open(key, cid, 3, rec), 'moved to another seat');
  await assert.rejects(K.open(await K.boardKey(K.random(32), cid), cid, 2, rec), 'another link secret');
});

test('link: the secret is in the fragment only', () => {
  const t = K.random(32), cid = K.toHex(K.random(16));
  const link = K.makeLink('https://orchestrator.encedo.com/', cid, t);
  assert.ok(new URL(link).pathname.endsWith(cid));
  const p = K.parseLink(link);
  assert.equal(p.cid, cid);
  assert.ok(K.eq(p.t, t));
  assert.throws(() => K.parseLink(`https://x/c/${cid}`));
});

test('fw version', () => {
  assert.deepEqual(K.fwVersion('Encedo nGINE FW v1.3.2-sim'), [1, 3, 2]);
  assert.equal(K.fwVersion('nothing'), null);
});

// --- attestation policy ----------------------------------------------------------------------

const P = K.makeParams({ n: 3, result: { type: 'AES256', label: 'k' }, accept: { levels: ['hard'] }, origin: 'https://o' });
const Ptrial = { ...P, accept: { ...P.accept, trial: true } };
const pub = new Uint8Array(56).fill(7);
const good = (over = {}) => ({
  ok: true, skid: 'aa'.repeat(20),
  claims: {
    device: { fwv: 'Encedo nGINE FW v1.3.1', fw_cid: 'Qm…', policy: [], ...(over.device ?? {}) },
    key: { type: 'CURVE448', modes: ['ECDH'], pubkey: { primary: K.toB64(pub) }, properties: { privatekey: true, derived: false },
      descr: K.toB64(new TextEncoder().encode('KO1:S:x')), ...(over.key ?? {}) },
  },
  ...(over.top ?? {}),
});
const session = { kind: 'session', pub, descr: 'KO1:S:x' };
const failed = (v, p = P, w = session) => K.checkAttestation(v, p, w).failed;

test('policy: an honest session key passes', () => assert.deepEqual(failed(good()), []));
test('policy: raw_ecdh_enabled on the module is refused', () => assert.deepEqual(failed(good({ device: { policy: ['raw_ecdh_enabled'] } })), ['policy']));
test('policy: a session key of mode ECDH_RAW is refused', () => assert.deepEqual(failed(good({ key: { modes: ['ECDH', 'ECDH_RAW'] } })), ['modes']));
test('policy: a derived or imported session key is refused', () => {
  assert.deepEqual(failed(good({ key: { properties: { privatekey: true, derived: true } } })), ['origin']);
  assert.deepEqual(failed(good({ key: { properties: { privatekey: false, derived: true } } })), ['origin']);
});
test('policy: another public key or ceremony is refused', () => {
  assert.deepEqual(failed(good({ key: { pubkey: { primary: K.toB64(new Uint8Array(56)) } } })), ['pubkey']);
  assert.deepEqual(failed(good({ key: { descr: K.toB64(new TextEncoder().encode('KO1:S:y')) } })), ['descr']);
});
test('policy: firmware older than KO1 needs, R&D build without fw_cid', () => {
  assert.deepEqual(failed(good({ device: { fwv: 'Encedo nGINE FW v1.2.9' } })), ['fw-min']);
  assert.deepEqual(failed(good({ device: { fw_cid: undefined } })), ['fw-cid']);
  assert.deepEqual(failed(good({ device: { fw_cid: undefined } }), Ptrial), [], 'trial: a warning only');
});
test('policy: the playground key outside a trial', () => {
  const pg = good({ top: { skid: K.TEST_SKIDS[0] } });
  assert.deepEqual(failed(pg), ['test-module']);
  assert.deepEqual(failed(pg, Ptrial), []);
});
test('policy: a later key must come from the module of the seat', () => {
  assert.deepEqual(failed(good(), P, { ...session, skid: 'bb'.repeat(20) }), ['same-module']);
});
test('policy: node and post-quantum keys', () => {
  const node = good({ key: { properties: { privatekey: true, derived: true } } });
  assert.deepEqual(failed(node, P, { kind: 'node', pub }), []);
  assert.deepEqual(failed(good(), P, { kind: 'node', pub }), ['origin'], 'a node key is derived');
  const pq = good({ key: { type: 'MLKEM768', modes: ['HPKE', 'MLKEM'], pubkey: { primary: K.toB64(pub) } } });
  assert.deepEqual(failed(pq, P, { kind: 'pq', pub }), []);
  assert.deepEqual(failed(good({ key: { type: 'MLKEM768', modes: ['MLKEM'] } }), P, { kind: 'pq', pub }), ['modes'], 'HPKE only');
});
