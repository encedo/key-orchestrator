// KO1 - checks a ceremony record without the service (KO1-CRYPTO.md, phase 6 and section 6).
// The same code runs on the page (/check) and in Node.js (verify.mjs). It recomputes TH0, TH1,
// the fingerprint words and TH2 from the record, checks every attestation token against the
// nonce it had to answer, and asks attest.encedo.com about each module (or, in privacy mode, checks
// its device certificate up to the Encedo root and against the Encedo CRLs here).
//
// deps = {
//   Attest,              the SDK class (static verify: the token alone, no network)
//   attest,              an Attest instance: each module goes to attest.encedo.com (certificate path,
//                        registry, revocation); null skips the device check (offline), reported as skipped
//   privacy,             true: the device certificates are checked here, up to the pinned Encedo root and
//                        against the Encedo CRLs; nothing about the modules leaves - core/device.mjs
//   entropyToMnemonic,   SDK helper, for the words
// }
import * as K from './ko1.mjs';
import { checkDevice } from './device.mjs';

const ASYM = ['SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1', 'CURVE25519', 'CURVE448', 'ED25519', 'ED448'];

/**
 * @returns {Promise<{ok: boolean, words: string[]|null, checks: Array<{id, title, ok: boolean|null, sub: string, problems: string[], notes: string[]}>}>}
 *          `ok` of a check: true passed, false failed, null not run (an earlier check failed, or offline).
 */
export async function verifyRecord(rec, { Attest, attest = null, privacy = false, entropyToMnemonic }) {
  const checks = [];
  const add = (id, title) => { const c = { id, title, ok: true, sub: '', problems: [], notes: [] }; checks.push(c); return c; };
  const bad = (c, msg) => { c.ok = false; c.problems.push(msg); };
  // Every token is used once: playground modules share one attestation key, so a copied token
  // would otherwise pass as another seat's.
  const seen = new Set();
  const att = async (jwt, nonce, kid, want) => {
    const r = await attest1(Attest, jwt, P, nonce, kid, want);
    if (seen.has(jwt)) r.failed.push('the same attestation appears twice');
    seen.add(jwt);
    return r;
  };
  const done = () => ({ ok: checks.every((c) => c.ok !== false), words: rec?.words ?? null, checks });

  // --- parameters ----------------------------------------------------------------------------
  const cp = add('params', 'Parameters');
  const P = rec?.P;
  if (!P || rec.v !== K.VERSION || P.v !== K.VERSION) { bad(cp, `not a ${K.VERSION} ceremony record`); return done(); }
  const th0 = await K.TH0(P);
  if (K.toHex(th0) !== rec.th0) bad(cp, 'TH0 does not match the parameters: they were changed after the ceremony');
  if (!Array.isArray(rec.seats) || rec.seats.length !== P.n) bad(cp, `${P.n} seats expected, the record has ${rec.seats?.length ?? 0}`);
  const levels = P.accept.levels.map((l) => (l === 'hard' ? 'PPA' : 'EPA')).join(' and ') + (P.accept.trial ? ', playground too' : '');
  cp.sub = `${P.result.type}${P.result.mode ? ` (${P.result.mode})` : ''} · "${P.result.label}" · ${P.n} seats · ${levels}${P.accept.privacy ? ' · privacy mode' : ''}`;
  if (cp.ok === false) return done();

  // --- seats: the session and PQ keys of each module -------------------------------------------
  const cs = add('seats', 'Modules');
  const seats = [...rec.seats].sort((a, b) => a.seat - b.seat);
  const skids = new Set();
  const pqPubs = new Map();
  for (const [i, e] of seats.entries()) {
    const who = `seat ${e.seat}`;
    if (e.seat !== i + 1) { bad(cs, `${who}: seats are not numbered 1..${P.n}`); continue; }
    const sp = K.fromB64(e.sessionPub);
    const a = await att(e.attSession, await K.nonceJoin(th0, sp), e.sessionKid, { kind: 'session', pub: sp, descr: `KO1:S:${P.cid}` });
    if (a.failed.length) bad(cs, `${who}, session key: ${a.failed.join(', ')}`);
    if (a.v.skid !== e.skid) bad(cs, `${who}: the session key is attested by another module than the one named`);
    // The PQ public key is the one in its attestation (records before KO1 r2 do not carry it apart).
    const qp = e.pqPub ? K.fromB64(e.pqPub) : pubOf(e.attPq);
    pqPubs.set(e.seat, qp);
    const q = qp ? await att(e.attPq, await K.nonceJoin(th0, qp), e.pqKid, { kind: 'pq', pub: qp, skid: e.skid, descr: `KO1:Q:${P.cid}` }) : { failed: ['pubkey'] };
    if (q.failed.length) bad(cs, `${who}, post-quantum key: ${q.failed.join(', ')}`);
    if (skids.has(e.skid) && !P.accept.trial) bad(cs, `${who}: the same module holds two seats`);
    if (P.accept.skids && !P.accept.skids.includes(e.skid)) bad(cs, `${who}: the module is not on the list of the ceremony`);
    skids.add(e.skid);
    if (K.TEST_SKIDS.includes(e.skid)) note(cs, e.seat, 'playground module');
    for (const w of new Set([...a.warn, ...(q.warn ?? [])])) note(cs, e.seat, WARN[w] ?? w);
  }
  group(cs);
  cs.sub = `${P.n} modules, session and post-quantum keys attested in each`;
  if (cs.ok === false) return done();

  // --- device certificates: genuine Encedo modules, and which tier ------------------------------
  const cd = add('devices', 'Genuine modules');
  if (!attest) { cd.ok = null; cd.sub = 'not checked: offline'; }
  else {
    const tiers = [];
    let unchecked = null;
    for (const e of seats) {
      let r;
      try { r = await checkDevice(attest, Attest, e.attSession, e.crt, { privacy }); } catch (x) { cd.ok = null; cd.sub = `not checked: ${privacy ? '' : 'attest.encedo.com: '}${x.message}`; break; }
      const test = K.TEST_SKIDS.includes(e.skid);
      if (r.status !== 'valid') {
        if (test && P.accept.trial) { note(cd, e.seat, 'playground module without an Encedo device certificate'); tiers.push('playground'); continue; }
        bad(cd, !privacy ? `seat ${e.seat}: attest.encedo.com says the module is ${r.status} (revoked, or not an Encedo device)`
          : /^revoked/.test(r.reason) ? `seat ${e.seat}: on the Encedo revocation list (${r.reason === 'revoked' ? 'the device certificate' : r.reason.slice(9)})`
            : `seat ${e.seat}: the device certificate does not lead to the Encedo root (${r.reason})`);
        continue;
      }
      if (r.revocation === 'unchecked') { unchecked = r.why; note(cd, e.seat, `revocation not checked: ${r.why}`); }
      const tier = r.assurance;
      tiers.push(tier === 'hard' ? 'PPA' : 'EPA');
      if (!P.accept.trial && !P.accept.levels.includes(tier)) bad(cd, `seat ${e.seat}: ${tier === 'hard' ? 'PPA' : 'EPA'}, the ceremony accepts ${levels}`);
      if (e.assurance && e.assurance !== tier) note(cd, e.seat, `the record says ${e.assurance}, the check says ${tier}`);
    }
    group(cd);
    if (cd.ok !== null) cd.sub = summarize(tiers, privacy, unchecked);
  }

  // --- the roster and the words ------------------------------------------------------------------
  const cr = add('roster', 'Roster and words');
  const th1 = await K.TH1(th0, seats.map((e) => ({ ...e, pqPub: K.toB64(pqPubs.get(e.seat)) })));
  if (K.toHex(th1) !== rec.th1) bad(cr, 'TH1 does not match the seats in the record');
  const words = await K.fingerprint(th1, entropyToMnemonic);
  if (words.join(' ') !== (rec.words ?? []).join(' ')) bad(cr, 'the words in the record are not the ones of this roster');
  cr.sub = 'the six words come from these seats; compare them with the words read out on the call';
  if (cr.ok === false) return { ...done(), words };

  // --- the tree ---------------------------------------------------------------------------------------
  const ct = add('tree', 'Key tree');
  const tree = K.buildTree(P.n);
  const inner = K.innerNodes(tree);
  const nodePubs = {};
  const byId = new Map((rec.nodes ?? []).map((n) => [n.id, n]));
  const skidOf = (s) => seats[s - 1].skid;
  for (const v of inner) {
    const n = byId.get(v.id);
    if (!n) { bad(ct, `node ${v.id} is missing`); continue; }
    nodePubs[v.id] = n.pub;
    const pub = K.fromB64(n.pub);
    const nonce = await K.nonceNode(th1, v.id, pub);
    for (const s of K.members(v)) {
      const m = (n.att ?? []).find((x) => x.seat === s);
      if (!m) { bad(ct, `node ${v.id}: no attestation from seat ${s}`); continue; }
      const a = await att(m.att, nonce, m.kid, { kind: 'node', pub, skid: skidOf(s) });
      if (a.failed.length) bad(ct, `node ${v.id}, seat ${s}: ${a.failed.join(', ')}`);
    }
  }
  if (byId.size !== inner.length) bad(ct, `${inner.length} working keys expected, the record has ${byId.size}`);
  const th2 = await K.TH2(th1, nodePubs);
  if (K.toHex(th2) !== rec.th2) bad(ct, 'TH2 does not match the working keys in the record');
  ct.sub = inner.length ? `${tree.h} rounds, ${inner.length} working key${inner.length > 1 ? 's' : ''}, each attested by every module that made it` : '2 modules: one round, no working keys';
  if (ct.ok === false) return { ...done(), words };

  // --- the result -----------------------------------------------------------------------------------------
  const ck = add('result', 'The key');
  const r = rec.result ?? {};
  const kid = String(r.kid ?? '').toLowerCase();
  const nonce = await K.nonceConfirm(th2, kid);
  let pk = null;
  for (const e of seats) {
    const m = (r.att ?? []).find((x) => x.seat === e.seat);
    if (!m) { bad(ck, `seat ${e.seat}: no attestation of the key`); continue; }
    const a = await att(m.att, nonce, kid, { kind: 'result', kid, skid: e.skid });
    if (a.failed.length) bad(ck, `seat ${e.seat}: ${a.failed.join(', ')}`);
    const p = a.v.claims?.key?.pubkey?.primary ?? null;
    if (ASYM.includes(P.result.type)) {
      if (pk !== null && p !== pk) bad(ck, `seat ${e.seat}: another public key`);
      pk = p;
    }
  }
  if (ASYM.includes(P.result.type) && r.pubkey !== pk) bad(ck, 'the public key in the record is not the attested one');
  ck.sub = `${P.n} attestations of ${kid.slice(0, 8)}…, derived in the module, ${P.result.type} "${P.result.label}"`;

  // --- the trail of the seat that saved the record ------------------------------------------------------------
  const cc = add('trail', 'Trail');
  const ch = rec.chain;
  if (!ch?.keys?.length) { cc.ok = null; cc.sub = 'not in this record'; }
  else {
    const me = seats[ch.seat - 1];
    const path = K.pathOf(tree, ch.seat);
    const want = [{ of: 'session', kid: me?.sessionKid }, ...path.filter((s) => s.node !== tree).map((s) => ({ of: s.node.id, kid: byId.get(s.node.id)?.att?.find((x) => x.seat === ch.seat)?.kid })), { of: 'result', kid }];
    const got = ch.keys.map((k) => ({ of: k.of, kid: String(k.kid).toLowerCase() }));
    if (K.canon(got) !== K.canon(want.map((k) => ({ of: k.of, kid: String(k.kid).toLowerCase() })))) bad(cc, 'the chain does not follow the tree');
    cc.sub = `seat ${ch.seat}: ${ch.keys.length - 1} KEY_DERIVE step${ch.keys.length > 2 ? 's' : ''} to compare with that module's signed log`;
  }
  return { ...done(), words };
}

async function attest1(Attest, jwt, P, nonce, kid, want) {
  const v = await Attest.verify(jwt, { aud: K.aud(P.cid), nonce, kid: String(kid).toLowerCase(), pop: null });
  const r = K.checkAttestation(v, P, want);
  // 'token' from the policy stands for whatever Attest.verify failed: name those instead
  return { v, failed: [...new Set([...v.failed, ...r.failed.filter((f) => f !== 'token')])], warn: r.warn };
}

function pubOf(jwt) {
  try { const c = JSON.parse(new TextDecoder().decode(K.fromB64u(String(jwt).split('.')[1]))); return K.fromB64(c.key.pubkey.primary); } catch { return null; }
}

const WARN = { 'fw-cid': 'development firmware', 'origin-differs': 'signed in on another site' };
function note(c, seat, text) { (c._n ??= new Map()).set(text, [...(c._n.get(text) ?? []), seat]); }
/** "seats 1, 2, 3: playground module" - one line per note, not per seat. */
function group(c) {
  for (const [text, seats] of c._n ?? []) c.notes.push(`${seats.length > 1 ? 'seats' : 'seat'} ${seats.join(', ')}: ${text}`);
  delete c._n;
}

function summarize(tiers, privacy, unchecked) {
  const n = {};
  for (const t of tiers) n[t] = (n[t] ?? 0) + 1;
  return Object.entries(n).map(([t, c]) => `${c} ${t}`).join(', ') + (!privacy ? ', confirmed by attest.encedo.com, none revoked'
    : unchecked ? ', device certificates to the Encedo root; revocation lists not read' : ', device certificates to the Encedo root, none on the revocation lists (checked here)');
}
