// KO1 - the participant engine. The same code runs in a browser and in Node.js: everything it
// touches comes in through `deps`, so the page passes the vendored SDK, its board client and its
// sign-in dialog, and the headless trial passes its own.
//
// deps = {
//   hem,                    HEM instance of this participant's module
//   Attest,                 the SDK class (static prepare/verify)
//   attestSvc,              an Attest instance (validate against attest.encedo.com)
//   entropyToMnemonic,      SDK helper, for the fingerprint words
//   board,                  {open(cid, n, gate), join(cid, gate), post(seatToken, rec, to), read(cid, after, seatToken)}
//                           - see board-memory.mjs
//   authorize(scopes, why), returns a token; the only place a sign-in happens
//   confirm(view),          resolves true when the person compared the fingerprint and agrees
//   onState(state, info),   progress for the UI (optional)
// }
import * as K from './ko1.mjs';

const POLL_MS = 1000;
const validated = new Map();   // device verdicts, shared by the participants of one page / process
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ASYM = ['SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1', 'CURVE25519', 'CURVE448', 'ED25519', 'ED448'];

export class CeremonyError extends Error {
  constructor(code, message, info = null) { super(message); this.code = code; this.info = info; }
}

export class Participant {
  #d; #key = null; #seatToken = null; #after = 0; #msgs = []; #verified = new Map();

  constructor(deps) { this.#d = deps; this.state = 'idle'; this.record = null; }

  /** What the board said so far, decrypted (for the page: seats, confirmations, node keys). */
  get messages() { return this.#msgs.slice(); }
  /** Seat -> {skid, assurance, warn}, filled once the roster is checked. */
  get verified() { return new Map(this.#verified); }

  /** The token of the seat: re-asked right before use, so a slow fingerprint check does not outlive it. */
  #seatToken2() {
    return this.#auth(['keymgmt:gen', `keymgmt:use:${this.sessionKid}`, `keymgmt:use:${this.pqKid}`], 'Go on with the ceremony keys');
  }

  #emit(state, info = {}) { this.state = state; this.#d.onState?.(state, info); }
  #auth(scopes, why) { return this.#d.authorize(scopes, why); }

  // --- board ------------------------------------------------------------------------------

  // A message with `to` (the post-quantum shares) goes to that seat only: the board is told the
  // addressee in clear and hands the record to that seat alone. The `to` inside the record is the one checked.
  async #post(msg) { return this.#d.board.post(this.#seatToken, await K.seal(this.#key, this.P.cid, this.seat, msg), msg.to); }

  // Before a seat (no token) the board hands out the parameters only.
  async #pull() {
    const recs = await this.#d.board.read(this.cid, this.#after, this.#seatToken);
    for (const r of recs) {
      this.#after = Math.max(this.#after, r.seq);
      try {
        const m = await K.open(this.#key, this.cid, r.seat, r.rec);
        if (m.seat !== undefined && m.seat !== r.seat) continue;     // the sender's seat is the one the server saw
        this.#msgs.push({ ...m, _seat: r.seat, _seq: r.seq });
      } catch { /* not ours or tampered with: ignored */ }
    }
    const abort = this.#msgs.find((m) => m.t === 'abort');
    if (abort) throw new CeremonyError('stopped', `seat ${abort._seat} stopped the ceremony: ${abort.reason}`, abort);
    return recs.length;
  }

  /**
   * Waits until `pick(msgs)` returns something truthy. What is already in hand is looked at
   * first; the HTTP board holds a read until something new arrives, the memory board does not,
   * so an empty read is followed by a pause.
   */
  async #wait(what, pick) {
    for (;;) {
      const v = pick(this.#msgs);
      if (v) return v;
      if (this.P && Date.now() / 1000 > this.P.expires) throw new CeremonyError('expired', `time ran out waiting for ${what}`);
      if (!(await this.#pull())) await sleep(POLL_MS);
    }
  }

  // --- attestation ----------------------------------------------------------------------------

  async #attest(token, kid, nonce, meta = false) {
    const { hem, Attest } = this.#d;
    return hem.attest(token, { nonce, aud: K.aud(this.P.cid), kid, includeMetadata: meta });
  }

  /** Attest.verify + the ceremony policy; throws when the token is not acceptable. */
  async #check(jwt, nonce, kid, want, who) {
    const v = await this.#d.Attest.verify(jwt, { aud: K.aud(this.P.cid), nonce, kid: kid.toLowerCase(), pop: null });
    const r = K.checkAttestation(v, this.P, want);
    if (r.failed.length) throw new CeremonyError('attestation', `${who}: attestation refused (${r.failed.join(', ')})`, r);
    return { v, warn: r.warn };
  }

  /**
   * The device verdict of attest.encedo.com (the certificate path decides `assurance`). One call
   * per module and certificate: the token itself is checked locally, and the service limits
   * requests per address (POST 1/s, burst 10) - 429 is waited out.
   */
  async #validate(jwt, crt, skid) {
    const key = `${skid}:${crt}`;
    if (validated.has(key)) return validated.get(key);
    for (let i = 0; ; i++) {
      try {
        const r = await this.#d.attestSvc.validate(jwt, { crt });
        if (r.status === 'valid') validated.set(key, r);
        return r;
      } catch (e) {
        if (e?.status !== 429 || i >= 8) throw e;
        await sleep(1500 * (i + 1));
      }
    }
  }

  // --- phases 0 and 1: a seat ---------------------------------------------------------------------

  /** Initiator: opens the ceremony with parameters P. Returns the link to send. */
  async open(P) {
    this.P = P; this.cid = P.cid;
    this.t = K.random(32);
    this.#key = await K.boardKey(this.t, P.cid);
    const { seat, seatToken } = await this.#d.board.open(P.cid, P.n, await this.#gate());
    this.seat = seat; this.#seatToken = seatToken;
    await this.#post({ t: 'params', seat, P });
    this.link = K.makeLink(P.origin, P.cid, this.t);
    await this.#takeSeat();
    return this.link;
  }

  /** Participant: joins by the link. Resolves with P, to be shown before anything is created. */
  async join(link) {
    const { cid, t } = K.parseLink(link);
    this.cid = cid; this.t = t;
    this.#key = await K.boardKey(t, cid);
    const pm = await this.#wait('the parameters', (ms) => ms.find((m) => m.t === 'params' && m._seat === 1));
    if (pm.P.cid !== cid || pm.P.v !== K.VERSION) throw new CeremonyError('params', 'the parameters do not belong to this link or version');
    this.P = pm.P;
    return this.P;
  }

  /** Participant, after the person accepted P: takes a seat. */
  async accept() {
    const { seat, seatToken } = await this.#d.board.join(this.cid, await this.#gate());
    this.seat = seat; this.#seatToken = seatToken;
    await this.#takeSeat();
  }

  async #gate() { return this.#d.board.gate ? this.#d.board.gate(this.#d.hem, (s, w) => this.#auth(s, w)) : null; }

  async #takeSeat() {
    const { hem } = this.#d;
    const P = this.P, cid8 = P.cid.slice(0, 8);
    this.#emit('creating');
    const t1 = await this.#auth(['keymgmt:gen'], 'Create the ceremony keys in the module');
    const s = await hem.createKeyPair(t1, `KO session ${cid8}`, P.session, { descr: `KO1:S:${P.cid}`, returnPubkey: true });
    const q = await hem.createKeyPair(t1, `KO pq ${cid8}`, P.pq, { descr: `KO1:Q:${P.cid}`, mode: 'HPKE', returnPubkey: true });
    this.sessionKid = s.kid; this.pqKid = q.kid; this.sessionPub = s.pubkey; this.pqPub = q.pubkey;
    this.nodes = [];
    this.token = await this.#auth(['keymgmt:gen', `keymgmt:use:${s.kid}`, `keymgmt:use:${q.kid}`], 'Attest the ceremony keys and take part');
    const th0 = await K.TH0(P);
    const attSession = await this.#attest(this.token, s.kid, await K.nonceJoin(th0, s.pubkey), true);
    const attPq = await this.#attest(this.token, q.kid, await K.nonceJoin(th0, q.pubkey), true);
    const { crt } = await hem.getAttestation(this.token);
    const v = await this.#d.Attest.verify(attSession);
    await this.#post({ t: 'seat', seat: this.seat, sessionKid: s.kid, sessionPub: K.toB64(s.pubkey), pqKid: q.kid, pqPub: K.toB64(q.pubkey),
      skid: v.skid, attSession, attPq, crt });
    this.#emit('seated', { seat: this.seat });
  }

  // --- phase 2: the roster --------------------------------------------------------------------------

  async #roster() {
    const P = this.P;
    const seats = await this.#wait('every seat', (ms) => {
      const by = new Map();
      for (const m of ms) if (m.t === 'seat' && !by.has(m._seat)) by.set(m._seat, m);
      return by.size === P.n ? [...by.values()].sort((a, b) => a.seat - b.seat) : null;
    });
    const th0 = await K.TH0(P);
    const skids = new Set();
    for (const e of seats) {
      const who = `seat ${e.seat}`;
      const sp = K.fromB64(e.sessionPub), qp = K.fromB64(e.pqPub);
      const a = await this.#check(e.attSession, await K.nonceJoin(th0, sp), e.sessionKid, { kind: 'session', pub: sp, descr: `KO1:S:${P.cid}` }, who);
      await this.#check(e.attPq, await K.nonceJoin(th0, qp), e.pqKid, { kind: 'pq', pub: qp, skid: a.v.skid, descr: `KO1:Q:${P.cid}` }, who);
      if (a.v.skid !== e.skid) throw new CeremonyError('attestation', `${who}: the module key differs from the one announced`);
      if (P.accept.skids && !P.accept.skids.includes(e.skid)) throw new CeremonyError('roster', `${who}: the module is not on the list`);
      if (skids.has(e.skid) && !P.accept.trial) throw new CeremonyError('roster', `${who}: the same module holds two seats`);
      skids.add(e.skid);
      const dev = await this.#validate(e.attSession, e.crt, e.skid);
      if (dev.status !== 'valid' || !P.accept.levels.includes(dev.assurance)) {
        throw new CeremonyError('attestation', `${who}: the module is ${dev.status}${dev.assurance ? ` (${dev.assurance})` : ''}, the ceremony accepts ${P.accept.levels.join(' + ')}`);
      }
      this.#verified.set(e.seat, { skid: e.skid, assurance: dev.assurance, warn: a.warn });
    }
    this.seats = seats;
    this.th1 = await K.TH1(th0, seats);
    this.words = await K.fingerprint(this.th1, this.#d.entropyToMnemonic);
    this.tree = K.buildTree(P.n);
  }

  // --- the whole run after the seat ---------------------------------------------------------------------

  async run() {
    try {
      await this.#roster();
      this.#emit('confirming', { words: this.words, seats: this.seats.map((e) => ({ seat: e.seat, skid: e.skid, ...this.#verified.get(e.seat) })), tree: this.tree });
      if (!(await this.#d.confirm({ words: this.words, seats: this.seats, tree: this.tree, P: this.P }))) {
        throw new CeremonyError('declined', 'the fingerprint was not confirmed');
      }
      const th1 = K.toHex(this.th1);
      await this.#post({ t: 'confirm', seat: this.seat, th1 });
      await this.#wait('every confirmation', (ms) => {
        const c = ms.filter((m) => m.t === 'confirm');
        const bad = c.find((m) => m.th1 !== th1);
        if (bad) throw new CeremonyError('mismatch', `seat ${bad._seat} sees another roster`);
        return new Set(c.map((m) => m._seat)).size === this.P.n;
      });
      this.#emit('running', { round: 0 });
      const S = await this.#pq();
      await this.#rounds(S);
      // The key is sealed in every module by now: a cleanup that fails or is declined does not undo
      // that. What is left is listed, and the page offers to remove it.
      let left = [];
      try { await this.#cleanup(); } catch { left = this.#leftInModule().filter((k) => k.kid !== this.resultKid); }
      this.#emit('sealed', { kid: this.resultKid, left });
      return this.record;
    } catch (e) {
      if (e instanceof CeremonyError && e.code !== 'stopped') { try { await this.#post({ t: 'abort', seat: this.seat, reason: e.message }); } catch { /* the board is gone */ } }
      this.#emit('stopped', { reason: e.message, code: e.code ?? 'error', left: this.#leftInModule() });
      throw e;
    }
  }

  // --- the post-quantum round (02-protokol.md, 4.10) ----------------------------------------------------

  async #pq() {
    const { hem } = this.#d;
    const P = this.P, info = K.pqInfo(P.cid);
    this.token = await this.#seatToken2();
    const mine = await hem.random(this.token, 32);
    for (const e of this.seats) {
      if (e.seat === this.seat) continue;
      const aad = await K.pqAad(this.th1, this.seat, e.seat);
      const { enc, ct } = await hem.hpkeSeal(this.token, { pubkey: K.fromB64(e.pqPub), kem: P.pq }, mine, { info, aad });
      await this.#post({ t: 'pq', seat: this.seat, to: e.seat, enc: K.toB64(enc), ct: K.toB64(ct) });
    }
    const got = await this.#wait('the post-quantum shares', (ms) => {
      const to = ms.filter((m) => m.t === 'pq' && m.to === this.seat);
      return new Set(to.map((m) => m._seat)).size === P.n - 1 ? to : null;
    });
    const parts = [];
    for (const e of this.seats) {
      if (e.seat === this.seat) { parts.push(mine); continue; }
      const m = got.find((x) => x._seat === e.seat);
      const aad = await K.pqAad(this.th1, e.seat, this.seat);
      parts.push(await hem.hpkeOpen(this.token, this.pqKid, K.fromB64(m.enc), K.fromB64(m.ct), { info, aad }));
    }
    return K.pqSecret(this.th1, parts);
  }

  // --- the tree rounds and the result (phases 3 to 5) ---------------------------------------------------------

  #leafPub(seat) { return K.fromB64(this.seats.find((e) => e.seat === seat).sessionPub); }
  #skid(seat) { return this.seats.find((e) => e.seat === seat).skid; }

  /** The public key of node v once every member of it announced the same attested key. */
  async #nodePub(v) {
    if (v.leaf) return this.#leafPub(v.lo);
    const need = K.members(v);
    const ann = await this.#wait(`node ${v.id}`, (ms) => {
      const a = ms.filter((m) => m.t === 'node' && m.id === v.id);
      return need.every((s) => a.some((m) => m._seat === s)) ? a : null;
    });
    const pubs = new Set(need.map((s) => ann.find((m) => m._seat === s).pub));
    if (pubs.size !== 1) throw new CeremonyError('mismatch', `the members of node ${v.id} announced different keys`);
    const pub = K.fromB64([...pubs][0]);
    const nonce = await K.nonceNode(this.th1, v.id, pub);
    for (const s of need) {
      const m = ann.find((x) => x._seat === s);
      await this.#check(m.att, nonce, m.kid, { kind: 'node', pub, skid: this.#skid(s) }, `seat ${s}, node ${v.id}`);
    }
    return pub;
  }

  async #rounds(S) {
    const { hem } = this.#d;
    const P = this.P, cid8 = P.cid.slice(0, 8);
    const path = K.pathOf(this.tree, this.seat);
    let kid = this.sessionKid, pub = this.sessionPub, token = await this.#seatToken2();
    this.chain = [{ kid, of: 'session' }];

    for (const [i, step] of path.entries()) {
      const v = step.node;
      const sib = await this.#nodePub(step.sibling);
      const [pubL, pubR] = step.mine === v.left ? [pub, sib] : [sib, pub];
      if (v !== this.tree) {
        this.#emit('running', { round: i + 1, node: v.id });
        const salt = await K.saltNode(this.th1, v.id, pubL, pubR);
        const w = await hem.deriveKey(token, `KO node ${cid8} ${v.id}`, P.session, kid, { pubkey: sib, hkdfSalt: salt, descr: `KO1:N:${P.cid}:${v.id}`, returnPubkey: true });
        this.nodes.push(w.kid);
        token = await this.#auth(['keymgmt:gen', `keymgmt:use:${w.kid}`], `Attest working key ${v.id} and go on`);
        const att = await this.#attest(token, w.kid, await K.nonceNode(this.th1, v.id, w.pubkey));
        await this.#post({ t: 'node', seat: this.seat, id: v.id, kid: w.kid, pub: K.toB64(w.pubkey), att });
        const agreed = await this.#nodePub(v);
        if (!K.eq(agreed, w.pubkey)) throw new CeremonyError('mismatch', `node ${v.id} differs from the other members`);
        kid = w.kid; pub = w.pubkey;
        this.chain.push({ kid, of: v.id });
        continue;
      }
      // The root: every node key below it, then the result.
      this.#emit('running', { round: i + 1, node: 'result' });
      const nodePubs = {};
      for (const n of K.innerNodes(this.tree)) nodePubs[n.id] = K.toB64(await this.#nodePub(n));
      this.th2 = await K.TH2(this.th1, nodePubs);
      const salt = await K.saltRoot(this.th2, S);
      const asym = ASYM.includes(P.result.type);
      const r = await hem.deriveKey(token, P.result.label, P.result.type, kid, { pubkey: sib, hkdfSalt: salt,
        ...(P.result.descr ? { descr: P.result.descr } : {}), ...(P.result.mode ? { mode: P.result.mode } : {}), returnPubkey: asym });
      this.resultKid = r.kid;
      this.chain.push({ kid: r.kid, of: 'result' });
      const t = await this.#auth([`keymgmt:use:${r.kid}`], 'Attest the result key');
      const att = await this.#attest(t, r.kid, await K.nonceConfirm(this.th2, r.kid), true);
      await this.#post({ t: 'sealed', seat: this.seat, kid: r.kid, att });
      const sealed = await this.#wait('every confirmation of the result', (ms) => {
        const a = ms.filter((m) => m.t === 'sealed');
        return new Set(a.map((m) => m._seat)).size === P.n ? a : null;
      });
      const nonce = await K.nonceConfirm(this.th2, r.kid);
      let pk = null;
      for (const e of this.seats) {
        const m = sealed.find((x) => x._seat === e.seat);
        if (m.kid !== r.kid) throw new CeremonyError('mismatch', `seat ${e.seat} has another result key`);
        const { v: av } = await this.#check(m.att, nonce, r.kid, { kind: 'result', kid: r.kid, skid: e.skid }, `seat ${e.seat}, result`);
        const p = av.claims.key?.pubkey?.primary ?? null;
        if (pk !== null && p !== pk) throw new CeremonyError('mismatch', `seat ${e.seat}: another public key`);
        pk = p;
      }
      this.record = {
        v: P.v, P, th0: K.toHex(await K.TH0(P)), th1: K.toHex(this.th1), th2: K.toHex(this.th2), words: this.words,
        seats: this.seats.map((e) => ({ seat: e.seat, skid: e.skid, assurance: this.#verified.get(e.seat).assurance,
          sessionKid: e.sessionKid, sessionPub: e.sessionPub, pqKid: e.pqKid, pqPub: e.pqPub, attSession: e.attSession, attPq: e.attPq, crt: e.crt })),
        nodes: Object.entries(nodePubs).map(([id, p]) => ({ id, pub: p,
          att: this.#msgs.filter((m) => m.t === 'node' && m.id === id).map((m) => ({ seat: m._seat, kid: m.kid, att: m.att })) })),
        result: { kid: r.kid, type: P.result.type, pubkey: pk, att: sealed.map((m) => ({ seat: m._seat, att: m.att })) },
        chain: { seat: this.seat, keys: this.chain },
        sealedAt: Math.floor(Date.now() / 1000),
      };
    }
  }

  // --- after the result (D5) -----------------------------------------------------------------------------

  // Everything the ceremony made except the result goes: the working keys, and the session and PQ
  // keys too. Their attestations are in the record and the KEY_DERIVE lines stay in the module's
  // signed log, so the trail does not need them; kept, they would let a participant derive the
  // chain again later (DEV-537) and open what was sealed to the PQ key.
  async #cleanup() {
    const kids = [...this.nodes, this.sessionKid, this.pqKid];
    const t = await this.#auth(['keymgmt:del'], `Delete the ${kids.length} keys this ceremony made, all but the new one`);
    this.record.deleted = [];
    for (const kid of kids) {
      await this.#d.hem.deleteKey(t, kid);
      this.record.deleted.push(kid);
      if (kid === this.sessionKid) this.sessionKid = null; else if (kid === this.pqKid) this.pqKid = null; else this.nodes = this.nodes.filter((k) => k !== kid);
    }
  }

  #leftInModule() {
    return [this.sessionKid && { kid: this.sessionKid, what: 'session key' }, this.pqKid && { kid: this.pqKid, what: 'post-quantum key' },
      ...(this.nodes ?? []).map((k) => ({ kid: k, what: 'working key' })), this.resultKid && { kid: this.resultKid, what: 'result key (not accepted)' }].filter(Boolean);
  }
}
