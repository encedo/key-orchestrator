// KO1 - the protocol core: parameters, transcript hashes, the key tree, salts, fingerprint,
// board encryption, attestation policy. No device calls, no network: pure functions over
// Web Crypto, the same in a browser and in Node.js (>= 22).
//
// Encoding rule for every hash: H(label, a, b, ...) = SHA-256(enc(label) || enc(a) || enc(b) ...),
// enc(x) = u32 big-endian length || bytes; strings are UTF-8, numbers are u32 big-endian.

export const VERSION = 'KO1';
export const FW_MIN = { KO1: [1, 3, 0] };
export const MAX_SEATS = 16;
/** Attestation keys known to be test keys (hem-playground: one key for every module). */
export const TEST_SKIDS = ['630f25cf431840efb3b5d437e358e61878ade0b8'];

const te = new TextEncoder();
const td = new TextDecoder();

// --- bytes -------------------------------------------------------------------

export function bytes(x) {
  if (x instanceof Uint8Array) return x;
  if (typeof x === 'string') return te.encode(x);
  if (typeof x === 'number') { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, x); return b; }
  throw new TypeError('bytes: Uint8Array, string or number');
}
export function concat(...parts) {
  const bs = parts.map(bytes);
  const out = new Uint8Array(bs.reduce((n, b) => n + b.length, 0));
  let o = 0;
  for (const b of bs) { out.set(b, o); o += b.length; }
  return out;
}
export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const fromHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
export const toB64 = (b) => btoa(String.fromCharCode(...b));
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const toB64u = (b) => toB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const fromB64u = (s) => fromB64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
export const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
export const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export async function sha256(b) { return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes(b))); }
/** H(label, ...parts) with length-prefixed parts. */
export async function H(label, ...parts) {
  return sha256(concat(...[label, ...parts].flatMap((p) => { const b = bytes(p); return [b.length, b]; })));
}

/** Canonical JSON: object keys sorted, no spaces. */
export function canon(v) {
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}

// --- parameters --------------------------------------------------------------

export const RESULT_TYPES = ['AES128', 'AES192', 'AES256', 'SHA2-256', 'SHA2-384', 'SHA2-512', 'SHA3-256', 'SHA3-384', 'SHA3-512',
  'SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1', 'CURVE25519', 'CURVE448', 'ED25519', 'ED448'];

/**
 * The ceremony parameters P, set once by the initiator.
 * @param {object} a
 * @param {number} a.n  Seats, 2..MAX_SEATS
 * @param {{type: string, label: string, descr?: string, mode?: string}} a.result
 * @param {{levels: string[], trial?: boolean, privacy?: boolean, skids?: string[]}} a.accept
 *        privacy: the modules are checked locally (chain and CRLs), not by attest.encedo.com (core/device.mjs)
 * @param {string} a.origin  The service address
 * @param {number} [a.ttl]  Seconds, at most 12 h
 */
export function makeParams({ n, result, accept, origin, ttl = 3600, now = Math.floor(Date.now() / 1000) }) {
  if (!Number.isInteger(n) || n < 2 || n > MAX_SEATS) throw new Error(`n is 2..${MAX_SEATS}`);
  if (!RESULT_TYPES.includes(result?.type)) throw new Error(`result.type: ${result?.type}`);
  if (!/^[\x20-\x7e]{1,64}$/.test(result.label ?? '')) throw new Error('result.label is 1..64 printable ASCII');
  if (result.descr != null && te.encode(result.descr).length > 128) throw new Error('result.descr is at most 128 bytes');
  const levels = [...new Set(accept?.levels ?? ['hard'])].filter((l) => ['hard', 'soft'].includes(l)).sort();
  if (!levels.length) throw new Error('accept.levels: hard and/or soft');
  return {
    v: VERSION, cid: toHex(random(16)), n,
    session: 'CURVE448', pq: 'MLKEM768',
    result: { type: result.type, label: result.label, ...(result.descr ? { descr: result.descr } : {}), ...(result.mode ? { mode: result.mode } : {}) },
    accept: { levels, fw_min: FW_MIN[VERSION].join('.'), trial: !!accept.trial, privacy: !!accept.privacy, ...(accept.skids?.length ? { skids: accept.skids.map((s) => s.toLowerCase()).sort() } : {}) },
    origin, opened: now, expires: now + Math.min(ttl, 12 * 3600),
  };
}

export const TH0 = (P) => H('KO1/TH0', canon(P));

/** TH1 over the seated roster, in seat order. */
export async function TH1(th0, seats) {
  const parts = [];
  for (const s of seats) parts.push(s.seat, fromB64(s.sessionPub), fromB64(s.pqPub), s.skid, await sha256(s.attSession), await sha256(s.attPq));
  return H('KO1/TH1', th0, ...parts);
}

/** TH2 over every node key of the tree below the root, in node id order. */
export async function TH2(th1, nodePubs) {
  const ids = Object.keys(nodePubs).sort();
  return H('KO1/TH2', th1, ...ids.flatMap((id) => [id, fromB64(nodePubs[id])]));
}

// --- nonces and salts ----------------------------------------------------------

export const nonceJoin = (th0, pub) => H('KO1/join', th0, pub);
export const nonceNode = (th1, id, pub) => H('KO1/node', th1, id, pub);
export const nonceConfirm = (th2, kid) => H('KO1/confirm', th2, kid);
export const saltNode = (th1, id, pubL, pubR) => H('KO1/node-salt', th1, id, pubL, pubR);
export const saltRoot = (th2, s) => H('KO1/root', th2, s);
export const pqInfo = (cid) => concat('KO1/pq', fromHex(cid));
export const pqAad = (th1, from, to) => H('KO1/pq-aad', th1, from, to);
export async function pqSecret(th1, parts) { return H('KO1/pq', th1, ...parts); }
export const aud = (cid) => `ko1:${cid}`;

// --- the tree --------------------------------------------------------------------

/**
 * Left-balanced binary tree over seats 1..n: the left subtree takes the largest power of two
 * below n (n/2 when n is one). Depth ceil(log2 n). A node is {id, lo, hi, h, left, right}.
 */
export function buildTree(n, lo = 1) {
  const hi = lo + n - 1;
  if (n === 1) return { id: `${lo}`, lo, hi, h: 0, leaf: true };
  const l = 2 ** (Math.ceil(Math.log2(n)) - 1);
  const left = buildTree(l, lo), right = buildTree(n - l, lo + l);
  return { id: `${lo}-${hi}`, lo, hi, h: Math.max(left.h, right.h) + 1, left, right };
}
export const members = (v) => Array.from({ length: v.hi - v.lo + 1 }, (_, i) => v.lo + i);

/** The path of a seat: [{node, mine, sibling}] from the lowest node to the root. */
export function pathOf(tree, seat) {
  const out = [];
  (function walk(v) {
    if (v.leaf) return;
    const mine = seat <= v.left.hi ? v.left : v.right;
    walk(mine);
    out.push({ node: v, mine, sibling: mine === v.left ? v.right : v.left });
  })(tree);
  return out;
}
/** Every node below the root that is not a leaf. */
export function innerNodes(tree) {
  const out = [];
  (function walk(v) { if (v.leaf) return; if (v !== tree) out.push(v); walk(v.left); walk(v.right); })(tree);
  return out;
}

// --- fingerprint ------------------------------------------------------------------

/** 6 words (66 bits) of H("KO1/fp", TH1), from the BIP39 word list of the SDK. */
export async function fingerprint(th1, entropyToMnemonic) {
  const h = await H('KO1/fp', th1);
  return (await entropyToMnemonic(h.subarray(0, 16))).split(' ').slice(0, 6);
}

// --- board encryption ------------------------------------------------------------------

/** The board key from the link secret t (32 B, URL fragment) and the ceremony id. */
export async function boardKey(t, cid) {
  const ikm = await crypto.subtle.importKey('raw', t, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: fromHex(cid), info: bytes('KO1 board') },
    ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const boardAad = (cid, seat) => concat('KO1', fromHex(cid), seat);
/** A message for the board: {iv, ct}, bound to the ceremony and the sender's seat. */
export async function seal(key, cid, seat, msg) {
  const iv = random(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: boardAad(cid, seat) }, key, bytes(canon(msg))));
  return { iv: toB64(iv), ct: toB64(ct) };
}
/** Opens a board record; the seat is the one the server reports, so a moved record fails. */
export async function open(key, cid, seat, rec) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(rec.iv), additionalData: boardAad(cid, seat) }, key, fromB64(rec.ct));
  return JSON.parse(td.decode(pt));
}

// --- link ------------------------------------------------------------------------------

export const makeLink = (origin, cid, t) => `${origin.replace(/\/+$/, '')}/c/${cid}#${toB64u(t)}`;
export function parseLink(url) {
  const u = new URL(url);
  const m = u.pathname.match(/\/c\/([0-9a-f]{32})$/);
  if (!m || !u.hash) throw new Error('not a ceremony link');
  const t = fromB64u(u.hash.slice(1));
  if (t.length !== 32) throw new Error('the link secret is 32 bytes');
  return { origin: u.origin, cid: m[1], t };
}

// --- attestation policy -------------------------------------------------------------------

export function fwVersion(fwv) {
  const m = String(fwv ?? '').match(/v(\d+)\.(\d+)\.(\d+)/);
  return m ? m.slice(1, 4).map(Number) : null;
}
const fwAtLeast = (v, min) => v && (v[0] - min[0] || v[1] - min[1] || v[2] - min[2]) >= 0;

/**
 * Checks one attestation token against what the ceremony expects of it (02-protokol.md, 4.6).
 * `verified` is Attest.verify()'s result for the token (signature, aud, nonce, kid already checked).
 * Returns the list of failed checks and the warnings; an empty `failed` means accepted.
 *
 * @param {object} verified
 * @param {object} P
 * @param {object} want  {kind: 'session'|'pq'|'node'|'result', pub?: Uint8Array, skid?: string, descr?: string}
 */
export function checkAttestation(verified, P, want) {
  const failed = [], warn = [];
  const fail = (name, ok) => { if (!ok) failed.push(name); };
  const c = verified.claims ?? {}, k = c.key ?? {}, d = c.device ?? {};
  fail('token', verified.ok);
  if (want.skid) fail('same-module', verified.skid === want.skid);
  fail('policy', Array.isArray(d.policy) && !d.policy.includes('raw_ecdh_enabled'));
  const fw = fwVersion(d.fwv);
  fail('fw-min', fwAtLeast(fw, P.accept.fw_min.split('.').map(Number)));
  if (!d.fw_cid) (P.accept.trial ? warn : failed).push('fw-cid');
  if (TEST_SKIDS.includes(verified.skid) && !P.accept.trial) failed.push('test-module');
  if (want.pub) fail('pubkey', k.pubkey?.primary && eq(fromB64(k.pubkey.primary), want.pub));
  const props = k.properties ?? {};
  if (want.kind === 'session') {
    fail('type', k.type === P.session);
    fail('modes', canon(k.modes) === canon(['ECDH']));
    fail('origin', props.privatekey === true && props.derived === false);
    fail('descr', !want.descr || (k.descr && td.decode(fromB64(k.descr)) === want.descr));
  } else if (want.kind === 'pq') {
    fail('type', k.type === P.pq);
    fail('modes', canon([...(k.modes ?? [])].sort()) === canon(['HPKE', 'MLKEM']));
    fail('origin', props.privatekey === true && props.derived === false);
    fail('descr', !want.descr || (k.descr && td.decode(fromB64(k.descr)) === want.descr));
  } else if (want.kind === 'node') {
    fail('type', k.type === P.session);
    fail('modes', canon(k.modes) === canon(['ECDH']));
    fail('origin', props.privatekey === true && props.derived === true);
  } else if (want.kind === 'result') {
    fail('type', k.type === P.result.type);
    fail('origin', props.derived === true);
    if (k.label !== undefined) fail('label', k.label === P.result.label);
    if (want.kid) fail('kid', String(k.kid).toLowerCase() === want.kid);
    if (want.pub === undefined && want.resultPub) fail('pubkey', k.pubkey?.primary === want.resultPub);
  }
  if (c.auth?.org && P.origin && c.auth.org !== P.origin) warn.push('origin-differs');
  return { failed, warn };
}
