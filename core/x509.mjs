// KO1 - revocation without asking anyone about the module: the Encedo CRLs (pki.encedo.com, public,
// the same file for everyone) are fetched, their signatures checked against the CA certificates of
// the chain, and every certificate of the chain looked up in its issuer's list. Plain DER and Web
// Crypto (ECDSA P-256 and RSA PKCS#1 v1.5 with SHA-256, what the Encedo PKI uses); browser and Node.
// The CA certificates come from pki.encedo.com too (encedoCas): trust is the pinned SHA-256 of the root
// and of the device CAs (hem-sdk, Attest#verifyDevice), not where the files were read, so privacy mode
// asks attest.encedo.com nothing.
// url -> {until, bytes: Promise<Uint8Array>}. A file is kept as long as pki.encedo.com allows
// (Cache-Control max-age, now 3600 s), DEFAULT_TTL when it says nothing, a list never past its
// nextUpdate: a server lives for weeks and must see a revocation published after it started.
const files = new Map();
export const DEFAULT_TTL = 10 * 60 * 1000;
export const PKI = 'https://pki.encedo.com';
export const CA_FILES = ['root-ca.pem', 'intermediates-chain.pem', 'epa-intermediates-chain.pem'];
const maxAge = (r) => { const m = /max-age=(\d+)/i.exec(r.headers?.get?.('cache-control') ?? ''); return m ? Number(m[1]) * 1000 : DEFAULT_TTL; };

/** One file of pki.encedo.com; while a fetch runs, every caller waits for it. */
function get(url, fetchFn) {
  let hit = files.get(url);
  if (!hit || Date.now() >= hit.until) {
    hit = { until: Infinity };
    hit.bytes = fetchFn(url).then(async (r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      hit.until = Date.now() + maxAge(r);
      return new Uint8Array(await r.arrayBuffer());
    });
    hit.bytes.catch(() => { if (files.get(url) === hit) files.delete(url); });
    files.set(url, hit);
  }
  return hit;
}

/**
 * The Encedo CA certificates (root, attestation, custody, EPA custody) from pki.encedo.com, as PEM.
 * @returns {Promise<Array<string>>}
 */
export async function encedoCas({ fetchFn = globalThis.fetch } = {}) {
  const texts = await Promise.all(CA_FILES.map(async (f) => new TextDecoder().decode(await get(`${PKI}/${f}`, fetchFn).bytes)));
  const pems = [...new Set(texts.flatMap((t) => t.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? []))];
  if (!pems.length) throw new Error(`${PKI}: no certificates`);
  return pems;
}

/**
 * @param {string|Uint8Array} deviceCrt  base64 DER, PEM or bytes
 * @param {Array<string>} caPems         the Encedo CA certificates (encedoCas())
 * @returns {Promise<{revoked: false, checked: true, until: number} | {revoked: true, who: string} | {revoked: false, checked: false, why: string}>}
 *          until: when the first of the lists read is to be read again (ms)
 */
export async function crlCheck(deviceCrt, caPems, { now = Date.now(), fetchFn = globalThis.fetch } = {}) {
  const pool = caPems.map((p) => cert(der(p)));
  let c = cert(der(deviceCrt)), until = Infinity;
  for (let depth = 0; depth < 6; depth++) {
    if (eq(c.issuer, c.subject)) return { revoked: false, checked: true, until };          // the root: nothing above it
    const up = pool.find((p) => eq(p.subject, c.issuer));
    if (!up) return { revoked: false, checked: false, why: `no issuer for ${cn(c.subject)}` };
    const url = c.crl.find((u) => u.startsWith('https://'));
    if (!url) return { revoked: false, checked: false, why: `${cn(c.subject)} names no revocation list` };
    let l;
    try {
      const hit = get(url, fetchFn);
      l = crl(await hit.bytes);
      if (l.nextUpdate) hit.until = Math.min(hit.until, l.nextUpdate);
      until = Math.min(until, hit.until);
    } catch (e) { files.delete(url); return { revoked: false, checked: false, why: `${url}: ${e.message}` }; }
    if (!eq(l.issuer, c.issuer)) return { revoked: false, checked: false, why: `${url} is not from ${cn(c.issuer)}` };
    if (!(await signedBy(l, up))) return { revoked: false, checked: false, why: `${url}: the signature does not verify` };
    if (l.nextUpdate && l.nextUpdate < now) return { revoked: false, checked: false, why: `${url} is out of date` };
    if (l.revoked.some((s) => eq(s, c.serial))) return { revoked: true, who: cn(c.subject) };
    c = up;
  }
  return { revoked: false, checked: false, why: 'chain too long' };
}

// --- DER ------------------------------------------------------------------------------------------

function tlv(b, i) {
  let len = b[i + 1], hl = 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let k = 0; k < n; k++) len = len * 256 + b[i + 2 + k]; hl += n; }
  return { tag: b[i], start: i, hs: i + hl, end: i + hl + len };
}
function kids(b, t) { const out = []; for (let i = t.hs; i < t.end;) { const c = tlv(b, i); out.push(c); i = c.end; } return out; }
const raw = (b, t) => b.subarray(t.start, t.end);
const val = (b, t) => b.subarray(t.hs, t.end);
const hex = (u) => Array.from(u, (x) => x.toString(16).padStart(2, '0')).join('');
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const int = (u) => { let i = 0; while (i < u.length - 1 && u[i] === 0) i++; return u.subarray(i); };

function der(x) {
  if (x instanceof Uint8Array) return x;
  const s = String(x).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0));
}

function cert(b) {
  const [tbs, alg, sig] = kids(b, tlv(b, 0));
  const f = kids(b, tbs);
  const o = f[0].tag === 0xa0 ? 1 : 0;
  const ext = f.find((t) => t.tag === 0xa3);
  const crl = [];
  if (ext) for (const e of kids(b, kids(b, ext)[0])) {
    const [oid, ...rest] = kids(b, e);
    if (hex(val(b, oid)) !== '551d1f') continue;
    const v = val(b, rest[rest.length - 1]);                // the OCTET STRING around the extension's DER
    walk(v, tlv(v, 0), (t) => { if (t.tag === 0x86) crl.push(new TextDecoder().decode(val(v, t))); });
  }
  return { serial: int(val(b, f[o])), issuer: raw(b, f[o + 2]), subject: raw(b, f[o + 4]), spki: raw(b, f[o + 5]), crl, tbs: raw(b, tbs), alg: algOid(b, alg), sig: bits(b, sig) };
}

function crl(b) {
  const [tbs, alg, sig] = kids(b, tlv(b, 0));
  const f = kids(b, tbs);
  let i = f[0].tag === 0x02 ? 1 : 0;
  i++;                                                     // signature algorithm
  const issuer = raw(b, f[i++]);
  i++;                                                     // thisUpdate
  let nextUpdate = null;
  if (f[i] && (f[i].tag === 0x17 || f[i].tag === 0x18)) nextUpdate = time(b, f[i++]);
  const revoked = f[i]?.tag === 0x30 ? kids(b, f[i]).map((e) => int(val(b, kids(b, e)[0]))) : [];
  return { issuer, nextUpdate, revoked, tbs: raw(b, tbs), alg: algOid(b, alg), sig: bits(b, sig) };
}

function walk(b, t, fn) { fn(t); if (t.tag & 0x20) for (const c of kids(b, t)) walk(b, c, fn); }
function algOid(b, t) { return hex(val(b, kids(b, t)[0])); }
function bits(b, t) { return val(b, t).subarray(1); }
function time(b, t) {
  const s = new TextDecoder().decode(val(b, t));
  const y = t.tag === 0x17 ? (Number(s.slice(0, 2)) < 50 ? 2000 : 1900) + Number(s.slice(0, 2)) : Number(s.slice(0, 4));
  const r = s.slice(t.tag === 0x17 ? 2 : 4);
  return Date.UTC(y, Number(r.slice(0, 2)) - 1, Number(r.slice(2, 4)), Number(r.slice(4, 6)), Number(r.slice(6, 8)), Number(r.slice(8, 10)));
}
function cn(name) {
  let out = '?';
  walk(name, tlv(name, 0), (t) => {
    if (t.tag === 0x30) { const k = kids(name, t); if (k.length === 2 && k[0].tag === 0x06 && hex(val(name, k[0])) === '550403') out = new TextDecoder().decode(val(name, k[1])); }
  });
  return out;
}

const ECDSA_SHA256 = '2a8648ce3d040302', RSA_SHA256 = '2a864886f70d01010b';
async function signedBy(doc, issuer) {
  const s = globalThis.crypto.subtle;
  if (doc.alg === ECDSA_SHA256) {
    const key = await s.importKey('spki', issuer.spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const [r, sv] = kids(doc.sig, tlv(doc.sig, 0)).map((t) => int(val(doc.sig, t)));
    if (r.length > 32 || sv.length > 32) return false;
    const rs = new Uint8Array(64); rs.set(r, 32 - r.length); rs.set(sv, 64 - sv.length);
    return s.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, rs, doc.tbs);
  }
  if (doc.alg === RSA_SHA256) {
    const key = await s.importKey('spki', issuer.spki, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return s.verify('RSASSA-PKCS1-v1_5', key, doc.sig, doc.tbs);
  }
  return false;
}
