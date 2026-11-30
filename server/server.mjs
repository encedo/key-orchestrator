// Key Orchestrator - the contact box. One Node.js process, no npm dependencies, state in memory.
// It stores and hands out encrypted ceremony records; it cannot read them (the key is in the URL
// fragment of the link). Its one check: opening a ceremony and taking a seat need a fresh device
// attestation of an HEM, verified by the attestation service.
//
// Environment:
//   KO_PORT=8090  KO_HOST=127.0.0.1         where to listen (TLS is the front's job)
//   KO_ORIGIN=https://orchestrator.encedo.com   the public address (shown in the page)
//   KO_ATTEST=https://attest.encedo.com      the attestation service
//   KO_GATE=on|off                           off: no device attestation at the gate (local development only)
//   KO_TRIAL=on|off                          the page offers trial ceremonies (playground modules)
//   KO_MAX_SEATS=16  KO_MAX_CEREMONIES=500   limits
//   KO_CORS=*                                Access-Control-Allow-Origin for /api (a page served elsewhere, e.g. IPFS)
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const env = (k, d) => process.env[k] ?? d;
const CFG = {
  port: Number(env('KO_PORT', 8090)), host: env('KO_HOST', '127.0.0.1'),
  origin: env('KO_ORIGIN', 'https://orchestrator.encedo.com').replace(/\/+$/, ''),
  attest: env('KO_ATTEST', 'https://attest.encedo.com').replace(/\/+$/, ''),
  gate: env('KO_GATE', 'on') !== 'off', trial: env('KO_TRIAL', 'off') === 'on',
  maxSeats: Number(env('KO_MAX_SEATS', 16)), maxCeremonies: Number(env('KO_MAX_CEREMONIES', 500)),
  cors: env('KO_CORS', '*'),
};
const TTL = 12 * 3600 * 1000, NONCE_TTL = 5 * 60 * 1000, MAX_BODY = 64 * 1024, MAX_REC = 48 * 1024, MAX_RECS = 4000, WAIT_MAX = 25_000;
// The page: five files built by build.sh into dist/, read once at start. Nothing else is served.
const DIST = fileURLToPath(new URL('../dist/', import.meta.url));
const JS = 'text/javascript; charset=utf-8';
const PAGE = { '/': ['index.html', 'text/html; charset=utf-8'], '/app.css': ['app.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', JS], '/ceremony.js': ['ceremony.js', JS], '/hem-sdk.js': ['hem-sdk.js', JS] };
const FILES = new Map();
for (const [path, [name, type]] of Object.entries(PAGE)) {
  try { FILES.set(path, { body: readFileSync(join(DIST, name)), type }); } catch { throw new Error(`dist/${name} is missing: run ./build.sh first`); }
}

const ceremonies = new Map();   // cid -> {n, expires, seats: Map(token -> seat), recs: [], waiters: Set}
const nonces = new Map();       // b64 nonce -> expiry

const now = () => Date.now();
const b64u = (b) => Buffer.from(b).toString('base64url');
function sweep() {
  const t = now();
  for (const [k, c] of ceremonies) if (c.expires < t) { for (const w of c.waiters) w(); ceremonies.delete(k); }
  for (const [k, e] of nonces) if (e < t) nonces.delete(k);
}
setInterval(sweep, 60_000).unref();

// --- the gate --------------------------------------------------------------------------------

function claims(jwt) {
  const p = String(jwt).split('.');
  if (p.length !== 3) return null;
  try { return { h: JSON.parse(Buffer.from(p[0], 'base64url')), c: JSON.parse(Buffer.from(p[1], 'base64url')) }; } catch { return null; }
}

/**
 * A device attestation on a nonce this server issued: {jwt, crt}. Returns the module SKID.
 * privacy (set by the initiator for the ceremony): the token, the certificate path and the Encedo
 * revocation lists are checked here (core/device.mjs, from dist/), and attest.encedo.com is not asked.
 */
let localAttest = null;
async function gateCheck(g, privacy = false) {
  if (!CFG.gate) return 'gate-off';
  const j = claims(g?.jwt);
  if (!j) throw httpErr(403, 'gate: no attestation');
  const n = String(j.c.nonce ?? '').replace(/-/g, '+').replace(/_/g, '/');
  const key = Buffer.from(n, 'base64').toString('base64');
  if (!nonces.has(key) || nonces.get(key) < now()) throw httpErr(403, 'gate: unknown or expired nonce');
  if (j.c.aud !== 'ko1-gate') throw httpErr(403, 'gate: wrong audience');
  nonces.delete(key);                                   // single use
  if (privacy) {
    const [{ Attest }, { checkDevice }] = await Promise.all([import(new URL('../dist/hem-sdk.js', import.meta.url)), import(new URL('../dist/ceremony.js', import.meta.url))]);
    const v = await Attest.verify(g.jwt, { aud: 'ko1-gate', nonce: Buffer.from(key, 'base64') });
    if (!v.ok) throw httpErr(403, `gate: the attestation does not verify (${v.failed.join(', ')})`);
    const r = await checkDevice(localAttest ??= new Attest(CFG.attest), Attest, g.jwt, g.crt, { privacy: true }).catch((e) => ({ status: `unavailable: ${e.message}` }));
    if (r.status !== 'valid') throw httpErr(403, `gate: the module is not attested (${r.reason ?? r.status})`);
    if (r.revocation !== 'checked') throw httpErr(403, `gate: the Encedo revocation lists could not be read (${r.why})`);
    return String(j.h.kid ?? '').toLowerCase();
  }
  // Every gate check leaves from this server's address, so it meets attest's per-address limit
  // (POST 1/s, burst 10) when many join at once: a 429 is waited out, up to ~20 s.
  let r = null;
  for (let i = 0; i < 6; i++) {
    const x = await fetch(`${CFG.attest}/v1/device/validate`, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jwt: g.jwt, ...(g.crt ? { crt: g.crt } : {}) }) }).catch(() => null);
    if (x?.status === 429) { await new Promise((ok) => setTimeout(ok, 1000 * (i + 1))); continue; }
    r = await x?.json().catch(() => null);
    break;
  }
  if (r?.status !== 'valid') throw httpErr(403, `gate: the module is not attested (${r?.status ?? 'service unavailable'})`);
  return String(j.h.kid ?? '').toLowerCase();
}

// --- api ----------------------------------------------------------------------------------------

function httpErr(status, message) { const e = new Error(message); e.status = status; return e; }
const seatTokenOf = (req) => (req.headers.authorization ?? '').replace(/^Seat\s+/i, '');

function cer(cid) {
  if (!/^[0-9a-f]{32}$/.test(cid ?? '')) throw httpErr(400, 'bad ceremony id');
  const c = ceremonies.get(cid);
  if (!c || c.expires < now()) throw httpErr(404, 'no such ceremony');
  return c;
}
// One module, one seat. The playground modules share one attestation key (TEST_SKIDS in core/ko1.mjs),
// so with KO_TRIAL=on that key may hold several seats; with the gate off there is no module to compare.
const TEST_SKIDS = ['630f25cf431840efb3b5d437e358e61878ade0b8'];
function newSeat(c, skid) {
  const shared = skid === 'gate-off' || (CFG.trial && TEST_SKIDS.includes(skid));
  if (!shared && c.skids.includes(skid)) throw httpErr(409, 'this module already holds a seat');
  const seat = c.seats.size + 1, token = b64u(randomBytes(24));
  c.seats.set(token, seat);
  c.skids.push(skid);
  return { seat, seatToken: token };
}

const routes = [
  ['GET', /^\/api\/v1\/config$/, async () => ({ origin: CFG.origin, trial: CFG.trial, maxSeats: CFG.maxSeats, gate: CFG.gate, attest: CFG.attest })],
  ['GET', /^\/api\/v1\/gate$/, async () => {
    const nonce = randomBytes(32).toString('base64');
    nonces.set(nonce, now() + NONCE_TTL);
    return { nonce, aud: 'ko1-gate', expires: Math.floor((now() + NONCE_TTL) / 1000) };
  }],
  ['POST', /^\/api\/v1\/c$/, async (req, m, body) => {
    const { cid, n } = body;
    if (!/^[0-9a-f]{32}$/.test(cid ?? '') || ceremonies.has(cid)) throw httpErr(400, 'bad or used ceremony id');
    if (!Number.isInteger(n) || n < 2 || n > CFG.maxSeats) throw httpErr(400, `seats: 2..${CFG.maxSeats}`);
    sweep();
    if (ceremonies.size >= CFG.maxCeremonies) throw httpErr(503, 'too many open ceremonies');
    const privacy = body.privacy === true;
    const skid = await gateCheck(body.gate, privacy);
    const c = { n, privacy, expires: now() + TTL, seats: new Map(), skids: [], recs: [], waiters: new Set() };
    ceremonies.set(cid, c);
    return newSeat(c, skid);
  }],
  ['POST', /^\/api\/v1\/c\/([0-9a-f]{32})\/join$/, async (req, m, body) => {
    const c = cer(m[1]);
    if (c.seats.size >= c.n) throw httpErr(409, 'every seat is taken');
    const skid = await gateCheck(body.gate, c.privacy);
    if (c.seats.size >= c.n) throw httpErr(409, 'every seat is taken');
    return newSeat(c, skid);
  }],
  ['GET', /^\/api\/v1\/c\/([0-9a-f]{32})$/, async (req, m) => {
    const c = cer(m[1]);
    return { n: c.n, seated: c.seats.size, records: c.recs.length, expires: Math.floor(c.expires / 1000) };
  }],
  ['POST', /^\/api\/v1\/c\/([0-9a-f]{32})\/msg$/, async (req, m, body) => {
    const c = cer(m[1]);
    const seat = c.seats.get(seatTokenOf(req));
    if (!seat) throw httpErr(403, 'not a seat of this ceremony');
    const rec = body.rec;
    if (typeof rec?.iv !== 'string' || typeof rec?.ct !== 'string' || rec.iv.length > 32 || rec.ct.length > MAX_REC) throw httpErr(400, 'bad record');
    const to = body.to;
    if (to !== undefined && (!Number.isInteger(to) || to < 1 || to > c.n || to === seat)) throw httpErr(400, 'bad addressee');
    if (c.recs.length >= MAX_RECS) throw httpErr(507, 'the ceremony is full');
    const r = { seq: c.recs.length + 1, seat, ...(to ? { to } : {}), rec: { iv: rec.iv, ct: rec.ct }, at: Math.floor(now() / 1000) };
    c.recs.push(r);
    for (const w of c.waiters) w();
    return { seq: r.seq };
  }],
  ['GET', /^\/api\/v1\/c\/([0-9a-f]{32})\/msgs$/, async (req, m, body, url) => {
    // A seat reads every record without `to`, the ones to it and its own; without a seat token, record 1
    // only (the parameters, which a person reads before taking a seat).
    const c = cer(m[1]);
    const token = seatTokenOf(req), me = token ? c.seats.get(token) : null;
    if (token && !me) throw httpErr(403, 'not a seat of this ceremony');
    const mine = (r) => (me ? !r.to || r.to === me || r.seat === me : r.seq === 1);
    const after = Math.max(0, Number(url.searchParams.get('after') ?? 0) | 0);
    const wait = Math.min(WAIT_MAX, Math.max(0, Number(url.searchParams.get('wait') ?? 0) * 1000));
    const pick = () => c.recs.slice(after).filter(mine);
    const end = now() + wait;
    while (!pick().length && now() < end) {
      await new Promise((resolve) => {
        const done = () => { clearTimeout(t); c.waiters.delete(done); resolve(); };
        const t = setTimeout(done, end - now());
        c.waiters.add(done);
        req.on('close', done);
      });
      if (req.destroyed) break;
    }
    return { recs: pick() };
  }],
];

// --- http ------------------------------------------------------------------------------------------

const SEC = {
  'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY',
  // The page talks to the participant's own module (any https address), the attestation service and this server.
  'content-security-policy': "default-src 'self'; connect-src 'self' https:; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

function send(res, status, body, headers = {}) {
  const data = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  res.writeHead(status, { 'content-length': data.length, 'cache-control': 'no-store', ...SEC, ...headers });
  res.end(data);
}

async function readBody(req) {
  const chunks = []; let n = 0;
  for await (const ch of req) { n += ch.length; if (n > MAX_BODY) throw httpErr(413, 'body too large'); chunks.push(ch); }
  if (!n) return {};
  try { return JSON.parse(Buffer.concat(chunks)); } catch { throw httpErr(400, 'not JSON'); }
}

function servePage(res, path) {
  const f = FILES.get(/^\/c\/[0-9a-f]{32}$/.test(path) || path === '/check' ? '/' : path);
  if (!f) return false;
  send(res, 200, f.body, { 'content-type': f.type, 'cache-control': 'no-cache' });
  return true;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const cors = url.pathname.startsWith('/api/') ? { 'access-control-allow-origin': CFG.cors, 'access-control-allow-headers': 'content-type, authorization', 'access-control-allow-methods': 'GET, POST' } : {};
  try {
    if (req.method === 'OPTIONS' && cors['access-control-allow-origin']) return send(res, 204, '', cors);
    for (const [method, re, fn] of routes) {
      const m = url.pathname.match(re);
      if (!m || method !== req.method) continue;
      const body = req.method === 'POST' ? await readBody(req) : {};
      return send(res, 200, await fn(req, m, body, url), { 'content-type': 'application/json', ...cors });
    }
    if (url.pathname.startsWith('/api/')) return send(res, 404, { error: 'not found' }, { 'content-type': 'application/json', ...cors });
    if (req.method === 'GET' && servePage(res, url.pathname)) return;
    if (url.pathname === '/healthz') return send(res, 200, 'ok', { 'content-type': 'text/plain' });
    send(res, 404, 'not found', { 'content-type': 'text/plain' });
  } catch (e) {
    send(res, e.status ?? 500, { error: e.status ? e.message : 'internal error' }, { 'content-type': 'application/json', ...cors });
    if (!e.status) console.error(e);
  }
});
server.requestTimeout = 60_000;
server.headersTimeout = 15_000;

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  server.listen(CFG.port, CFG.host, () => console.log(`Key Orchestrator on http://${CFG.host}:${CFG.port}  origin=${CFG.origin} gate=${CFG.gate ? 'on' : 'off'} trial=${CFG.trial ? 'on' : 'off'}`));
}
export { server, CFG };
