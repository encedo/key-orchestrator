// Key Orchestrator - the page. Screens E1-E9 of 01-flow-ui.md, drawn from one state object S.
// Everything cryptographic is in /core (the same code the headless trial runs); this file only
// asks the person, shows what the engine reports and draws it in the Manager's style.
// build.sh bundles app/*.mjs and the board client into app.js; the SDK (hem-sdk.js) and the ceremony
// algorithm (ceremony.js = core/ko1.mjs + core/ceremony.mjs) stay files of their own.
import { HEM, Attest, entropyToMnemonic } from '/hem-sdk.js';
import * as K from '/ceremony.js';
import { Participant } from '/ceremony.js';
import { HttpBoard } from '../core/board-http.mjs';
import { h, mark, copyButton, Count, count, clock, hms, left } from './ui.mjs';
import { makeAuthorize } from './auth.mjs';
import { treeFigure, pairsText, pill } from './tree.mjs';

const root = document.getElementById('app');
const attestSvc = new Attest();
const S = {
  cfg: null, board: null, role: null, screen: 'start', err: null,
  hemUrl: load('ko.module') ?? 'https://my.ence.do', hem: null, signedIn: null, verdict: null,
  P: null, link: null, p: null, info: {}, log: [], confirm: null, confirmed: false, record: null, left: [],
};

function load(k) { try { return localStorage.getItem(k); } catch { return null; } }
function save(k, v) { try { localStorage.setItem(k, v); } catch { /* private window */ } }
const log = (line) => { S.log.push(`${hms()}  ${line}`); if (S.log.length > 400) S.log.shift(); };

const authorize = makeAuthorize(() => S.hem, { log, host: () => new URL(S.hemUrl).host, onSignedIn: (m) => { S.signedIn = m; } });

// --- the engine ------------------------------------------------------------------------------------

function participant() {
  if (S.p) return S.p;
  S.p = new Participant({
    get hem() { return S.hem; },
    Attest, attestSvc, entropyToMnemonic, board: S.board, authorize,
    confirm: () => new Promise((resolve) => { S.confirm = resolve; draw(); }),
    onState: (state, info) => {
      S.info = info;
      S.screen = { creating: 'seats', seated: 'seats', confirming: 'fingerprint', running: 'rounds', sealed: 'record', stopped: 'stopped' }[state] ?? S.screen;
      if (state === 'running') log(info.node ? (info.node === 'result' ? 'deriving the result key' : `deriving working key ${info.node}`) : 'post-quantum shares');
      if (state === 'seated') log(`seat ${info.seat} taken`);
      if (state === 'stopped') { log(`stopped: ${info.reason}`); S.left = info.left ?? []; }
      draw();
    },
  });
  return S.p;
}

function start() {
  participant().run().then((rec) => { S.record = rec; log(`sealed ${rec.result.kid}`); draw(); }, () => draw());
}

// --- screens -------------------------------------------------------------------------------------------

const SCREENS = { start: E1, module: E2, create: E3, invite: E5, seats: E4, fingerprint: E6, rounds: E7, record: E8, stopped: E9, broken: Ebroken };
const CENTRED = ['start', 'module', 'create', 'invite', 'broken'];
let sig = '';

function draw() {
  sig = signature();
  const screen = SCREENS[S.screen]();
  root.className = CENTRED.includes(S.screen) ? 'app centered' : 'app';
  root.replaceChildren(...(CENTRED.includes(S.screen) ? [screen] : [rail(), h('main.main', {}, trialBand(), screen)]));
}
const signature = () => `${S.screen}:${S.p?.messages.length ?? 0}:${S.p?.verified.size ?? 0}:${S.confirmed}:${S.log.length}`;
setInterval(() => { if (!CENTRED.includes(S.screen) && signature() !== sig) draw(); }, 700);

function trialBand() {
  return S.P?.accept.trial ? h('div.trial-band', {}, h('b', {}, 'Trial'), h('span', {}, 'Playground modules take part. Their keys are kept on a shared server and are not secret: use this for trying the flow only.')) : null;
}

function brand(sub = 'Key Orchestrator') {
  return h('div.brand', {}, mark(40), h('div.masthead', {}, h('span', {}, h('b', {}, 'Encedo HEM'), `  ${sub}`)));
}

function cardHead(left, right) { return h('div.card-head', {}, h('span', {}, left), h('span.v', {}, right)); }
function items(list) { return h('dl.stack', {}, ...list.map(([t, d]) => h('div.item', {}, h('dt', {}, t), h('dd', {}, d)))); }
function errorLine() { return S.err ? h('p.error', { role: 'alert' }, S.err) : null; }

// E1 - Start
function E1() {
  return h('div.signin.wide', {}, brand(),
    h('div.card', {}, cardHead('KEY CEREMONY', S.cfg?.origin ? new URL(S.cfg.origin).host : ''),
      h('div.card-body', {},
        h('h1', {}, 'One key, made together, sealed in every module.'),
        h('div.steps', {},
          step(1, 'Connect your module', ' — it makes a session key and proves the key was made inside it.'),
          step(2, 'Seat the others', ' — one link; only attested modules can take a seat.'),
          step(3, 'Compare six words, then run the rounds', ' — each module derives the same key and attests it.')),
        h('div.row', {},
          h('button.button', { onclick: () => { S.role = 'initiator'; S.screen = 'module'; S.err = null; draw(); } }, 'Open a ceremony'),
          h('button.button.plain', { onclick: () => { const l = prompt('Paste the link you were sent:'); if (l) location.href = l.trim(); } }, 'I have a link')),
        items([
          ['Everyone at once', 'All modules have to be reachable while the rounds run. The rounds take seconds; comparing the words takes a call.'],
          ['Every module holds the whole key', 'This makes copies, not shares: any one module can use the key alone.'],
          ['The server', 'It passes sealed messages and cannot read them. It can stop a ceremony; it cannot join one.'],
          ['Post-quantum', 'A second secret, passed with ML-KEM, goes into the key. Recording the ceremony is not enough to work the key out later.'],
        ]))),
    h('p.note', {}, `Protocol ${K.VERSION} · firmware ${K.FW_MIN[K.VERSION].join('.')} or later`));
}
const step = (n, b, rest) => h('div.step', {}, h('span.step-n', {}, String(n).padStart(2, '0')), h('p', {}, h('b', {}, b), rest));

// E2 - The module
function E2() {
  const url = h('input.mono', { id: 'ko-url', value: S.hemUrl, autocomplete: 'url', spellcheck: 'false' });
  const busy = S.info.checking;
  const v = S.verdict;
  const body = h('div.card-body', {},
    h('div.stack-s', {}, h('p.eyebrow', {}, v ? 'The module answered' : 'Your module'),
      h('h1', {}, v ? verdictLine(v) : 'Connect the module that will hold the key.')),
    v ? null : h('form.stack', { onsubmit: (e) => { e.preventDefault(); connect(url.value.trim()); } },
      h('div.field', {}, h('label', { for: 'ko-url' }, 'Module address'), url,
        h('p.hint', {}, 'The address you open the Manager at, e.g. https://my.ence.do. The module must accept this site (Settings → allowed origins).')),
      h('p.note', {}, S.role === 'initiator'
        ? 'This page will ask for keymgmt:gen and keymgmt:use:<the keys it makes>. It cannot list, change or delete your other keys.'
        : 'Joining makes two keys in the module and asks to use only those.'),
      errorLine(),
      h('button.button.wide', { type: 'submit', disabled: busy }, busy ? 'Checking the module…' : 'Connect the module')),
    v ? verdictGrid(v) : null,
    v ? errorLine() : null,
    v ? h('div.row', {},
      h('button.button', { disabled: !v.usable, onclick: () => (S.role === 'initiator' ? (S.screen = 'create', S.err = null, draw()) : takeSeat()) },
        S.role === 'initiator' ? 'Set up the ceremony' : 'Make the keys and take a seat'),
      h('button.button.plain', { onclick: () => { S.verdict = null; S.err = null; draw(); } }, 'Another module')) : null);
  return h('div.signin', {}, brand(), h('div.card', {}, cardHead('MODULE', v ? `${new URL(S.hemUrl).host} · ${v.fw}` : ''), body));
}

async function connect(url) {
  S.err = null; S.info = { checking: true }; draw();
  try {
    if (!/^https:\/\//.test(url)) throw new Error('The address starts with https://.');
    S.hemUrl = url; save('ko.module', url);
    S.hem = new HEM(url);
    const st = await S.hem.getStatus({ timeoutMs: 8000 });
    if ('inited' in st) throw new Error('This module is not personalised yet. Set it up in the Manager first.');
    const ver = await S.hem.getVersion({ timeoutMs: 8000 });
    const token = await authorize(['keymgmt:gen'], 'Check that this is a genuine module');
    const nonce = K.random(32), aud = 'ko1-check';
    const jwt = await S.hem.attest(token, { nonce, aud });
    const r = await Attest.verify(jwt, { aud, nonce, kid: null });
    const { crt } = await S.hem.getAttestation(token);
    const dev = await attestSvc.validate(jwt, { crt }).catch(() => ({ status: 'unavailable' }));
    const d = r.claims?.device ?? {};
    S.verdict = judge({ ok: r.ok, status: dev.status, assurance: dev.assurance, fwv: d.fwv ?? ver.fwv, fw: (K.fwVersion(d.fwv ?? ver.fwv) ?? ['?']).join('.'),
      fwCid: !!d.fw_cid, policy: d.policy ?? [], auth: r.auth, skid: r.skid, test: K.TEST_SKIDS.includes(r.skid) });
    log(`module ${new URL(url).host}: ${dev.status}${dev.assurance ? ` (${dev.assurance})` : ''}`);
  } catch (e) {
    S.err = e?.code === 'network' || e?.code === 'timeout' ? 'The module did not answer. Check the address, and that the module accepts this site.' : e.message;
    S.verdict = null;
  }
  S.info = {}; draw();
}

/** What the module may do here, given what the ceremony accepts (P), or the service offers (no P yet). */
function judge(v) {
  const P = S.P, trialOk = P ? P.accept.trial : S.cfg?.trial;
  const lv = P ? P.accept.levels : ['hard', 'soft'];
  let line = 'The module is genuine and keeps its secrets.', usable = true;
  if (v.policy.includes('raw_ecdh_enabled')) { line = 'This module hands out raw shared secrets. It cannot take a seat.'; usable = false; }
  else if (v.status === 'unavailable') { line = 'The module could not be checked: attest.encedo.com did not answer.'; usable = false; }
  else if (!v.ok || v.status !== 'valid') { line = 'This module could not be confirmed as genuine. It cannot take a seat.'; usable = false; }
  else if (v.test && !trialOk) { line = 'This is a playground module. It can take part in trial ceremonies only.'; usable = false; }
  else if (!v.fwCid && !trialOk) { line = 'This module runs a development build. It cannot take a seat.'; usable = false; }
  else if (!lv.includes(v.assurance)) { line = `This module is ${v.assurance === 'soft' ? 'an EPA' : 'a PPA'}. The ceremony takes ${lv.map((l) => (l === 'hard' ? 'PPA' : 'EPA')).join(' and ')} modules only.`; usable = false; }
  else if (v.test) line = 'This is a playground module: fine for a trial, not for a real key.';
  return { ...v, line, usable };
}
const verdictLine = (v) => v.line;

function verdictGrid(v) {
  const cell = (t, d, risk = false) => h('div', {}, h('dt', {}, t), h(`dd${risk ? '.risk' : ''}`, {}, d));
  const a = v.auth;
  return h('dl.status-grid', {},
    cell('Genuine', v.status === 'valid' ? 'yes' : v.status, v.status !== 'valid'),
    cell('Assurance', v.assurance === 'hard' ? 'hard · PPA' : v.assurance === 'soft' ? 'soft · EPA' : '—'),
    cell('Firmware', `${v.fw}${v.fwCid ? ' · release' : ' · development'}`, !v.fwCid),
    cell('Raw ECDH', v.policy.includes('raw_ecdh_enabled') ? 'on' : 'off', v.policy.includes('raw_ecdh_enabled')),
    cell('Signed in', a ? `${a.method === 'ext' ? 'phone' : 'password'} · ${a.age} s ago` : '—'),
    cell('Module key', h('span.mono', {}, `${v.skid.slice(0, 12)}…`), v.test));
}

// E3 - New ceremony
const TYPES = [['Symmetric', ['AES256', 'AES192', 'AES128']], ['HMAC', ['SHA2-256', 'SHA2-384', 'SHA2-512', 'SHA3-256', 'SHA3-384', 'SHA3-512']],
  ['Signing / agreement', ['ED25519', 'ED448', 'SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1', 'CURVE25519', 'CURVE448']]];
const MODES = { SECP256R1: ['ECDH,ExDSA', 'ExDSA', 'ECDH'], SECP384R1: ['ECDH,ExDSA', 'ExDSA', 'ECDH'], SECP521R1: ['ECDH,ExDSA', 'ExDSA', 'ECDH'], SECP256K1: ['ECDH,ExDSA', 'ExDSA', 'ECDH'], ED25519: ['', 'ECDH'] };

function E3() {
  const f = S.form ??= { n: 3, type: 'AES256', mode: '', label: '', descr: '', accept: S.verdict?.test ? 'trial' : 'hard', ttl: 2 };
  const set = (k) => (e) => { f[k] = e.target.type === 'number' ? Number(e.target.value) : e.target.value; if (k === 'type') f.mode = (MODES[f.type] ?? [''])[0]; draw(); };
  const dBytes = new TextEncoder().encode(f.descr).length;
  const modes = MODES[f.type];
  const accepts = [['hard', 'PPA only'], ['hard,soft', 'PPA and EPA'], ...(S.cfg?.trial ? [['trial', 'Trial — playground modules']] : [])];
  const body = h('form.card-body', { onsubmit: (e) => { e.preventDefault(); openCeremony(); } },
    h('div.stack-s', {}, h('p.eyebrow', {}, 'New ceremony'), h('h1', {}, 'Nothing is made until every module has answered.')),
    h('div.form-grid', {},
      field('Modules', h('input', { type: 'number', min: 2, max: S.cfg?.maxSeats ?? 16, value: f.n, onchange: set('n') }), `2 to ${S.cfg?.maxSeats ?? 16}, yours included. ${f.n} modules: ${Math.ceil(Math.log2(Math.max(2, f.n)))} round(s).`),
      field('Resulting key', h('select', { onchange: set('type') }, ...TYPES.map(([g, ts]) => h('optgroup', { label: g }, ...ts.map((t) => h('option', { value: t, selected: t === f.type }, t))))),
        f.type.startsWith('SHA') ? 'A module can hand out bytes derived from this key (HMAC).' : null),
      modes ? field('Use', h('select', { onchange: set('mode') }, ...modes.map((m) => h('option', { value: m, selected: m === f.mode }, m || 'signing only')))) : null,
      field('Label', h('input', { value: f.label, maxlength: 64, required: true, oninput: (e) => { f.label = e.target.value; }, onchange: () => draw() }), '1 to 64 characters, ASCII. Every module stores the key under it.'),
      field('Description', h('input', { value: f.descr, oninput: (e) => { f.descr = e.target.value; }, onchange: () => draw() }),
        h('span', {}, `${dBytes} / 128 bytes${dBytes ? ' · stored as ' : ''}`, dBytes ? h('span.mono', {}, K.toB64(new TextEncoder().encode(f.descr)).slice(0, 40)) : null)),
      field('Accept', h('select', { onchange: set('accept') }, ...accepts.map(([v, l]) => h('option', { value: v, selected: v === f.accept }, l)))),
      field('Open for', h('select', { onchange: set('ttl') }, ...[1, 2, 4, 8, 12].map((t) => h('option', { value: t, selected: t === Number(f.ttl) }, `${t} h`))))),
    errorLine(),
    h('div.row', {}, h('button.button', { type: 'submit', disabled: S.info.opening }, S.info.opening ? 'Making the keys…' : 'Make the keys and open the ceremony'),
      h('button.button.plain', { type: 'button', onclick: () => { S.screen = 'module'; draw(); } }, 'Back')),
    items([
      ['What stays in your module', 'A session key and a post-quantum key (kept, as the trail of the new key), the new key itself. Working keys are deleted at the end, with your consent.'],
      ['What the others will see', 'Your module\'s attestation: firmware, assurance, how you signed in.'],
    ]));
  return h('div.signin.wide', {}, brand(), h('div.card', {}, cardHead('CEREMONY', new URL(S.hemUrl).host), body));
}
function field(label, input, hint) { return h('div.field', {}, h('label', {}, label), input, hint ? h('p.hint', {}, hint) : null); }

async function openCeremony() {
  const f = S.form;
  S.err = null;
  try {
    if (!/^[\x20-\x7e]{1,64}$/.test(f.label)) throw new Error('The label is 1 to 64 ASCII characters.');
    const trial = f.accept === 'trial';
    const P = K.makeParams({ n: f.n, result: { type: f.type, label: f.label, ...(f.descr ? { descr: f.descr } : {}), ...(f.mode ? { mode: f.mode } : {}) },
      accept: { levels: trial ? ['hard', 'soft'] : f.accept.split(','), trial }, origin: S.cfg.origin, ttl: Number(f.ttl) * 3600 });
    S.P = P;
    const j = judge(S.verdict);
    if (!j.usable) { S.P = null; throw new Error(j.line); }
    S.info = { opening: true }; draw();
    S.link = await participant().open(P);
    log(`ceremony ${P.cid} opened`);
    start();
  } catch (e) { S.err = e.message; S.info = {}; }
  draw();
}

// E5 - Invitation (participant)
function E5() {
  const P = S.P;
  if (!P) return h('div.signin', {}, brand(), h('div.card', {}, cardHead('INVITATION', ''), h('div.card-body', {}, h('h1', {}, S.err ? 'This link does not open a ceremony.' : 'Reading the invitation…'), errorLine())));
  const grid = h('dl.status-grid', {},
    ...[['Resulting key', `${P.result.type}${P.result.mode ? ` · ${P.result.mode}` : ''}`], ['Label', P.result.label], ['Modules', String(P.n)],
      ['Accepts', P.accept.trial ? 'trial (playground)' : P.accept.levels.map((l) => (l === 'hard' ? 'PPA' : 'EPA')).join(' + ')], ['Open until', clock(P.expires)], ['Protocol', `${P.v} · firmware ${P.accept.fw_min}+`]]
      .map(([t, d]) => h('div', {}, h('dt', {}, t), h('dd', {}, d))));
  return h('div.signin.wide', {}, brand(), trialBand(),
    h('div.card', {}, cardHead('INVITATION', new URL(P.origin).host),
      h('div.card-body', {},
        h('div.stack-s', {}, h('p.eyebrow', {}, 'Invitation'), h('h1', {}, `You are asked to make a key with ${count(P.n - 1)} other module${P.n > 2 ? 's' : ''}.`)),
        grid,
        P.result.descr ? h('p.soft', {}, 'Description: ', h('span.mono', {}, K.toB64(new TextEncoder().encode(P.result.descr)))) : null,
        h('p.soft', {}, 'Who opened it, only you can tell: the modules prove they are genuine, not whose they are. You will compare six words with the others before any key is made.'),
        h('div.row', {}, h('button.button', { onclick: () => { S.screen = 'module'; S.err = null; draw(); } }, 'Connect my module'),
          h('button.button.plain', { onclick: () => { location.href = '/'; } }, 'Decline')),
        items([['What joining leaves in your module', 'A session key and a post-quantum key (kept), the new key. Working keys are deleted at the end.'],
          ['What you cannot undo', 'Once the key is sealed, it cannot be taken back from the other modules.']]))));
}

async function takeSeat() {
  S.err = null; S.screen = 'seats'; draw();
  try { await participant().accept(); start(); } catch (e) { S.err = e.message; S.screen = 'module'; }
  draw();
}

// The rail
function rail() {
  const order = ['module', 'seats', 'fingerprint', 'rounds', 'record'];
  const now = S.screen === 'stopped' ? -1 : order.indexOf(S.screen);
  const names = ['Module', 'Seats', 'Fingerprint', 'Rounds', 'Record'];
  return h('aside.rail', {},
    h('div.brand', {}, mark(36), h('div.name', {}, h('b', {}, 'Encedo HEM'), h('span', {}, 'Key Orchestrator'))),
    h('ol.stages', {}, ...names.map((n, i) => h('li', { dataset: { state: i < now || S.screen === 'record' ? 'done' : i === now ? 'now' : S.screen === 'stopped' ? 'failed' : 'later' } },
      h('span.n', {}, String(i + 1).padStart(2, '0')), h('span', {}, n)))),
    h('div.sidebar-foot', {},
      h('span.host', {}, new URL(S.hemUrl).host),
      h('span', {}, S.p?.seat ? `seat ${S.p.seat} of ${S.P?.n}` : ''),
      S.P ? h('span', {}, `ceremony ${S.P.cid.slice(0, 8)}…`) : null,
      h('a', { href: '/', onclick: (e) => { if (!['record', 'stopped'].includes(S.screen) && !confirm('Leave the ceremony? Your module keeps the keys it made.')) e.preventDefault(); else S.hem?.clearKeys?.(); } }, 'Leave')));
}

// E4 - Seats
function E4() {
  const P = S.P, p = S.p;
  if (!P || !p?.seat) return h('div.page-head', {}, h('p.eyebrow', {}, 'Seats'), h('h1', {}, 'Your module is making the keys.'), errorLine());
  const seats = new Map(p.messages.filter((m) => m.t === 'seat').map((m) => [m._seat, m]));
  const ver = p.verified;
  const head = seats.size === P.n ? 'Every seat is taken.' : `${Count(seats.size)} of ${count(P.n)} modules are seated.`;
  const rows = Array.from({ length: P.n }, (_, i) => i + 1).map((n) => {
    const m = seats.get(n), v = ver.get(n);
    return h('tr', {}, h('td', {}, String(n)), h('td.kid', {}, m ? `${m.skid.slice(0, 20)}…` : '—'),
      h('td', {}, v ? v.assurance : '—'),
      h('td.state', {}, m ? (v ? h('span.pill.sealed', {}, h('i'), 'attested') : h('span.pill', {}, h('i'), 'announced')) : h('span.pill', {}, h('i'), 'waiting'), n === p.seat ? h('span.muted', {}, '  you') : null));
  });
  return h('div.stack-l', {},
    h('div.page-head', {}, h('p.eyebrow', {}, 'Seats'), h('h1', {}, head), h('p', {}, 'Each module that takes a seat shows the others an attestation of its keys. Every browser checks every seat itself.')),
    S.role === 'initiator' && S.link ? h('div.card.invite', {}, cardHead('INVITATION', `open for ${left(P.expires)}`),
      h('div.card-body', {},
        h('div.field', {}, h('div.field-head', {}, h('span.name', {}, 'Link'), copyButton(S.link, 'Copy the link')), h('div.blob', {}, S.link)),
        h('p.soft', {}, 'Send it to the others yourself. The part after # never reaches the server. Whoever holds this link and a genuine module can take a seat — that is why you will compare words next.'))) : null,
    h('div.card', {}, h('div.table-wrap', {}, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Seat'), h('th', {}, 'Module key'), h('th', {}, 'Tier'), h('th', {}, 'State'))),
      h('tbody', {}, rows)))),
    errorLine());
}

// E6 - Fingerprint
function E6() {
  const p = S.p, P = S.P;
  const words = p.words ?? [];
  const confirms = new Set(p.messages.filter((m) => m.t === 'confirm').map((m) => m._seat));
  const path = K.pathOf(p.tree, p.seat);
  const partner = path[0]?.sibling;
  return h('div.stack-l', {},
    h('div.page-head', {}, h('p.eyebrow', {}, 'Fingerprint'), h('h1', {}, `${Count(P.n)} modules are seated. Compare the words before anyone goes on.`)),
    h('div.card.lifted', {}, h('div.card-body', {},
      h('div.words', {}, ...words.map((w, i) => h('span', {}, h('i', {}, String(i + 1)), w))),
      h('p.soft', {}, `Read them aloud on a call. All ${count(P.n)} people should hear the same six words. If one differs, stop.`),
      S.confirmed ? h('p.notice', {}, 'You confirmed. Waiting for the others.') : h('div.row', {},
        h('button.button', { disabled: !S.confirm, onclick: () => { S.confirmed = true; S.confirm?.(true); log('fingerprint confirmed'); draw(); } }, 'The words match'),
        h('button.button.exposed', { disabled: !S.confirm, onclick: () => { S.confirmed = true; S.confirm?.(false); draw(); } }, 'Stop the ceremony')))),
    h('div.stack-s', {},
      h('div.pairs', {}, h('b', {}, 'PAIRS'), ...pairsText(p.tree).map((t) => h('span', {}, t))),
      partner ? h('p.soft', {}, `In round 1 you are paired with ${partner.leaf ? `seat ${partner.lo}` : `seats ${partner.lo} to ${partner.hi}`}.`) : null,
      h('div.row', {}, h('span.note', {}, 'MATCHED BY'), ...Array.from({ length: P.n }, (_, i) => i + 1).map((s) => h(`span.pill${confirms.has(s) ? '.sealed' : ''}`, {}, h('i'), String(s))))),
    treeFigure(p.tree, { me: p.seat, state: (v) => (v.leaf ? 'sealed' : 'wait'), result: P.result.label }),
    items([['Why this step is yours', `The modules prove they are genuine. They cannot prove whose they are. The six words are how you check that the ${count(P.n)} modules here are the ones you meant.`]]));
}

// E7 - Rounds
function nodeState(v) {
  const p = S.p, msgs = p.messages;
  if (v.leaf) return msgs.some((m) => m.t === 'seat' && m._seat === v.lo) ? 'sealed' : 'wait';
  if (v === p.tree) {
    const n = new Set(msgs.filter((m) => m.t === 'sealed').map((m) => m._seat)).size;
    return n === S.P.n ? 'sealed' : n ? 'busy' : 'wait';
  }
  const ann = msgs.filter((m) => m.t === 'node' && m.id === v.id);
  const pubs = new Set(ann.map((m) => m.pub));
  if (pubs.size > 1) return 'bad';
  return ann.length === v.hi - v.lo + 1 ? 'sealed' : ann.length ? 'busy' : 'wait';
}
function E7() {
  const p = S.p, P = S.P, R = p.tree.h;
  const r = S.info.round ?? 0;
  const head = S.info.node === 'result' ? 'The modules are signing the new key.' : r ? `Round ${r} of ${R} is running.` : 'The modules are exchanging the post-quantum shares.';
  return h('div.stack-l', {},
    h('div.page-head', {}, h('p.eyebrow', {}, 'Rounds'), h('h1', {}, head), h('p', {}, 'Keep this page open. Your module is doing its part.')),
    progress(S.info.node === 'result' ? R : Math.max(0, r - 1), R),
    treeFigure(p.tree, { me: p.seat, state: nodeState, result: P.result.label }),
    h('div.log', {}, ...S.log.slice(-60).map((l) => h('div', {}, l))));
}

function progress(done, all) {
  const i = h('i');
  i.style.width = `${Math.round((100 * done) / Math.max(1, all))}%`;   // CSSOM, allowed by the CSP (an attribute is not)
  return h('div.progress', { role: 'progressbar', 'aria-valuenow': done, 'aria-valuemax': all }, i);
}

// E8 - Record
function E8() {
  const rec = S.record ?? S.p.record, P = S.P;
  if (!rec) return h('div.page-head', {}, h('p.eyebrow', {}, 'Record'), h('h1', {}, 'Removing the working keys…'));
  const file = new Blob([JSON.stringify(rec, null, 1)], { type: 'application/json' });
  const keys = [
    [`KO session ${P.cid.slice(0, 8)}`, `${P.session}`, 'session key — kept'],
    [`KO pq ${P.cid.slice(0, 8)}`, `${P.pq}`, 'post-quantum key — kept'],
    ...(rec.deleted ?? []).map((k) => [`${k.slice(0, 16)}…`, P.session, 'working key — deleted']),
    [P.result.label, P.result.type, 'the new key — derived, no ATT'],
  ];
  return h('div.stack-l', {},
    h('div.page-head', {}, h('p.eyebrow', {}, 'Record'), h('h1', {}, `The same key is now sealed in ${count(P.n)} modules.`)),
    h('div.card', {}, h('dl.status-grid', {},
      h('div', {}, h('dt', {}, 'Key ID'), h('dd.kid', {}, rec.result.kid, ' ', copyButton(rec.result.kid))),
      h('div', {}, h('dt', {}, 'Type'), h('dd', {}, P.result.type)), h('div', {}, h('dt', {}, 'Label'), h('dd', {}, P.result.label)),
      h('div', {}, h('dt', {}, 'Made'), h('dd', {}, clock(rec.sealedAt))), h('div', {}, h('dt', {}, 'Rounds'), h('dd', {}, String(S.p.tree.h))),
      h('div', {}, h('dt', {}, 'Attested by'), h('dd.safe', {}, `${rec.result.att.length} of ${P.n} modules`))),
      h('p.status-note', {}, 'Each module has signed that it holds this key. No copy exists outside them.')),
    h('div.card', {}, cardHead('IN YOUR MODULE', new URL(S.hemUrl).host), h('div.table-wrap', {}, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Key'), h('th', {}, 'Type'), h('th', {}, 'What it is'))),
      h('tbody', {}, keys.map(([a, b, c]) => h('tr', {}, h('td', {}, a), h('td.mono', {}, b), h('td', {}, c))))))),
    h('p.note', {}, `TRAIL   ${rec.chain.keys.map((k) => (k.of === 'session' ? 'session key' : k.of === 'result' ? P.result.label : `node ${k.of}`)).reverse().join(' ◄ ')}   (each step is a KEY_DERIVE line in the module's signed log)`),
    h('div.row', {}, h('a.button', { href: URL.createObjectURL(file), download: `ko1-${P.cid}.json` }, 'Download the ceremony record')),
    items([['What this key is not', `It is a copy in each module, not a share. Any one of the ${count(P.n)} can use it alone, and it cannot be taken back from a module that is lost.`],
      ['What the record proves', `${Count(P.n)} genuine modules signed the same key id over the same ceremony. It can be checked without this service.`],
      ['Protection on firmware 1.3', 'Against this service and anyone outside the ceremony. Against the participants themselves only with firmware that closes DEV-536 and DEV-537 (protocol KO2).']]));
}

// E9 - Stopped
function E9() {
  const reason = S.info.reason ?? 'The ceremony stopped.';
  const left = S.left ?? [];
  return h('div.stack-l', {},
    h('div.page-head', {}, h('p.eyebrow.risk', {}, 'Stopped'), h('h1', {}, 'The ceremony stopped. No key was accepted.'), h('p', {}, reason)),
    left.length ? h('div.card', {}, cardHead('LEFT IN YOUR MODULE', new URL(S.hemUrl).host), h('div.table-wrap', {}, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Key ID'), h('th', {}, 'What it is'))),
      h('tbody', {}, left.map((k) => h('tr', {}, h('td.kid', {}, k.kid), h('td', {}, k.what)))))),
      h('div.card-foot', {}, h('span', {}, 'They are labelled KO … in the module.'), h('button.button.small.exposed', { onclick: removeLeft }, 'Remove what was left'))) : null,
    errorLine(),
    h('div.row', {}, h('a.button', { href: '/' }, 'Open a new ceremony')),
    h('div.log', {}, ...S.log.slice(-40).map((l) => h('div', {}, l))));
}
async function removeLeft() {
  S.err = null;
  try {
    const t = await authorize(['keymgmt:del'], `Delete ${S.left.length} key(s) left by this ceremony`);
    for (const k of S.left) { await S.hem.deleteKey(t, k.kid); log(`deleted ${k.kid}`); }
    S.left = [];
  } catch (e) { S.err = e.message; }
  draw();
}

function Ebroken() { return h('div.signin', {}, brand(), h('div.card', {}, h('div.card-body', {}, h('h1', {}, 'The service did not answer.'), errorLine()))); }

// --- start ----------------------------------------------------------------------------------------------

(async () => {
  S.board = new HttpBoard(location.origin);
  try { S.cfg = await S.board.config(); } catch (e) { S.err = e.message; S.screen = 'broken'; return draw(); }
  if (/^\/c\/[0-9a-f]{32}$/.test(location.pathname)) {
    S.role = 'participant'; S.screen = 'invite'; draw();
    if (!location.hash) { S.err = 'This link is incomplete. Ask for it again and copy all of it.'; return draw(); }
    try { S.P = await participant().join(location.href); } catch (e) { S.err = e.message; }
    return draw();
  }
  draw();
})();
