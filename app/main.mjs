// Key Orchestrator - the page. Screens E1-E9 of 01-flow-ui.md, drawn from one state object S.
// Everything cryptographic is in /core (the same code the headless trial runs); this file only
// asks the person, shows what the engine reports and draws it in the Manager's style.
// build.sh bundles app/*.mjs and the board client into app.js; the SDK (hem-sdk.js) and the ceremony
// algorithm (ceremony.js = core/ko1.mjs + core/ceremony.mjs) stay files of their own.
import { HEM, Attest, entropyToMnemonic } from '/hem-sdk.js';
import * as K from '/ceremony.js';
import { Participant, verifyRecord, checkDevice } from '/ceremony.js';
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
  open: new Set(), check: null, privacy: false, checkPrivacy: false,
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
      if (state === 'sealed') S.left = info.left ?? [];
      draw();
    },
  });
  return S.p;
}

function start() {
  participant().run().then((rec) => { S.record = rec; log(`sealed ${rec.result.kid}`); draw(); }, () => draw());
}

// --- screens -------------------------------------------------------------------------------------------

const SCREENS = { start: E1, module: E2, create: E3, invite: E5, seats: E4, fingerprint: E6, rounds: E7, record: E8, stopped: E9, check: Echeck, broken: Ebroken };
const CENTRED = ['start', 'module', 'create', 'invite', 'check', 'broken'];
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
  if (!S.P?.accept.trial) return null;
  const seated = S.p?.messages?.some((m) => m.t === 'seat' && K.TEST_SKIDS.includes(m.skid));
  return h('div.trial-band', {}, h('b', {}, 'Trial'), h('span', {}, seated
    ? 'Playground modules take part. Their keys are kept on a shared server and are not secret: use this for trying the flow only.'
    : 'This service also admits playground modules, whose keys are not secret. Each one is marked in the seat list.'));
}

function brand(sub = 'Key Orchestrator') {
  return h('div.brand', {}, mark(40), h('div.masthead', {}, h('span', {}, h('b', {}, 'Encedo HEM'), `  ${sub}`)));
}

function cardHead(left, right) { return h('div.card-head', {}, h('span', {}, left), h('span.v', {}, right)); }
function errorLine() { return S.err ? h('p.error', { role: 'alert' }, S.err) : null; }

// Explanations stay out of the way: (?) shows one line on hover and opens the section on a click.
// What is open is kept in S.open, so the redraws of the ceremony screens do not close it.
function info(key, tip) {
  const open = S.open.has(key);
  return h('button.info', { type: 'button', 'aria-expanded': String(open), 'aria-label': tip, dataset: { tip },
    onclick: () => { if (open) S.open.delete(key); else S.open.add(key); draw(); } }, '?');
}
function more(key, ...children) { return S.open.has(key) ? h('div.more', {}, ...children) : null; }
/** A one-line topic with its (?) and the section it opens. */
function aside(key, label, tip, ...children) { return [h('div.aside', {}, h('span', {}, label), info(key, tip)), more(key, ...children)]; }
const para = (b, rest) => h('p', {}, b ? h('b', {}, b, ' ') : null, rest);
/** Privacy mode (core/device.mjs): the modules checked in this page, attest.encedo.com not asked. */
function privacyTick(key, on, set, ceremony) {
  return [h('div.tick-line', {},
    h('label.tick', {}, h('input', { type: 'checkbox', checked: on, onchange: (e) => set(e.target.checked) }), 'Privacy mode'),
    info(key, 'Do not ask Encedo about the modules')),
  more(key,
    para('Off (default).', 'attest.encedo.com checks each module: the certificate path, the register of issued certificates and the revocation lists. The module\'s attestation and certificate go to Encedo.'),
    para('On.', 'The certificate path and the Encedo revocation lists are checked in this page. Only the CA certificates and the lists are fetched, from pki.encedo.com, the same files for everyone; attest.encedo.com is not asked and nothing about the module leaves. Not checked: Encedo\'s register of issued certificates.'),
    ceremony ? h('p', {}, 'You set it for the whole ceremony: the invitation carries it, and every participant checks the modules this way.') : null)];
}

// E1 - Start
function E1() {
  const fact = (key, label, tip) => h('span.fact', {}, label, info(key, tip));
  return h('div.signin.wide', {}, brand(),
    h('div.card', {}, cardHead('KEY CEREMONY', S.cfg?.origin ? new URL(S.cfg.origin).host : ''),
      h('div.card-body', {},
        h('h1', {}, 'One key, made together, sealed in every module.'),
        h('div.flow', {},
          flowStep(1, 'Connect your module'), h('span.arrow', { 'aria-hidden': 'true' }, '→'),
          flowStep(2, 'Seat the others'), h('span.arrow', { 'aria-hidden': 'true' }, '→'),
          flowStep(3, 'Compare six words'), info('steps', 'How a ceremony goes')),
        more('steps',
          para('Connect your module.', 'It makes a session key and proves the key was made inside it.'),
          para('Seat the others.', 'You send one link. Only attested modules can take a seat.'),
          para('Compare six words, then run the rounds.', 'Each module derives the same key and attests it.')),
        h('div.stack-s', {},
          h('div.row', {},
            h('button.button', { onclick: () => { S.role = 'initiator'; S.screen = 'module'; S.err = null; draw(); } }, 'Open a ceremony'),
            h('a.button.plain', { href: '/check' }, 'Check a record')),
          h('p.muted.small', {}, 'Invited? Open the link you were sent.')),
        h('div.facts', {},
          fact('copies', 'Copies, not shares', 'Every module holds the whole key'),
          fact('online', 'Everyone online', 'All modules must be reachable during the rounds'),
          fact('server', 'Blind server', 'It passes sealed messages only'),
          fact('pq', 'Post-quantum', 'ML-KEM adds a second secret')),
        more('copies', h('p', {}, 'Any one module can use the key alone. A lost module cannot be taken out of the group.')),
        more('online', h('p', {}, 'All modules have to be reachable while the rounds run. The rounds take seconds; comparing the words takes a call.')),
        more('server', h('p', {}, 'The server passes sealed messages and cannot read them. It can stop a ceremony; it cannot join one.')),
        more('pq', h('p', {}, 'A second secret, passed with ML-KEM, goes into the key. Recording the ceremony is not enough to work the key out later.')))),
    h('p.note', {}, `Protocol ${K.VERSION} · firmware ${K.FW_MIN[K.VERSION].join('.')} or later`));
}
const flowStep = (n, label) => h('span.flow-step', {}, h('span.step-n', {}, String(n).padStart(2, '0')), label);

// E2 - The module
function E2() {
  const url = h('input.mono', { id: 'ko-url', value: S.hemUrl, autocomplete: 'url', spellcheck: 'false' });
  const busy = S.info.checking;
  const v = S.verdict;
  const body = h('div.card-body', {},
    h('div.stack-s', {}, h('p.eyebrow', {}, v ? 'The module answered' : 'Your module'),
      h('h1', {}, v ? verdictLine(v) : 'Connect the module that will hold the key.')),
    v ? null : h('form.stack', { onsubmit: (e) => { e.preventDefault(); connect(url.value.trim()); } },
      h('div.field', {}, h('div.field-head', {}, h('label', { for: 'ko-url' }, 'Module address'), info('url', 'Where to find it')), url,
        more('url', h('p', {}, 'The address you open the Manager at, e.g. https://my.ence.do. The module must accept this site: Settings → allowed origins.'))),
      S.role === 'initiator' ? privacyTick('privacy', S.privacy, (v) => { S.privacy = v; }, true)
        : S.P?.accept.privacy ? h('p.hint', {}, 'Privacy mode: the initiator chose to check the modules in this page, without attest.encedo.com.') : null,
      aside('scopes', 'What this page may do', 'Only the keys it makes',
        h('p', {}, 'It asks to make keys (keymgmt:gen), to use the keys it made, and at the end to delete them. It cannot list, change or use your other keys.')),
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
    const privacy = S.role === 'initiator' ? S.privacy : !!S.P?.accept.privacy;
    const dev = await checkDevice(attestSvc, Attest, jwt, crt, { privacy }).catch(() => ({ status: 'unavailable', how: privacy ? 'local' : 'encedo' }));
    const d = r.claims?.device ?? {};
    S.verdict = judge({ ok: r.ok, status: dev.status, assurance: dev.assurance, how: dev.how, revocation: dev.revocation, fwv: d.fwv ?? ver.fwv, fw: (K.fwVersion(d.fwv ?? ver.fwv) ?? ['?']).join('.'),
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
  else if (v.status === 'unavailable') { line = v.how === 'local' ? 'The module could not be checked: the Encedo CA certificates could not be fetched.' : 'The module could not be checked: attest.encedo.com did not answer.'; usable = false; }
  else if (v.revocation === 'unchecked') { line = 'The module could not be checked: the Encedo revocation lists could not be read.'; usable = false; }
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
    cell('Genuine', v.status === 'valid' ? (v.how === 'local' ? 'yes · checked here' : 'yes · Encedo') : v.status, v.status !== 'valid'),
    cell('Assurance', v.assurance === 'hard' ? 'hard · PPA' : v.assurance === 'soft' ? 'soft · EPA' : '—'),
    cell('Firmware', `${v.fw}${v.fwCid ? ' · release' : ' · development'}`, !v.fwCid),
    cell('Raw ECDH', v.policy.includes('raw_ecdh_enabled') ? 'on' : 'off', v.policy.includes('raw_ecdh_enabled')),
    cell('Signed in', a ? `${a.method === 'ext' ? 'phone' : 'password'} · ${a.age} s ago` : '—'),
    cell('Module key', h('span.mono', {}, `${v.skid.slice(0, 12)}…`), v.test));
}

// E3 - New ceremony
// The key, as the Manager's "Create key pair" form (encedo-manager app/pages/keychain.js), with the
// types a ceremony can derive (K.RESULT_TYPES). Order follows what a key is *for*.
const NIST = ['SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1'];
const KEY_TYPES = [
  ['To sign with', ['ED25519', 'ED448']],
  ['To agree a shared secret', ['CURVE25519', 'CURVE448']],
  ['Either — you choose below', NIST],
  ['Secrets that only the module uses', ['AES128', 'AES192', 'AES256', 'SHA2-256', 'SHA2-384', 'SHA2-512', 'SHA3-256', 'SHA3-384', 'SHA3-512']],
];
const USES = [['ECDH,ExDSA', 'Both'], ['ECDH', 'Agree a shared secret only'], ['ExDSA', 'Sign only']];
/** What a type may do: a choice (NIST curves, ED25519) or one fixed use, shown but not editable. */
function usesOf(type) {
  if (NIST.includes(type)) return { opts: USES, hint: 'A NIST curve can sign and agree. The module holds it to one answer.' };
  // ED25519 always signs; ECDH adds agreement, the key used as X25519 (the module answers ECDH with both).
  if (type === 'ED25519') return { opts: [['ExDSA', 'Sign only'], ['ECDH,ExDSA', 'Both']], hint: 'Ed25519 signs. It can also agree a shared secret, used as X25519.' };
  const fixed = type === 'ED448' ? 'Sign only' : type.startsWith('CURVE') ? 'Agree a shared secret only' : type.startsWith('SHA') ? 'HMAC inside the module' : 'Encrypt inside the module';
  return { opts: [['', fixed]], hint: 'This type has one use.', fixed: true };
}
const labelCount = (v) => (!/^[\x20-\x7e]*$/.test(v) ? { text: 'ASCII only, 0x20–0x7F', over: true } : { text: `${v.length} / 64`, over: v.length > 64 });
const textCount = (v) => { const n = new TextEncoder().encode(v).length; return { text: `${n} / 128 bytes`, over: n > 128 }; };

function E3() {
  const f = S.form ??= { n: 3, type: 'AES256', mode: '', label: '', descr: '', ttl: 2 };
  const uses = usesOf(f.type);
  const label = h('input', { type: 'text', maxlength: 64, required: true, placeholder: 'wg-peer-04', value: f.label, oninput: (e) => { f.label = e.target.value; } });
  const descr = h('input', { type: 'text', maxlength: 128, placeholder: 'WireGuard identity, laptop', value: f.descr, oninput: (e) => { f.descr = e.target.value; } });
  const mode = h('select', { disabled: !!uses.fixed, onchange: (e) => { f.mode = e.target.value; } }, ...uses.opts.map(([v, l]) => h('option', { value: v, selected: v === f.mode }, l)));
  const modeBox = mfield('What it may do', mode, uses.hint);
  const type = h('select', { onchange: (e) => { f.type = e.target.value; f.mode = usesOf(f.type).opts[0][0]; draw(); } },
    ...KEY_TYPES.map(([g, ts]) => h('optgroup', { label: g }, ...ts.map((t) => h('option', { value: t, selected: t === f.type }, t)))));
  const n = h('input', { type: 'number', min: 2, max: S.cfg?.maxSeats ?? 16, value: f.n, required: true,
    oninput: (e) => { f.n = Number(e.target.value); rounds.textContent = roundsText(); }, onchange: (e) => { f.n = Number(e.target.value); rounds.textContent = roundsText(); } });
  const roundsText = () => `2 to ${S.cfg?.maxSeats ?? 16}, yours included. ${f.n} modules: ${Math.ceil(Math.log2(Math.max(2, f.n || 2)))} round(s).`;
  const rounds = h('span.hint', {}, roundsText());
  const body = h('form.card-body', { onsubmit: (e) => { e.preventDefault(); openCeremony(); } },
    h('div.stack-s', {}, h('p.eyebrow', {}, 'New ceremony'), h('h1', {}, 'Nothing is made until every module has answered.')),
    h('div.form-grid', {}, h('div.field', {}, h('label', {}, 'Modules'), n, h('div.field-foot', {}, rounds))),
    h('div.card', {},
      h('div.card-head', {}, h('span', {}, 'The key'), h('span.v', {}, 'Derived inside every module')),
      h('div.card-body', {},
        h('p.soft.measure', {}, 'Every module derives the same key and keeps it. Nothing you do here, and nothing an app does later, can get it out.'),
        h('div.form-grid', {},
          mfield('Label', label, null, labelCount), mfield('Type', type),
          mfield('Description', descr, 'Stored as bytes: what you type is encoded as UTF-8.', textCount), modeBox))),
    h('div.form-grid', {}, mfield('Open for', h('select', { onchange: (e) => { f.ttl = Number(e.target.value); } }, ...[1, 2, 4, 8, 12].map((t) => h('option', { value: t, selected: t === Number(f.ttl) }, `${t} h`))))),
    errorLine(),
    h('div.row', {}, h('button.button', { type: 'submit', disabled: S.info.opening }, S.info.opening ? 'Making the keys…' : 'Make the keys and open the ceremony'),
      h('button.button.plain', { type: 'button', onclick: () => { S.screen = 'module'; draw(); } }, 'Back')),
    h('div.stack-s', {},
      aside('stays', 'What stays in your module', 'Only the new key',
        h('p', {}, 'Only the new key. The ceremony also makes a session key, a post-quantum key and working keys; they are deleted at the end, with your consent.')),
      aside('seen', 'What the others will see', 'Your module\'s attestation',
        h('p', {}, 'Your module\'s attestation: firmware, assurance (PPA or EPA), how you signed in. Not who you are.'))));
  return h('div.signin.wide', {}, brand(), h('div.card', {}, cardHead('CEREMONY', new URL(S.hemUrl).host), body));
}
/** The Manager's field (encedo-manager app/ui.js): label, control, a hint and a counter under it. */
function mfield(label, control, hint = null, counter = null) {
  let count = null;
  if (counter) {
    count = h('span.count');
    const refresh = () => { const { text, over } = counter(control.value); count.textContent = text; count.classList.toggle('over', !!over); };
    control.addEventListener('input', refresh);
    refresh();
  }
  const foot = hint || count ? h('div.field-foot', {}, hint ? h('span.hint', {}, hint) : h('span'), count) : null;
  return h('div.field', {}, h('label', {}, label), control, foot);
}

async function openCeremony() {
  const f = S.form;
  S.err = null;
  try {
    if (!/^[\x20-\x7e]{1,64}$/.test(f.label)) throw new Error('The label is 1 to 64 ASCII characters.');
    const P = K.makeParams({ n: f.n, result: { type: f.type, label: f.label, ...(f.descr ? { descr: f.descr } : {}), ...(f.mode && !usesOf(f.type).fixed ? { mode: f.mode } : {}) },
      accept: { levels: ['hard', 'soft'], trial: !!S.cfg?.trial, privacy: S.privacy }, origin: S.cfg.origin, ttl: Number(f.ttl) * 3600 });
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
      ['Module check', P.accept.privacy ? 'here · privacy mode' : 'attest.encedo.com'], ['Open until', clock(P.expires)], ['Protocol', `${P.v} · firmware ${P.accept.fw_min}+`]]
      .map(([t, d]) => h('div', {}, h('dt', {}, t), h('dd', {}, d))));
  return h('div.signin.wide', {}, brand(), trialBand(),
    h('div.card', {}, cardHead('INVITATION', new URL(P.origin).host),
      h('div.card-body', {},
        h('div.stack-s', {}, h('p.eyebrow', {}, 'Invitation'), h('h1', {}, `You are asked to make a key with ${count(P.n - 1)} other module${P.n > 2 ? 's' : ''}.`)),
        grid,
        P.result.descr ? h('p.soft', {}, 'Description: ', h('span.mono', {}, K.toB64(new TextEncoder().encode(P.result.descr)))) : null,
        h('div.row', {}, h('button.button', { onclick: () => { S.screen = 'module'; S.err = null; draw(); } }, 'Connect my module'),
          h('button.button.plain', { onclick: () => { location.href = '/'; } }, 'Decline')),
        h('div.stack-s', {},
          aside('who', 'Who sent this?', 'Only you can tell',
            h('p', {}, 'The modules prove they are genuine, not whose they are. You will compare six words with the others on a call before any key is made.')),
          aside('cost', 'What joining leaves behind', 'Only the new key',
            h('p', {}, 'Your module makes a session key and a post-quantum key for the ceremony. They are deleted at the end, with your consent; only the new key stays.'),
            h('p', {}, 'Once the key is sealed, it cannot be taken back from the other modules.'))))));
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
      h('td', {}, v ? `${v.assurance === 'hard' ? 'PPA' : 'EPA'}${K.TEST_SKIDS.includes(m.skid) ? ' · playground' : ''}` : '—'),
      h('td.state', {}, m ? (v ? h('span.pill.sealed', {}, h('i'), 'attested') : h('span.pill', {}, h('i'), 'announced')) : h('span.pill', {}, h('i'), 'waiting'), n === p.seat ? h('span.muted', {}, '  you') : null));
  });
  return h('div.stack-l', {},
    h('div.page-head', {}, h('p.eyebrow', {}, 'Seats'), h('h1', {}, head)),
    S.role === 'initiator' && S.link ? h('div.card.invite', {}, cardHead('INVITATION', `open for ${left(P.expires)}`),
      h('div.card-body', {},
        h('div.field', {}, h('div.field-head', {}, h('span.name', {}, 'Link'), copyButton(S.link, 'Copy the link')), h('div.blob', {}, S.link)),
        h('div.aside', {}, h('span.soft', {}, 'Send it to the others yourself.'), info('link', 'Who can use this link')),
        more('link', h('p', {}, 'The part after # never reaches the server. Whoever holds this link and a genuine module can take a seat; that is why you will compare words next.')))) : null,
    h('div.card', {}, h('div.table-wrap', {}, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Seat'), h('th', {}, 'Module key'), h('th', {}, 'Tier'), h('th', {}, 'State'))),
      h('tbody', {}, rows)))),
    h('div.stack-s', {}, ...aside('seat-check', 'How a seat is checked', 'Every browser checks every seat',
      h('p', {}, `Each module that takes a seat shows the others an attestation of its keys. Every browser checks every seat itself, and ${P.accept.privacy ? 'checks the certificate path and the Encedo revocation lists here (privacy mode)' : 'asks attest.encedo.com whether the module is genuine'}.`))),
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
      h('div.aside', {}, h('span.soft', {}, 'Read them aloud on a call. If one word differs, stop.'), info('why-words', 'Why this step is yours')),
      more('why-words', h('p', {}, `The modules prove they are genuine. They cannot prove whose they are. All ${count(P.n)} people should hear the same six words; that is how you check that the modules here are the ones you meant.`)),
      S.confirmed ? h('p.notice', {}, 'You confirmed. Waiting for the others.') : h('div.row', {},
        h('button.button', { disabled: !S.confirm, onclick: () => { S.confirmed = true; S.confirm?.(true); log('fingerprint confirmed'); draw(); } }, 'The words match'),
        h('button.button.exposed', { disabled: !S.confirm, onclick: () => { S.confirmed = true; S.confirm?.(false); draw(); } }, 'Stop the ceremony')))),
    h('div.stack-s', {},
      h('div.pairs', {}, h('b', {}, 'PAIRS'), ...pairsText(p.tree).map((t) => h('span', {}, t))),
      partner ? h('p.soft', {}, `In round 1 you are paired with ${partner.leaf ? `seat ${partner.lo}` : `seats ${partner.lo} to ${partner.hi}`}.`) : null,
      h('div.row', {}, h('span.note', {}, 'MATCHED BY'), ...Array.from({ length: P.n }, (_, i) => i + 1).map((s) => h(`span.pill${confirms.has(s) ? '.sealed' : ''}`, {}, h('i'), String(s))))),
    treeFigure(p.tree, { me: p.seat, state: (v) => (v.leaf ? 'sealed' : 'wait'), result: P.result.label }));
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
    h('div.stack-s', {}, ...logAside(60)));
}

const logAside = (n) => aside('log', 'Log', 'What this page did, step by step', h('div.log', {}, ...S.log.slice(-n).map((l) => h('div', {}, l))));

function progress(done, all) {
  const i = h('i');
  i.style.width = `${Math.round((100 * done) / Math.max(1, all))}%`;   // CSSOM, allowed by the CSP (an attribute is not)
  return h('div.progress', { role: 'progressbar', 'aria-valuenow': done, 'aria-valuemax': all }, i);
}

// E8 - Record
function E8() {
  const rec = S.record ?? S.p.record, P = S.P;
  // The key is sealed before the cleanup; the record screen waits for it, so what it says about the module is true.
  if (!rec || S.p.state !== 'sealed') return h('div.page-head', {}, h('p.eyebrow', {}, 'Record'), h('h1', {}, 'The key is sealed. Deleting the ceremony keys…'), errorLine());
  const file = new Blob([JSON.stringify(rec, null, 1)], { type: 'application/json' });
  const me = rec.seats[rec.chain.seat - 1];
  const what = (kid) => (kid === me.sessionKid ? ['KO session', P.session, 'session key'] : kid === me.pqKid ? ['KO pq', P.pq, 'post-quantum key'] : [`${kid.slice(0, 16)}…`, P.session, 'working key']);
  const host = new URL(S.hemUrl).host;
  const deleted = rec.deleted ?? [];
  const rows = [
    [P.result.label, P.result.type, h('span.pill.sealed', {}, h('i'), 'the new key')],
    ...deleted.map((k) => { const [n, t, w] = what(k); return [n, t, h('span.pill', {}, h('i'), `${w} · deleted`)]; }),
    ...S.left.map((k) => [`${k.kid.slice(0, 16)}…`, '', h('span.pill.exposed', {}, h('i'), `${k.what} · still here`)]),
  ];
  const trail = rec.chain.keys.map((k) => (k.of === 'session' ? 'session key' : k.of === 'result' ? P.result.label : `node ${k.of}`)).reverse().join(' ◄ ');
  return h('div.stack-l', {},
    h('div.page-head', {}, h('p.eyebrow', {}, 'Record'), h('h1', {}, `The same key is now sealed in ${count(P.n)} modules.`)),
    h('div.card', {},
      h('dl.status-grid.cols-4', {},
        h('div', {}, h('dt', {}, 'Key ID'), h('dd.kid', {}, rec.result.kid, ' ', copyButton(rec.result.kid))),
        h('div', {}, h('dt', {}, 'Key'), h('dd', {}, `${P.result.type} · ${P.result.label}`)),
        h('div', {}, h('dt', {}, 'Made'), h('dd', {}, clock(rec.sealedAt))),
        h('div', {}, h('dt', {}, 'Attested by'), h('dd.safe', {}, `${rec.result.att.length} of ${P.n} modules`))),
      h('div.line', {}, h('span.what', {}, 'Download the record and keep it with the key. Anyone can check it, without this service.'),
        h('a.button', { href: URL.createObjectURL(file), download: `ko1-${P.cid}.json` }, 'Download record'),
        h('button.button.plain', { onclick: () => { S.check = { rec }; S.checkPrivacy = !!rec.P.accept.privacy; S.back = 'record'; S.screen = 'check'; runCheck(); } }, 'Check it now')),
      h('div.line', {},
        h('span.what', {}, S.left.length
          ? `${Count(S.left.length)} ceremony key${S.left.length > 1 ? 's are' : ' is'} still in ${host}.`
          : `In ${host}: only the new key. ${Count(deleted.length)} ceremony keys were deleted.`),
        S.left.length ? h('button.button.small.exposed', { onclick: removeLeft }, 'Delete them') : null,
        info('keys', 'What was made and deleted in your module')),
      S.open.has('keys') ? h('div.table-wrap', {}, h('table', {},
        h('thead', {}, h('tr', {}, h('th', {}, 'Key'), h('th', {}, 'Type'), h('th', {}, 'State'))),
        h('tbody', {}, rows.map(([a, b, c]) => h('tr', {}, h('td', {}, a), h('td.mono', {}, b), h('td', {}, c)))))) : null,
      h('div.line', {}, h('span.what', {}, 'How the key was made'), info('trail', 'The derivation chain, in the module\'s signed log')),
      more('trail', h('p.mono.small', {}, trail), h('p', {}, 'Each step is a KEY_DERIVE line in the module\'s signed log. The line stays there after the keys are deleted.')),
      h('div.line', {}, h('span.what', {}, 'Limits of this key'), info('limits', 'Copies, not shares; firmware 1.3')),
      more('limits',
        para('Copies, not shares.', `Any one of the ${count(P.n)} modules can use the key alone. It cannot be taken back from a module that is lost.`),
        para('Firmware 1.3.', 'Protects against this service and anyone outside the ceremony. Against the participants themselves only with firmware that closes DEV-536 and DEV-537 (protocol KO2).'))),
    errorLine());
}

// Check a record (/check): the record is read and checked in this page. Only the modules go to
// attest.encedo.com (not in privacy mode); the record itself is not sent anywhere.
const CHECK_INFO = {
  params: 'TH0 is recomputed from the parameters. Type, label, number of seats and the accepted modules are read from them.',
  seats: 'For each seat: the session key and the post-quantum key are attested by the same module, answer the join nonce of this ceremony, and were made in the module, not imported.',
  devices: 'attest.encedo.com checks each module: its device certificate, the register of issued certificates and the revocation lists, and says PPA (Custody CA) or EPA (EPA Custody CA). In privacy mode the certificate path and the Encedo revocation lists are checked here; only the CA certificates and the lists are fetched, from pki.encedo.com.',
  roster: 'TH1 is recomputed from the seats and gives the six words. If they differ from the words read out during the ceremony, the roster was not the one you agreed to.',
  tree: 'For every working key: one public key from all its members, each attested by that member\'s module (CURVE448, ECDH only, derived). TH2 is recomputed from them.',
  result: 'One attestation per seat, each from that seat\'s module: the same key ID, type and label as in the parameters, derived in the module. For a key pair, the same public key in all.',
  trail: 'The chain of the seat that saved the record: session key, working keys, the new key. Each step is a KEY_DERIVE line in that module\'s signed log.',
};
function Echeck() {
  const c = S.check;
  const r = c?.result;
  const pick = (file) => { if (!file) return; file.text().then((t) => { try { S.check = { rec: JSON.parse(t), name: file.name }; runCheck(); } catch { S.check = { error: 'This file is not a ceremony record (not JSON).' }; draw(); } }); };
  const input = h('input', { type: 'file', accept: '.json,application/json', id: 'ko-file', hidden: true, onchange: (e) => pick(e.target.files[0]) });
  const drop = h('div.drop', { ondragover: (e) => e.preventDefault(), ondrop: (e) => { e.preventDefault(); pick(e.dataTransfer.files[0]); } },
    h('span.mono', {}, c?.name ?? (c?.rec ? `ko1-${c.rec.P?.cid ?? ''}.json` : 'Drop the ko1-….json file here')),
    input, h('label.button.small.plain', { for: 'ko-file' }, c ? 'Choose another file' : 'Choose the file'));
  const mark = (ok) => (ok === true ? h('span.ok', {}, '✓') : ok === false ? h('span.no', {}, '✗') : h('span.skip', {}, '–'));
  const body = h('div.card-body', {},
    h('div.stack-s', {}, h('p.eyebrow', {}, 'Check a record'), h('h1', {}, r ? (r.ok ? (c.rec.seats.some((e) => K.TEST_SKIDS.includes(e.skid)) ? `Valid trial: one key in ${count(c.rec.P.n)} playground modules.` : `Valid: one key in ${count(c.rec.P.n)} genuine modules.`) : 'This record does not hold up.') : c?.busy ? 'Checking…' : 'Is this key what the record says?')),
    drop,
    privacyTick('privacy-check', S.checkPrivacy, (v) => { S.checkPrivacy = v; if (c?.rec) { S.check = { rec: c.rec, name: c.name }; runCheck(); } else draw(); }),
    c?.error ? h('p.error', { role: 'alert' }, c.error) : null,
    r?.words ? h('div.words.small', {}, ...r.words.map((w, i) => h('span', {}, h('i', {}, String(i + 1)), w))) : null,
    r ? h('div.vchecks', {}, ...r.checks.flatMap((k) => [
      h('div.vcheck', {}, mark(k.ok), h('span', {}, h('b', {}, k.title), h('span.sub', {}, k.sub)), info(`c-${k.id}`, k.ok === false ? 'What failed' : 'What was checked')),
      more(`c-${k.id}`, ...k.problems.map((x) => h('p.error', {}, x)), ...k.notes.map((x) => h('p.muted', {}, x)), h('p', {}, CHECK_INFO[k.id] ?? ''))])) : null,
    r?.ok ? moduleCheck() : null,
    h('div.row', {}, S.back ? h('button.button.plain', { onclick: () => { S.screen = S.back; S.back = null; draw(); } }, 'Back to the record') : h('a.button.plain', { href: '/' }, 'Start page')));
  return h('div.signin.wide', {}, brand(), h('div.card', {}, cardHead('CHECK A RECORD', S.checkPrivacy ? 'nothing leaves this page' : 'the record stays in this page'), body));
}
async function runCheck() {
  const c = S.check;
  c.busy = true; draw();
  try { c.result = await verifyRecord(c.rec, { Attest, attest: attestSvc, privacy: S.checkPrivacy, entropyToMnemonic }); } catch (e) { c.error = `The record could not be read: ${e.message}`; }
  c.busy = false; draw();
}

/** Optional: a fresh attestation of the key from the person's own module. */
function moduleCheck() {
  const c = S.check, m = c.module ?? {};
  const url = h('input.mono', { id: 'ko-check-url', value: S.hemUrl, spellcheck: 'false' });
  return h('div.stack-s', {},
    h('div.aside', {}, h('span', {}, 'Is the key still in my module?'), info('mod', 'A fresh attestation from your module')),
    more('mod', h('p', {}, 'Your module attests the key ID now. The answer must come from one of the modules in the record, with the same type and label. This needs a sign-in to the module.')),
    m.line ? h(m.ok ? 'p.notice' : 'p.error', {}, m.line) : h('form.row', { onsubmit: (e) => { e.preventDefault(); checkModule(url.value.trim()); } },
      h('div.field.grow', {}, url), h('button.button.plain', { type: 'submit', disabled: m.busy }, m.busy ? 'Asking the module…' : 'Check against my module')));
}
async function checkModule(url) {
  const c = S.check, rec = c.rec, kid = rec.result.kid.toLowerCase();
  c.module = { busy: true }; draw();
  try {
    if (!/^https:\/\//.test(url)) throw new Error('The address starts with https://.');
    S.hemUrl = url; save('ko.module', url); S.hem = new HEM(url);
    const token = await authorize([`keymgmt:use:${kid}`], 'Check that the module holds the ceremony key');
    const nonce = K.random(32), aud = 'ko1-check';
    const jwt = await S.hem.attest(token, { nonce, aud, kid });
    const v = await Attest.verify(jwt, { aud, nonce, kid });
    const k = v.claims?.key ?? {};
    const seat = rec.seats.find((e) => e.skid === v.skid);
    if (!v.ok) throw new Error(`The module's answer did not verify (${v.failed.join(', ')}).`);
    if (!seat) throw new Error('This module is not one of the modules in the record.');
    if (k.type !== rec.P.result.type || (k.label !== undefined && k.label !== rec.P.result.label)) throw new Error('The module holds a key with this ID, but of another type or label.');
    c.module = { ok: true, line: `✓ ${new URL(url).host} holds the key (seat ${seat.seat}${K.TEST_SKIDS.includes(v.skid) ? ', playground' : ''}).` };
  } catch (e) {
    c.module = { ok: false, line: e?.code === 'network' || e?.code === 'timeout' ? 'The module did not answer.' : /not.?found|404|no such key/i.test(e.message) ? 'This module does not hold the key.' : e.message };
  }
  draw();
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
    h('div.stack-s', {}, ...logAside(40)));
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
  if (location.pathname === '/check') { S.screen = 'check'; return draw(); }
  if (/^\/c\/[0-9a-f]{32}$/.test(location.pathname)) {
    S.role = 'participant'; S.screen = 'invite'; draw();
    if (!location.hash) { S.err = 'This link is incomplete. Ask for it again and copy all of it.'; return draw(); }
    try { S.P = await participant().join(location.href); } catch (e) { S.err = e.message; }
    return draw();
  }
  draw();
})();
