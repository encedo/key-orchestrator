// Step 5: the page in headless Chrome, one tab per module, a whole trial ceremony through the UI.
// No dependencies: the DevTools protocol over the global WebSocket (Node 22+), as encedo-manager/dev/smoke.mjs.
//   node trial/08-browser.mjs <n> [out-dir] [chrome]
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import net from 'node:net';
import { URLS, USER } from './instances.mjs';

process.env.KO_TRIAL = 'on';
process.env.KO_GATE ??= 'on';
const n = Number(process.argv[2] ?? 3);
const out = path.resolve(process.argv[3] ?? new URL('./shots', import.meta.url).pathname);
const chromeBin = process.argv[4] ?? process.env.CHROME ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
await fs.mkdir(out, { recursive: true });
let closeBrowser = async () => {};
setTimeout(async () => { console.error('FAIL timed out'); await closeBrowser(); process.exit(2); }, Number(process.env.KO_TIMEOUT ?? (process.env.KO_VIDEO === 'on' ? 600_000 : 300_000))).unref();

// KO_VIDEO=on: screencast of every tab, short pauses on the screens, captions, then one video (trial/video-encode.mjs).
const VIDEO = process.env.KO_VIDEO === 'on';
// KO_PRIVACY=on: the initiator ticks privacy mode; every tab then checks the modules itself (chain + CRLs).
const PRIVACY = process.env.KO_PRIVACY === 'on';
const frames = [], steps = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pause = (ms) => (VIDEO ? sleep(ms) : null);
const step = (text, focus = 0) => steps.push({ t: Date.now() / 1000, text, focus });

// KO_NETLOG=on: every request to Encedo (attest, pki), from the server (this process) and from the tabs.
const NETLOG = process.env.KO_NETLOG === 'on', encedo = [];
const isEncedo = (u) => /attest\.encedo\.com|pki\.encedo\.com/.test(u);
if (NETLOG) { const f = globalThis.fetch; globalThis.fetch = (u, o) => { if (isEncedo(String(u))) encedo.push(`server ${o?.method ?? 'GET'} ${u}`); return f(u, o); }; }

const free = () => new Promise((r) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
const port = await free();
process.env.KO_ORIGIN = `http://127.0.0.1:${port}`;
const { server } = await import('../server/server.mjs');
await new Promise((r) => server.listen(port, '127.0.0.1', r));
const base = `http://127.0.0.1:${port}`;

const dbg = await free();
const profile = await fs.mkdtemp(path.join(out, '.chrome-'));
const chrome = spawn(chromeBin, ['--headless=new', '--disable-gpu', '--no-first-run', `--user-data-dir=${profile}`, `--remote-debugging-port=${dbg}`, '--window-size=1280,900', '--hide-scrollbars',
  ...(VIDEO ? ['--disable-background-timer-throttling', '--disable-renderer-backgrounding', '--disable-backgrounding-occluded-windows'] : [])], { stdio: 'ignore' });
let ver;
for (let i = 0; i < 50 && !ver; i++) { await new Promise((r) => setTimeout(r, 200)); ver = await fetch(`http://127.0.0.1:${dbg}/json/version`).then((r) => r.json()).catch(() => null); }
// Browser.close first: a snap Chromium does not take signals from outside its sandbox.
closeBrowser = async () => {
  try { const b = new WebSocket(ver.webSocketDebuggerUrl); await new Promise((r) => { b.onopen = r; b.onerror = r; }); b.send(JSON.stringify({ id: 1, method: 'Browser.close' })); await sleep(500); } catch { /* gone */ }
  try { chrome.kill(); } catch { /* gone */ }
};

class Tab {
  constructor(ws, name) { this.ws = ws; this.name = name; this.id = 0; this.wait = new Map(); this.errors = [];
    ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id && this.wait.has(m.id)) { this.wait.get(m.id)(m); this.wait.delete(m.id); }
      if (NETLOG && m.method === 'Network.requestWillBeSent' && m.params.request.method !== 'OPTIONS' && isEncedo(m.params.request.url)) encedo.push(`${this.name} ${m.params.request.method} ${m.params.request.url}`);
      if (m.method === 'Runtime.exceptionThrown') this.errors.push(m.params.exceptionDetails?.exception?.description ?? m.params.exceptionDetails?.text);
      if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') this.errors.push(m.params.args.map((a) => a.value ?? a.description).join(' '));
      if (m.method === 'Page.screencastFrame') {
        frames.push({ tab: this.idx, t: m.params.metadata.timestamp, data: m.params.data });
        ws.send(JSON.stringify({ id: ++this.id, method: 'Page.screencastFrameAck', params: { sessionId: m.params.sessionId } }));
      } }; }
  static async open(name, idx = 0) {
    const t = await fetch(`http://127.0.0.1:${dbg}/json/new?about:blank`, { method: 'PUT' }).then((r) => r.json());
    const ws = new WebSocket(t.webSocketDebuggerUrl);
    await new Promise((r) => (ws.onopen = r));
    const tab = new Tab(ws, name);
    tab.idx = idx;
    await tab.send('Runtime.enable'); await tab.send('Page.enable');
    if (NETLOG) await tab.send('Network.enable');
    if (VIDEO) {
      await tab.send('Emulation.setFocusEmulationEnabled', { enabled: true });
      await tab.send('Page.startScreencast', { format: 'jpeg', quality: 75, maxWidth: 1280, maxHeight: 900 });
    }
    return tab;
  }
  send(method, params = {}) { const id = ++this.id; this.ws.send(JSON.stringify({ id, method, params })); return new Promise((r) => this.wait.set(id, r)); }
  async eval(expr) { const r = await this.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }); return r.result?.result?.value; }
  async go(url) { await this.send('Page.navigate', { url }); await new Promise((r) => setTimeout(r, 800)); }
  async until(what, js, ms = 120_000) {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      await this.fillPassword();
      const v = await this.eval(js);
      if (v) return v;
      await new Promise((r) => setTimeout(r, 400));
    }
    throw new Error(`${this.name}: no ${what}; h1="${await this.eval('document.querySelector("h1")?.textContent')}" errors=${this.errors.join(' | ')}`);
  }
  // The sign-in dialog may come up at any point: answer it with the tester password.
  fillPassword() { return this.eval(`(() => { const p = document.getElementById('ko-pw'); if (!p || p.dataset.done) return false;
    p.value = ${JSON.stringify(USER)}; p.dataset.done = '1'; p.form.requestSubmit(); return true; })()`); }
  click(text) { return this.until(`button "${text}"`, `(() => { const b = [...document.querySelectorAll('button, a.button')].find(x => x.textContent.trim() === ${JSON.stringify(text)} && !x.disabled); if (!b) return false; b.click(); return true; })()`); }
  set(sel, value) { return this.eval(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event('input', {bubbles:true})); e.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`); }
  h1() { return this.eval('document.querySelector("h1")?.textContent ?? ""'); }
  // A tab in the background gets no frames in headless Chrome: bring it to the front first.
  async shot(file) { await this.send('Page.bringToFront'); const r = await this.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true }); await fs.writeFile(path.join(out, file), Buffer.from(r.result.data, 'base64')); }
}

const t0 = Date.now();
const log = (t, m) => console.log(`  [${Math.round((Date.now() - t0) / 1000)} s] ${t.name}: ${m}`);
try {
  const tabs = [];
  for (let i = 0; i < n; i++) tabs.push(await Tab.open(`seat${i + 1}`, i));
  const [a, ...rest] = tabs;

  step('Miejsce 1 (inicjator) otwiera stronę orkiestratora');
  await a.go(base + '/'); await a.shot('E1-start.png'); await pause(2500);
  step('Miejsce 1 podłącza swój moduł: logowanie i sprawdzenie atestacji');
  await a.click('Open a ceremony');
  await a.set('#ko-url', URLS[0]); await pause(1200);
  if (PRIVACY) await a.eval(`document.querySelector('.tick input').click()`);
  await a.eval(`document.querySelector('#ko-url').form.requestSubmit()`);
  await a.until('the verdict', `document.querySelector('h1')?.textContent.includes('playground module')`);
  log(a, await a.h1()); await a.shot('E2-module.png'); await pause(2500);
  step(`Miejsce 1 ustawia ceremonię: nazwa klucza, ${n} miejsc, tryb próbny`);
  await a.click('Set up the ceremony');
  await a.until('the form', `!!document.querySelector('form.card-body')`);
  await a.eval(`(() => { const f = document.querySelector('form.card-body'); const [lab, des] = f.querySelectorAll('input:not([type=number])');
    lab.value = 'KO browser trial'; lab.dispatchEvent(new Event('input', {bubbles:true})); des.value = 'made in headless Chrome'; des.dispatchEvent(new Event('input', {bubbles:true})); return true; })()`);
  await a.eval(`(() => { const n = document.querySelector('input[type=number]'); n.value = '${n}'; n.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`);
  await a.until('the form again', `!!document.querySelector('input[type=number]')`);
  await a.shot('E3-create.png'); await pause(3000);
  // the same form with a type that has a choice of use (ED25519: sign only, or sign and agree)
  const pickType = (t) => a.eval(`(() => { const sel = [...document.querySelectorAll('select')].find(s => [...s.options].some(o => o.value === 'AES256')); sel.value = '${t}'; sel.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`);
  await pickType('ED25519'); await sleep(300); await a.shot('E3-create-ed25519.png');
  await pickType('AES256'); await sleep(300);
  step('Miejsce 1 tworzy klucze sesji w module i otwiera ceremonię');
  await a.click('Make the keys and open the ceremony');
  const link = await a.until('the link', `document.querySelector('.invite .blob')?.textContent`);
  step('Ceremonia otwarta: link zaproszenia trafia do pozostałych');
  log(a, `link ${link.replace(/#.*/, '#…')}`); await a.shot('E4-seats-open.png'); await pause(3000);

  for (const [i, t] of rest.entries()) {
    step(`Miejsce ${i + 2} otwiera link i widzi zaproszenie`, i + 1);
    await t.go(link);
    await t.until('the invitation', `document.querySelector('h1')?.textContent.startsWith('You are asked')`);
    if (i === 0) { await t.shot('E5-invite.png'); log(t, `invite: ${await t.eval(`[...document.querySelectorAll('.status-grid > div')].find(d => d.textContent.startsWith('Module check'))?.textContent`)}`); }
    await pause(i === 0 ? 2500 : 1000);
    step(`Miejsce ${i + 2} podłącza moduł orch-key${i + 2} i zajmuje miejsce`, i + 1);
    await t.click('Connect my module');
    await t.set('#ko-url', URLS[i + 1]);
    await t.eval(`document.querySelector('#ko-url').form.requestSubmit()`);
    await t.until('the verdict', `document.querySelector('h1')?.textContent.includes('playground module')`);
    await pause(i === 0 ? 1500 : 500);
    await t.click('Make the keys and take a seat');
    log(t, 'seat asked');
  }
  step('Wszystkie miejsca zajęte: moduły sprawdzają nawzajem swoje atestacje', 0);
  for (const t of tabs) { await t.until('the fingerprint', `!!document.querySelector('.words span')`); }
  step('Ten sam odcisk (6 słów) na każdym ekranie: każdy go potwierdza', 0);
  const words = await Promise.all(tabs.map((t) => t.eval(`[...document.querySelectorAll('.words span')].map(s => s.lastChild.textContent).join(' ')`)));
  console.log(`  fingerprint: ${words[0]}  same in every tab: ${new Set(words).size === 1}`);
  await a.shot('E6-fingerprint.png'); await pause(4000);
  for (const t of tabs) { await t.click('The words match'); await pause(400); }
  step('Rundy: wymiana udziałów post-kwantowych (ML-KEM), potem drzewo kluczy', 0);
  await a.until('the rounds', `document.querySelector('.eyebrow')?.textContent === 'Rounds' || document.querySelector('h1')?.textContent.includes('sealed')`);
  await a.shot('E7-rounds.png');
  for (const t of tabs) await t.until('the record', `document.querySelector('h1')?.textContent.includes('is now sealed')`);
  const kids = await Promise.all(tabs.map((t) => t.eval(`document.querySelector('dd.kid')?.firstChild?.textContent`)));
  step(`Gotowe: ten sam klucz w ${n} modułach (KID ${String(kids[0]).slice(0, 12)}…), klucze robocze usunięte`, 0);
  log(a, `result: ${kids[0]}  same in every tab: ${new Set(kids).size === 1}`);
  log(a, 'record shown'); await a.shot('E8-record.png'); log(a, 'shot'); await pause(5000);
  // Cleanup: every module keeps only the new key.
  const clean = await Promise.all(tabs.map((t) => t.eval(`[...document.querySelectorAll('.line .what')].some(x => x.textContent.includes('only the new key'))`)));
  log(a, `only the new key left in every module: ${clean.every(Boolean)}`);
  await a.eval(`document.querySelector('.line .info').click()`);
  await a.shot('E8-record-keys.png'); log(a, 'shot keys');
  step('Zapis ceremonii sprawdzony na stronie: każda atestacja, słowa, drzewo', 0);
  await a.click('Check it now');
  const verdict = await a.until('the check', `(() => { const t = document.querySelector('h1')?.textContent ?? ''; return /^Valid|does not hold/.test(t) && t; })()`);
  await a.click('Check against my module');
  log(a, `module: ${await a.until('the module answer', `document.querySelector('.notice, .card-body > .stack-s .error')?.textContent`)}`);
  log(a, `check: ${verdict} | ${await a.eval(`[...document.querySelectorAll('.vcheck')].find(d => d.textContent.includes('Genuine'))?.textContent`)}`);
  await a.shot('E10-check.png'); await pause(4000);
  if (VIDEO) {
    for (const t of tabs) await t.send('Page.stopScreencast');
    console.log(`  frames: ${frames.length} (${tabs.map((t) => frames.filter((f) => f.tab === t.idx).length).join('/')})`);
    const { encode } = await import('./video-encode.mjs');
    const v = await encode({ dbg, frames, steps, n, out, name: `ceremony-n${n}`,
      title: `Key Orchestrator · ceremonia próbna, ${n} modułów (playground)`,
      labels: tabs.map((t) => [`Miejsce ${t.idx + 1}`, `orch-key${t.idx + 1}`]) });
    console.log(`  video: ${v.file} (${v.type}, ${(v.bytes / 1e6).toFixed(1)} MB)`);
  }
  const errs = tabs.flatMap((t) => t.errors.map((e) => `${t.name}: ${e}`));
  console.log(errs.length ? `  console errors:\n    ${errs.join('\n    ')}` : '  no console errors');
  if (NETLOG) { const n = new Map(); for (const e of encedo) n.set(e, (n.get(e) ?? 0) + 1); console.log(`  requests to Encedo:\n    ${[...n].map(([e, c]) => `${c}× ${e}`).join('\n    ') || 'none'}`); }
  console.log(`  screenshots in ${out}`);
} catch (e) {
  console.error('FAIL', e.message);
  process.exitCode = 1;
} finally {
  await closeBrowser();
  await fs.rm(profile, { recursive: true, force: true }).catch(() => {});
  server.close();
  setTimeout(() => process.exit(), 300);
}
