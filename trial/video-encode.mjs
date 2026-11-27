// Turns the screencast frames of a browser trial (08-browser.mjs with KO_VIDEO=on) into one video file.
// No ffmpeg: a page in the same headless Chrome draws the frames on a canvas in real time and records it with MediaRecorder.
// Layout 1680x1020: top bar, the tab in focus at full size (1280x900), the other tabs as thumbnails on the right, a caption below.
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';

const PAGE = String.raw`<!doctype html><meta charset="utf-8"><body style="margin:0;background:#000">
<canvas id="c" width="1680" height="1020"></canvas>
<script type="module">
const W = 1680, H = 1020, TOP = 60, BIG_W = 1280, BIG_H = 900, SIDE_X = 1290, TH_W = 380, TH_H = 267, TH_GAP = 9;
const meta = await fetch('/meta.json').then(r => r.json());
const { n, steps, frames, title, labels } = meta;          // frames: [{tab, t, i}] sorted by t
const blobs = await Promise.all(frames.map(f => fetch('/f/' + f.i).then(r => r.blob())));
const c = document.getElementById('c'), g = c.getContext('2d');
const t0 = Math.min(frames[0].t, steps[0].t), t1 = Math.max(frames.at(-1).t, steps.at(-1).t) + 4;
const cur = new Array(n).fill(-1), bmp = new Array(n).fill(null);
const font = (px, w = 500) => (g.font = w + ' ' + px + 'px -apple-system, "Segoe UI", Helvetica, Arial, sans-serif');
async function draw(t) {
  // latest frame of each tab at time t
  for (let k = 0; k < frames.length && frames[k].t <= t; k++) {
    const f = frames[k];
    if (cur[f.tab] !== k) cur[f.tab] = k;
  }
  for (let s = 0; s < n; s++) {
    const k = cur[s];
    if (k >= 0 && (!bmp[s] || bmp[s].k !== k)) bmp[s] = { k, img: await createImageBitmap(blobs[k]) };
  }
  const step = [...steps].reverse().find(x => x.t <= t) ?? steps[0];
  g.fillStyle = '#05080a'; g.fillRect(0, 0, W, H);
  // top bar
  g.fillStyle = '#e8eef0'; font(22, 600); g.textBaseline = 'middle'; g.fillText(title, 20, TOP / 2);
  g.fillStyle = '#7f8c90'; font(18); const sec = Math.max(0, t - t0);
  const clock = String(Math.floor(sec / 60)).padStart(2, '0') + ':' + String(Math.floor(sec % 60)).padStart(2, '0');
  g.textAlign = 'right'; g.fillText(clock, W - 20, TOP / 2); g.textAlign = 'left';
  // tab in focus
  const fs = step.focus;
  if (bmp[fs]) g.drawImage(bmp[fs].img, 0, TOP, BIG_W, BIG_H);
  g.strokeStyle = '#2fbf8f'; g.lineWidth = 2; g.strokeRect(1, TOP + 1, BIG_W - 2, BIG_H - 2);
  // thumbnails
  for (let s = 0; s < n; s++) {
    const h = Math.min(TH_H, BIG_H / n - TH_GAP), w = h * BIG_W / BIG_H;
    const yy = TOP + s * (h + TH_GAP), x = SIDE_X;
    g.fillStyle = '#0c1214'; g.fillRect(x, yy, w, h);
    if (bmp[s]) g.drawImage(bmp[s].img, x, yy, w, h);
    g.strokeStyle = s === fs ? '#2fbf8f' : '#25302f'; g.lineWidth = s === fs ? 3 : 1; g.strokeRect(x + 0.5, yy + 0.5, w - 1, h - 1);
    g.fillStyle = s === fs ? '#2fbf8f' : '#9aa7ab'; font(15, 600);
    g.fillText(labels[s][0], x + w + 10, yy + 14);
    g.fillStyle = '#7f8c90'; font(12);
    g.fillText(labels[s][1], x + w + 10, yy + 34);
  }
  // caption
  g.fillStyle = '#e8eef0'; font(24, 500); g.textBaseline = 'middle';
  g.fillText(step.text, 20, TOP + BIG_H + (H - TOP - BIG_H) / 2);
}
const mime = ['video/mp4;codecs=avc1.640028', 'video/mp4', 'video/webm;codecs=vp9', 'video/webm'].find(m => MediaRecorder.isTypeSupported(m));
await draw(t0);
const rec = new MediaRecorder(c.captureStream(30), { mimeType: mime, videoBitsPerSecond: 6_000_000 });
const parts = []; rec.ondataavailable = e => e.data.size && parts.push(e.data);
const done = new Promise(r => (rec.onstop = r));
rec.start(1000);
const start = performance.now();
await new Promise(resolve => {
  const tick = async () => {
    const t = t0 + (performance.now() - start) / 1000;
    await draw(Math.min(t, t1));
    if (t >= t1) return resolve();
    setTimeout(tick, 1000 / 30);
  };
  tick();
});
rec.stop(); await done;
const blob = new Blob(parts, { type: mime });
await fetch('/out?type=' + encodeURIComponent(mime), { method: 'POST', body: blob });
</script>`;

// frames: [{tab, t, data(base64 jpeg)}]; steps: [{t, text, focus}]
export async function encode({ dbg, frames, steps, n, title, labels, out, name = 'ceremony' }) {
  frames = frames.slice().sort((a, b) => a.t - b.t);
  const meta = { n, steps, title, labels, frames: frames.map((f, i) => ({ tab: f.tab, t: f.t, i })) };
  let resolve;
  const result = new Promise((r) => (resolve = r));
  const srv = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    if (u.pathname === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(PAGE); }
    if (u.pathname === '/meta.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify(meta)); }
    if (u.pathname.startsWith('/f/')) { res.writeHead(200, { 'content-type': 'image/jpeg' }); return res.end(Buffer.from(frames[Number(u.pathname.slice(3))].data, 'base64')); }
    if (u.pathname === '/out' && req.method === 'POST') {
      const chunks = []; for await (const ch of req) chunks.push(ch);
      res.end('ok');
      return resolve({ type: u.searchParams.get('type'), data: Buffer.concat(chunks) });
    }
    res.writeHead(404); res.end();
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/`;
  const t = await fetch(`http://127.0.0.1:${dbg}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' }).then((r) => r.json());
  await fetch(`http://127.0.0.1:${dbg}/json/activate/${t.id}`).catch(() => {});
  const { type, data } = await result;
  srv.close();
  const ext = type.startsWith('video/mp4') ? 'mp4' : 'webm';
  const file = path.join(out, `${name}.${ext}`);
  // MediaRecorder writes a fragmented MP4 without an index: players cannot seek in it.
  // On macOS avconvert rewrites it as a plain MP4 (no re-encode); the recording is kept as <name>.rec.mp4.
  if (ext === 'mp4' && await fs.access('/usr/bin/avconvert').then(() => true, () => false)) {
    const rec = path.join(out, `${name}.rec.mp4`);
    await fs.writeFile(rec, data);
    const { execFileSync } = await import('node:child_process');
    execFileSync('/usr/bin/avconvert', ['--source', rec, '--output', file, '--preset', 'PresetPassthrough', '--replace'], { stdio: 'ignore' });
    return { file, type, bytes: (await fs.stat(file)).size };
  }
  await fs.writeFile(file, data);
  return { file, type, bytes: data.length };
}
