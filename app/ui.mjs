// DOM helpers, as in the Manager (encedo-manager/app/ui.js).
export function h(tag, attrs = {}, ...children) {
  const [name, ...classes] = tag.split('.');
  const el = document.createElement(name || 'div');
  if (classes.length) el.className = classes.join(' ');
  if (attrs && typeof attrs === 'object' && !(attrs instanceof Node) && !Array.isArray(attrs)) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, v);
    }
  } else if (attrs != null) children.unshift(attrs);
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const SVGNS = 'http://www.w3.org/2000/svg';
export function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null && v !== false) el.setAttribute(k, v);
  for (const c of children.flat(Infinity)) if (c != null && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

export const mark = (size = 36) => s('svg', { viewBox: '0 0 64 64', width: size, height: size, role: 'img', 'aria-label': 'Encedo HEM' },
  s('rect', { width: 64, height: 64, rx: 13, fill: '#0F5F4B' }),
  s('rect', { x: 16, y: 16, width: 32, height: 32, rx: 7, fill: 'none', stroke: '#AFD2C5', 'stroke-width': 4 }),
  s('circle', { cx: 32, cy: 32, r: 6, fill: '#F2F8F5' }));

export function copyButton(text, label = 'Copy') {
  const b = h('button.copy', { type: 'button', onclick: async () => {
    try { await navigator.clipboard.writeText(typeof text === 'function' ? text() : text); b.classList.add('done'); b.textContent = 'Copied'; setTimeout(() => { b.classList.remove('done'); b.textContent = label; }, 1600); } catch { /* no clipboard */ }
  } }, label);
  return b;
}

export const words = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen'];
export const count = (n) => words[n] ?? String(n);
export const Count = (n) => { const w = count(n); return w[0].toUpperCase() + w.slice(1); };

export function clock(ts) { return new Date(ts * 1000).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }); }
export function hms() { return new Date().toLocaleTimeString('en-GB'); }
export function left(ts) {
  const m = Math.max(0, Math.round((ts - Date.now() / 1000) / 60));
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`;
}
