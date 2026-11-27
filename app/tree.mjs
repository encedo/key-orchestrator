// The ceremony tree (01-flow-ui.md, rozdz. 4): leaves are the seats' modules, inner boxes the
// working keys, the top box the result. One figure for the fingerprint, rounds and record screens.
import { h, s } from './ui.mjs';
import { members, innerNodes } from '/ceremony.js';

const W = 96, GAP = 14, LH = 74, TOP = 18, BOXH = 40;

/**
 * @param {object} tree   buildTree(n)
 * @param {object} o
 * @param {number} o.me             your seat
 * @param {(v) => 'wait'|'busy'|'sealed'|'bad'} o.state
 * @param {string} o.result         label of the root box
 */
export function treeFigure(tree, { me, state, result }) {
  const n = tree.hi;
  const width = n * W + (n - 1) * GAP + 110;
  const height = TOP + (tree.h + 1) * LH;
  const pos = new Map();
  (function place(v) {
    if (v.leaf) { pos.set(v.id, { x: 110 + (v.lo - 1) * (W + GAP) + W / 2, y: TOP + tree.h * LH }); return; }
    place(v.left); place(v.right);
    const a = pos.get(v.left.id), b = pos.get(v.right.id);
    pos.set(v.id, { x: (a.x + b.x) / 2, y: TOP + (tree.h - v.h) * LH });
  })(tree);

  const mine = new Set();
  (function walk(v) { if (members(v).includes(me)) { mine.add(v.id); if (!v.leaf) { walk(v.left); walk(v.right); } } })(tree);

  const rules = [], boxes = [], levels = [];
  for (let lv = 0; lv <= tree.h; lv++) {
    const y = TOP + (tree.h - lv) * LH + BOXH / 2 + 4;
    levels.push(s('text', { x: 4, y, class: 'lvl' }, lv === 0 ? 'SESSION KEYS' : lv === tree.h ? 'RESULT' : `ROUND ${lv}`));
  }
  (function draw(v) {
    const p = pos.get(v.id), st = state(v);
    if (!v.leaf) {
      for (const c of [v.left, v.right]) {
        const q = pos.get(c.id);
        rules.push(s('path', { class: `t-rule${mine.has(c.id) ? ' mine' : ''}`, d: `M${p.x} ${p.y + BOXH} V${(p.y + BOXH + q.y) / 2} H${q.x} V${q.y}` }));
      }
      draw(v.left); draw(v.right);
    }
    const w = v === tree ? Math.max(W, 150) : W;
    const cls = st === 'wait' ? '' : st;
    const label = v.leaf ? `Seat ${v.lo}${v.lo === me ? ' · you' : ''}` : v === tree ? result : `key ${v.id.replace('-', '…')}`;
    const sub = v.leaf ? 'session key' : v === tree ? 'in every module' : 'working key';
    boxes.push(s('g', {},
      s('title', {}, `${label}: ${st === 'sealed' ? 'in the module' : st === 'busy' ? 'being made' : st === 'bad' ? 'did not match' : 'waiting'}`),
      s('rect', { x: p.x - w / 2, y: p.y, width: w, height: BOXH, rx: 5, class: `t-box ${cls}` }),
      s('text', { x: p.x, y: p.y + 17, 'text-anchor': 'middle', class: `b ${st === 'sealed' ? 'sealed' : st === 'bad' ? 'bad' : ''}` }, label),
      s('text', { x: p.x, y: p.y + 32, 'text-anchor': 'middle' }, sub)));
  })(tree);

  const svg = s('svg', { viewBox: `0 0 ${width} ${height}`, width, height, role: 'img', 'aria-label': `Key tree for ${n} modules, ${tree.h} round${tree.h > 1 ? 's' : ''}` }, levels, rules, boxes);

  // Narrow screens: the same information as a list of rounds.
  const list = h('div.tree-list.stack-s');
  const byRound = [];
  for (const v of [...innerNodes(tree), tree]) (byRound[v.h] ??= []).push(v);
  byRound.forEach((vs, r) => vs && list.append(h('div.between', {},
    h('span', {}, h('span.mono.muted', {}, `ROUND ${r}  `), vs.map((v) => `${side(v.left)} + ${side(v.right)}`).join(' · ')),
    h('span', {}, ...vs.map((v) => pill(state(v)))))));
  return h('figure.tree', {}, svg, list);
}

const side = (v) => (v.leaf ? `seat ${v.lo}` : `(${v.lo}..${v.hi})`);
export function pill(st) {
  const [cls, text] = { sealed: ['sealed', 'in the module'], busy: ['', 'being made'], bad: ['exposed', 'did not match'], wait: ['', 'waiting'] }[st] ?? ['', st];
  return h(`span.pill${cls ? '.' + cls : ''}`, {}, h('i'), text);
}

/** "round 1: seats 1 + 2 · seats 3 + 4" lines for the fingerprint screen. */
export function pairsText(tree) {
  const byRound = [];
  for (const v of [...innerNodes(tree), tree]) (byRound[v.h] ??= []).push(v);
  return byRound.map((vs, r) => vs && `round ${r}: ${vs.map((v) => `${side(v.left)} + ${side(v.right)}`).join(' · ')}`).filter(Boolean);
}
