// Symulacja matematyki ceremonii klucza wspolnego dla N modulow HEM.
//
// To NIE jest symulator HEM. Modeluje tylko te wlasciwosci API, na ktorych
// opiera sie protokol (HEM_API_reference_1.3.x.md):
//   - keymgmt/create  : klucz X448 z RNG, flaga ATT; tryb ECDH albo ECDH_RAW
//   - keymgmt/derive  : IKM = X448(kid, pubkey) -> HKDF-SHA512(salt, info =
//                       "encedo-derive:v1:<type>") -> nowy klucz W module, bez ATT
//   - crypto/ecdh     : surowy sekret tylko dla klucza ECDH_RAW albo polityki
//                       raw_ecdh_enabled, inaczej 403
// Zalozenie do potwierdzenia w firmware: dla celu CURVE448 wynik HKDF ma 56 B
// i jest kluczem prywatnym "as is" (referencja: "the HKDF output is the key as is").
//
// Uruchomienie: node kdh_sim.mjs

import crypto from 'node:crypto';

const PKCS8_X448 = Buffer.from('3046020100300506032b656f043a0438', 'hex');
const SPKI_X448 = Buffer.from('3042300506032b656f033900', 'hex');
const LEN = { CURVE448: 56, AES256: 32 };

const sha256 = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest();
const kidOf = (bytes) => crypto.createHash('sha1').update(bytes).digest().subarray(0, 16).toString('hex');
const privFromRaw = (raw) => crypto.createPrivateKey({ key: Buffer.concat([PKCS8_X448, raw]), format: 'der', type: 'pkcs8' });
const pubFromRaw = (raw) => crypto.createPublicKey({ key: Buffer.concat([SPKI_X448, raw]), format: 'der', type: 'spki' });
const pubRaw = (priv) => crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-56);
const x448 = (priv, peerRaw) => crypto.diffieHellman({ privateKey: priv, publicKey: pubFromRaw(peerRaw) });
const hkdf = (ikm, salt, type) => Buffer.from(crypto.hkdfSync('sha512', ikm, salt, `encedo-derive:v1:${type.toLowerCase()}`, LEN[type]));

// Co wyliczy ktos, kto zna surowe Z poza modulem (sol i info sa jawne).
function softwareKid(z, type, salt) {
  const okm = hkdf(z, salt, type);
  return type === 'CURVE448' ? kidOf(pubRaw(privFromRaw(okm))) : kidOf(okm);
}

class Hem {
  constructor(name, { rawPolicy = false } = {}) { this.name = name; this.rawPolicy = rawPolicy; this.keys = new Map(); this.derives = 0; this.rawOps = 0; }
  #store(rec) {
    const pub = rec.type === 'CURVE448' ? pubRaw(rec.priv) : null;
    const kid = kidOf(pub ?? rec.secret);
    this.keys.set(kid, { ...rec, pub });
    return { kid, pub };
  }
  create({ raw = false } = {}) {
    const { privateKey } = crypto.generateKeyPairSync('x448');
    return this.#store({ type: 'CURVE448', priv: privateKey, att: true, raw });
  }
  derive(kid, peerPub, type, salt) {
    const k = this.keys.get(kid);
    if (!k?.priv) throw new Error('406');
    const okm = hkdf(x448(k.priv, peerPub), salt, type);
    this.derives += 1;
    return this.#store(type === 'CURVE448' ? { type, priv: privFromRaw(okm), att: false, raw: false } : { type, secret: okm, att: false });
  }
  ecdhRaw(kid, peerPub) {
    const k = this.keys.get(kid);
    if (!k?.priv) throw new Error('404');
    if (!k.raw && !this.rawPolicy) throw new Error('403');
    this.rawOps += 1;
    return x448(k.priv, peerPub);
  }
}

// ---- Wariant B: drzewo, wezel = klucz pochodny w module -----------------

function buildTree(lo, hi) {
  if (hi - lo === 1) return { leaf: lo, members: [lo], h: 0 };
  let k = 1;
  while (k * 2 < hi - lo) k *= 2;
  const L = buildTree(lo, lo + k);
  const R = buildTree(lo + k, hi);
  return { L, R, members: [...L.members, ...R.members], h: 1 + Math.max(L.h, R.h) };
}

function internalNodes(node, out = []) {
  if (node.L) { internalNodes(node.L, out); internalNodes(node.R, out); out.push(node); }
  return out;
}

// tamper(node, side) -> podmieniony klucz publiczny wezla ogloszony przez napastnika (albo null)
function runTree(hems, resultType = 'AES256', { tamper = () => null } = {}) {
  const n = hems.length;
  const cur = hems.map((h) => h.create());            // lisc: ATT, tryb ECDH (bez RAW)
  const th1 = sha256('KO1/roster', ...cur.map((c) => c.pub));
  const root = buildTree(0, n);
  const nodes = internalNodes(root).sort((a, b) => a.h - b.h);
  const nodePubs = [];
  for (const node of nodes) {
    const isRoot = node === root;
    const left = tamper(node, 'L') ?? cur[node.L.members[0]].pub;
    const right = tamper(node, 'R') ?? cur[node.R.members[0]].pub;
    const salt = isRoot
      ? sha256('KO1/root', th1, ...nodePubs)
      : sha256('KO1/node', th1, Buffer.from([node.members[0], node.members.length]), left, right);
    const type = isRoot ? resultType : 'CURVE448';
    const made = new Map();
    for (const m of node.L.members) made.set(m, hems[m].derive(cur[m].kid, right, type, salt));
    for (const m of node.R.members) made.set(m, hems[m].derive(cur[m].kid, left, type, salt));
    for (const [m, rec] of made) cur[m] = rec;
    const kids = new Set([...made.values()].map((r) => r.kid));
    if (kids.size !== 1) return { ok: false, failedAt: node, rounds: root.h };
    if (!isRoot) nodePubs.push(cur[node.members[0]].pub);
  }
  return { ok: true, kid: cur[0].kid, rounds: root.h, maxDerives: Math.max(...hems.map((h) => h.derives)), totalDerives: hems.reduce((s, h) => s + h.derives, 0), root, th1 };
}

// ---- Wariant A: pierscien, surowe ECDH (klucze ECDH_RAW) ----------------

function runRing(hems, resultType = 'AES256') {
  const n = hems.length;
  const leaf = hems.map((h) => h.create({ raw: true }));
  const salt = sha256('KO1/ring', ...leaf.map((l) => l.pub));
  const q = [];                                       // q[i] = (iloczyn a_j dla j != i) * G - wartosci jawne
  for (let i = 0; i < n; i += 1) {
    let point = leaf[(i + 1) % n].pub;
    for (let step = 2; step < n; step += 1) {
      const j = (i + step) % n;
      point = hems[j].ecdhRaw(leaf[j].kid, point);    // wynik surowy = wspolrzedna u = klucz publiczny dla nastepnego
    }
    q.push(point);
  }
  const fin = hems.map((h, i) => h.derive(leaf[i].kid, q[i], resultType, salt));
  const kids = new Set(fin.map((f) => f.kid));
  return { ok: kids.size === 1, kid: fin[0].kid, leaf, q, salt, rawOps: hems.reduce((s, h) => s + h.rawOps, 0) };
}

// ---- Scenariusze ---------------------------------------------------------

const mk = (n, opts) => Array.from({ length: n }, (_, i) => new Hem(`HEM-${i + 1}`, opts));
const line = (s = '') => console.log(s);

line('1. Skala: wariant B (drzewo, derive) wobec wariantu A (pierscien, raw ECDH)');
line('   N | B: rundy | B: derive/modul (max) | B: derive razem | A: rundy | A: raw ECDH razem | zgodnosc B');
for (const n of [2, 3, 4, 5, 6, 8, 10, 12, 16]) {
  const b = runTree(mk(n));
  const a = n <= 8 ? runRing(mk(n)) : null;
  const aRaw = n * Math.max(n - 2, 0);
  if (a && a.rawOps !== aRaw) throw new Error('licznik raw');
  line(`  ${String(n).padStart(2)} | ${String(b.rounds).padStart(8)} | ${String(b.maxDerives).padStart(21)} | ${String(b.totalDerives).padStart(15)} | ${String(Math.max(n - 1, 1)).padStart(8)} | ${String(aRaw).padStart(17)} | ${b.ok ? 'tak' : 'NIE'}`);
}

line();
line('2. Wariant A, N=5: jeden uczestnik wyciaga klucz wynikowy poza modul');
{
  const hems = mk(5);
  const r = runRing(hems);
  const z = hems[2].ecdhRaw(r.leaf[2].kid, r.q[2]);   // wlasny modul, wlasny token, jawna wartosc q
  line(`   zgodnosc 5 modulow: ${r.ok ? 'tak' : 'NIE'}, KID klucza w modulach: ${r.kid}`);
  line(`   KID policzony programowo z surowego Z:  ${softwareKid(z, 'AES256', r.salt)}`);
  line(`   klucz znany poza HEM: ${softwareKid(z, 'AES256', r.salt) === r.kid ? 'TAK' : 'nie'} (dziala takze pozniej, dopoki klucz sesji zostaje w module)`);
}

line();
line('3. Wariant B, N=5: ten sam uczestnik nie ma surowego Z');
{
  const hems = mk(5);
  const r = runTree(hems);
  const [anyKid] = hems[2].keys.keys();
  let res = 'surowy sekret wydany';
  try { hems[2].ecdhRaw(anyKid, hems[0].keys.values().next().value.pub); } catch (e) { res = `odmowa ${e.message}`; }
  line(`   zgodnosc 5 modulow: ${r.ok ? 'tak' : 'NIE'}, KID: ${r.kid}`);
  line(`   crypto/ecdh bez alg na kluczu ceremonii: ${res}`);
}

line();
line('4. Wariant B, N=4: zmowa pary rodzenstwa (1+2) - ryzyko rezydualne');
{
  const hems = mk(4);
  const eve = crypto.generateKeyPairSync('x448');     // klucz programowy zmawiajacych sie
  const evePub = pubRaw(eve.privateKey);
  let fake = null;                                    // { pub, priv } wezla znanego programowo
  const leafPubs = [];
  const r = runTree(hems, 'AES256', {
    tamper: (node, side) => {
      // Wezel (1,2) policzony uczciwie; para dorabia z niego klucz z "partnerem" programowym
      // i oglasza go modulom 3 i 4 jako klucz wezla (1,2).
      if (node.members.length === 4 && side === 'L') {
        const honest = [...hems[0].keys.values()].find((k) => !k.att);          // k_12 w module 1
        const salt = sha256('zmowa');
        const inHem = [0, 1].map((m) => hems[m].derive(kidOf(honest.pub), evePub, 'CURVE448', salt));
        const soft = hkdf(x448(eve.privateKey, honest.pub), salt, 'CURVE448');   // to samo, poza modulem
        fake = { pub: inHem[0].pub, priv: privFromRaw(soft), kids: inHem.map((k) => k.kid) };
        return fake.pub;
      }
      return null;
    },
  });
  // Moduly 3,4 policzyly korzen z falszywym wezlem; moduly 1,2 musza zrobic to samo z klucza falszywego.
  const k34 = [...hems[2].keys.values()].find((k) => !k.att && k.type === 'CURVE448');
  const leaves = hems.map((h) => [...h.keys.values()].find((k) => k.att).pub);
  leafPubs.push(...leaves);
  const th1 = sha256('KO1/roster', ...leafPubs);
  const k12 = [...hems[0].keys.values()].find((k) => !k.att && k.type === 'CURVE448' && !k.pub.equals(fake.pub));
  const rootSalt = sha256('KO1/root', th1, k12.pub, k34.pub);
  const colluders = [0, 1].map((m) => hems[m].derive(fake.kids[m], k34.pub, 'AES256', rootSalt).kid);
  const victims = [2, 3].map((m) => [...hems[m].keys.values()].find((k) => k.type === 'AES256'));
  const victimKid = kidOf(victims[0].secret);
  const soft = softwareKid(x448(fake.priv, k34.pub), 'AES256', rootSalt);
  line(`   (przebieg uczciwy przerwany na korzeniu: ${r.ok ? 'nie' : 'tak, bo 1 i 2 licza korzen osobno'})`);
  line(`   KID w modulach ofiar 3,4:      ${victimKid}`);
  line(`   KID w modulach zmowy 1,2:      ${colluders[0]} / ${colluders[1]}`);
  line(`   KID policzony programowo:      ${soft}`);
  line(`   wszystkie 4 moduly zgodne i klucz znany poza HEM: ${new Set([victimKid, ...colluders, soft]).size === 1 ? 'TAK' : 'nie'}`);
}

line();
line('5. Wariant B, N=4: pojedynczy nieuczciwy uczestnik 1 oglasza falszywy wezel');
{
  const hems = mk(4);
  const eve = crypto.generateKeyPairSync('x448');
  const r = runTree(hems, 'AES256', { tamper: (node, side) => (node.members.length === 4 && side === 'L' ? pubRaw(eve.privateKey) : null) });
  line(`   moduly 3,4 licza korzen z falszywym wezlem, modul 2 z prawdziwym: zgodnosc ${r.ok ? 'tak' : 'NIE -> ceremonia przerwana'}`);
  line('   modul 2 nie wystawi atestacji klucza koncowego o KID ofiar, wiec 3 i 4 go nie przyjma');
}
