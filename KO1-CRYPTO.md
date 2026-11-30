# KO1: one key in N hardware modules

A description of the Key Orchestrator ceremony for a cryptographic review: what it promises, what it is built from, every derivation and check, the known gaps, and what the ProVerif model shows.

**Status:** version 0, 2026-11-27. The code is `core/ko1.mjs` (protocol functions) and `core/ceremony.mjs` (the participant engine). Where this document and the code differ, the code is what runs, and the difference is a defect of this document. The design notes in Polish (`02-protokol.md`, `03-analiza-ryzyka.md`) are background and are not normative.

**What is asked of the reviewer:** section 12.

---

## 1. The problem

N Encedo HEM modules (2 ≤ N ≤ 16) must end with **the same secret key K**, of a type chosen in advance (for example AES-256). The intended properties are:

- K never exists outside a module: not at the service, not in a participant's browser, and not with a participant.
- Each module contributes, and no one chooses K.
- Either all N modules hold the same K, or the ceremony fails visibly.
- The service in the middle cannot read, inject, or take a seat.

This is **replication**, not threshold sharing: every module holds the whole of K and can use it alone.

A HEM is a hardware key store with an HTTPS API. It generates and stores keys and performs operations with them. It signs **attestation tokens** (ES256 JWT) about itself and about a key it holds. Two hardware variants exist: PPA, whose attestation key is in a secure element (`assurance: hard`), and EPA, whose attestation key is derived in the MCU (`soft`). The firmware is 1.3.x. Section 10 lists the changes proposed for 1.4.

---

## 2. What the module provides (FW 1.3.x)

The protocol uses only these operations. The source is `encedo_firmware/docs/HEM_API_reference_1.3.x.md`.

| Operation | Behaviour used |
|---|---|
| `keymgmt/create` | A fresh key from the module RNG with the `ATT` flag. `CURVE448` gets `ECDH` mode, and `MLKEM768` with `mode: "HPKE"` gets HPKE mode. The public key is returned. |
| `keymgmt/derive` | `IKM = X448(own private key, peer public key)` (56 B). The new key is `HKDF-SHA512(salt = hkdf_salt, IKM, info = "encedo-derive:v1:<type>")`, truncated to the key length (X448: 56 B used as the private scalar; AES-256: 32 B). The module **stores** the result without `ATT`; the IKM never leaves the module. The `mode` field (including `ECDH_RAW`) is **not** part of `info` (section 9.1). |
| `crypto/ecdh` without `alg` | Returns the raw shared secret only when the device policy `raw_ecdh_enabled` is set **or** the key has the `ECDH_RAW` mode; otherwise 403. |
| `system/config/attestation` (POST) | A JWT, ES256 by the module attestation key. It carries `aud` and `nonce` (32..64 B) as sent, `device` (firmware version, `fw_cid` of a release build, `policy`, `assurance`) and `auth` (login context). With `kid` it adds a `key` block: `type`, `modes`, `pubkey.primary`, `properties.privatekey`, `properties.derived` (true = not generated from the module RNG: derived or imported), and with `include_metadata` also `label`, `descr`. |
| `hpke/seal`, `hpke/open` | RFC 9180 HPKE. KEM ML-KEM-768 for our keys, `info` and `aad` set by the caller. `open` **returns the plaintext to the host**. |
| `crypto/random` | Random bytes from the module RNG. |
| KID | First 16 B of SHA-1 of the public key (asymmetric keys) or of the secret (symmetric keys). The same key has the same KID in every module. |

Attestation tokens are checked off-device with the SDK (`Attest.verify`: signature, `aud`, `nonce`, header `kid` = SHA-1 of the signing key). The certificate path goes to `attest.encedo.com` (`/v1/device/validate`, which returns `valid` and the `assurance` level derived from the certificate path; registry and revocation lists included). In privacy mode (`P.accept.privacy`, set by the initiator, off by default; it is in P, so in TH0, and reaches everyone with the invitation) every participant and the service's gate check the device certificate locally instead: up to the pinned Encedo Root CA (`Attest#verifyDevice`; Custody CA → `hard`, EPA Custody CA → `soft`) and against the Encedo CRLs of the chain (pki.encedo.com, signatures checked against the CA certificates; `core/x509.mjs`). Only the public CA certificates and CRLs are fetched, both from pki.encedo.com (`root-ca.pem`, `intermediates-chain.pem`, `epa-intermediates-chain.pem` and the CRLs; trust is the pinned SHA-256 of the root and of the device CAs, not where the files came from), so attest.encedo.com is not asked at all and nothing about the module leaves; not covered is Encedo's register of issued certificates. A CRL that cannot be read or is out of date stops the ceremony. A CA file or CRL is kept as long as pki.encedo.com allows (`Cache-Control: max-age`, now 3600 s; 10 minutes when it says nothing; never past its `nextUpdate`), and a device verdict as long as the lists it was checked against (`core/device.mjs`; an attest.encedo.com answer 10 minutes), so the long-running gate sees a revocation published after it started. The record checker (`/check`, `verify.mjs`) has the same two ways as its own choice (`--privacy`), plus `--offline`.

---

## 3. Parties and trust

| Party | Role | Trusted for |
|---|---|---|
| Module (HEM) | Holds the keys, derives, attests | Everything it signs. The trust anchor. |
| Host (the participant's browser running the page) | Talks to its own module and to the board, checks every other token, computes hashes | Its own module only. Other modules only through their attestations. |
| Person | Decides to take part; compares the fingerprint by voice | Their own words |
| Service (board + static page) | Stores and relays ceremony messages; admits only module holders | Nothing. It is the network. |
| `attest.encedo.com` | Certificate path, revocation, `assurance` | The Encedo PKI |

**Adversary.** The service and the network are fully hostile: they read, drop, reorder, replay, and write. The adversary may own genuine modules of its own. It may control some participants, meaning their person, their host, and their module's API, but not the inside of their module: a module is honest whoever holds it. The adversary cannot forge ES256 signatures of a module.

---

## 4. Encoding and primitives

- `H(label, a, b, …) = SHA-256(enc(label) ‖ enc(a) ‖ enc(b) ‖ …)`, with `enc(x) = u32be(len(x)) ‖ x`. Strings are UTF-8; numbers are `u32be`. Each use has its own label, listed in section 5.
- `canon(P)` is JSON with object keys sorted and no whitespace.
- Session keys and working keys are X448. The PQ key is ML-KEM-768.
- Board messages are encrypted with AES-256-GCM (section 5.2).

| Name | Definition (code: `core/ko1.mjs`) |
|---|---|
| `TH0` | `H("KO1/TH0", canon(P))` |
| `TH1` | `H("KO1/TH1", TH0, for each seat in order: seat, sessionPub, pqPub, skid, SHA-256(attSession), SHA-256(attPq))` |
| `TH2` | `H("KO1/TH2", TH1, for each inner node below the root in id order: id, pub(node))` |
| join nonce | `H("KO1/join", TH0, pub)`, for the session key and for the PQ key, each with its own pub |
| node salt | `H("KO1/node-salt", TH1, id, pubL, pubR)` |
| node nonce | `H("KO1/node", TH1, id, pub(node))` |
| PQ info | `"KO1/pq" ‖ cid` (raw bytes, not hashed) |
| PQ aad | `H("KO1/pq-aad", TH1, from, to)` |
| `S` | `H("KO1/pq", TH1, S_1, …, S_N)` |
| root salt | `H("KO1/root", TH2, S)` |
| confirm nonce | `H("KO1/confirm", TH2, KID(K))`, with the KID as a lowercase hex string |
| fingerprint | the first 16 B of `H("KO1/fp", TH1)` as BIP-39 entropy; the first 6 of the 12 words (66 bits) |
| `aud` | `"ko1:" ‖ cid` (hex) |

---

## 5. The ceremony

### 5.1 Parameters

The initiator fixes `P` once:

```
P = { v: "KO1", cid: 16 random bytes (hex), n,
      session: "CURVE448", pq: "MLKEM768",
      result: { type, label, descr?, mode? },
      accept: { levels: ["hard"] | ["hard","soft"], fw_min: "1.3.0", trial, skids? },
      origin, opened, expires }            expires - opened <= 12 h
```

`trial` admits test modules (a known shared attestation key) and is for demonstration only.

### 5.2 The board and the link

The invitation is `https://<origin>/c/<cid>#<t>`, where `t` is 32 random bytes in the URL fragment, which a browser never sends to the server.

Each board message is encrypted as follows:

```
k_board = HKDF-SHA256(ikm = t, salt = cid, info = "KO1 board")
record  = AES-256-GCM(k_board, iv = 12 random bytes, aad = "KO1" ‖ cid ‖ u32be(seat), canon(message))
```

`seat` is the seat number the **server** reports as the sender. A record moved to another seat fails to decrypt. A message that names a seat must name that same seat.

The server sees ciphertexts, seat numbers and times. Anyone who holds `t` (any participant) can write as any seat the server reports. The protocol therefore never relies on the board for authenticity: everything that matters is attested by a module.

**Gate.** Opening a ceremony and taking a seat require a device attestation token (no `kid`). It must be on a single-use nonce from the server (`aud: "ko1-gate"`, valid 5 min) and verified at `attest.encedo.com` (in privacy mode: by the service itself, as above; `POST /api/c` carries `privacy: true`). This only keeps the service from being an open mailbox; the security argument does not depend on it.

### 5.3 Phases

**Phase 0/1: seats.** For each seat (initiator first, then each invitee after reading `P` and agreeing to it):

1. `create` a session key `X_i` (`CURVE448`, `descr = "KO1:S:" ‖ cid`) and a PQ key `Q_i` (`MLKEM768`, `mode: "HPKE"`, `descr = "KO1:Q:" ‖ cid`).
2. Attest both: `aud`, nonce = join nonce of each pub, `include_metadata`. Fetch the device certificate `crt`.
3. Post `seat = { seat, sessionKid, sessionPub, pqKid, pqPub, skid, attSession, attPq, crt }`.

**Phase 2: the roster.** When N seats are posted, every host checks every seat (section 6) and computes `TH1`. It then shows the fingerprint and the tree, that is, who pairs with whom in each round. **The people compare the six words by voice**, outside the service. Each host posts `confirm(TH1)` and goes on only when all N confirmations carry its own `TH1`.

**Phase 3: post-quantum round.** Each seat `i`:

1. draws `S_i` (32 B) from its module RNG;
2. for each `j ≠ i`, runs `hpke/seal(pk = Q_j, kem = ML-KEM-768, info = PQ info, aad = H("KO1/pq-aad", TH1, i, j), msg = S_i)` and posts the result;
3. opens what the others sealed to it, with `hpke/open` on `Q_i`;
4. computes `S = H("KO1/pq", TH1, S_1, …, S_N)`.

**Phase 4: the tree.** The tree is left-balanced over seats 1..N: the left subtree takes the largest power of two below n. Leaves are the session keys. Node ids are `"lo-hi"`, leaves `"i"`. For an inner node `v` with children `L`, `R`:

```
salt_v = H("KO1/node-salt", TH1, id(v), pub(L), pub(R))
each member of L:  derive(kid = own key of L, pubkey = pub(R), type = CURVE448, hkdf_salt = salt_v)
each member of R:  derive(kid = own key of R, pubkey = pub(L), ...)
```

Every member attests its copy of `v` (nonce = node nonce) and posts `node = { id, kid, pub, att }`. A host accepts `pub(v)` only when:

- every member of `v` posted it;
- all copies are the same;
- each attestation is signed by the module of that member's seat, with `type = CURVE448`, `modes = ["ECDH"]`, `privatekey = true`, `derived = true`.

A leaf's pub is the attested session key.

Nodes at one height are computed in parallel, so the tree takes ⌈log₂ N⌉ rounds.

**Phase 5: the result.** At the root, each host has every inner node pub and computes `TH2`. Then:

```
K = derive(kid = own child-of-root key, pubkey = pub(sibling), type = P.result.type,
           hkdf_salt = H("KO1/root", TH2, S), label/descr/mode from P)
```

Each module attests `KID(K)` (nonce = confirm nonce, `include_metadata`) and posts `sealed = { kid, att }`. A host accepts the ceremony only with **N such attestations**. Each must be:

- from the module of that seat;
- for the same KID, with `type` and `label` as in `P`;
- `derived = true`;
- for an asymmetric result, the same `pubkey.primary` in all N.

**Phase 6: cleanup and record.** Every key the ceremony made except `K` is deleted: the working keys, the session key and the PQ key (one `keymgmt:del` token). Kept, the session key would let a participant derive the chain again with `ECDH_RAW` long after the ceremony (9.1), and the PQ key would open the `S_i` sealed to it. The trail does not need them: their attestations are in the record and each `KEY_DERIVE` stays in the module's signed log. The record keeps `P`, `TH0..TH2`, the seats with their attestations and certificates, the node pubs with their attestations, the N result attestations, and this seat's key chain. Anyone can check the record without the service: `core/verify.mjs`, used by the page (`/check`) and by `node verify.mjs <record>`.

Any failed check, mismatch, decline or timeout stops the ceremony for everyone: an `abort` message, and the page lists what was left in the module.

### 5.4 Why the salts carry the transcript

Every `derive` salt contains `TH1` (nodes) or `TH2` and `S` (root). Two hosts that saw different rosters or different node keys get **different keys**, whether or not anyone notices. Agreement is enforced by the key itself and by the N result attestations, not by trusting board messages.

---

## 6. Checks on every attestation (`checkAttestation`)

| Kind | Checks |
|---|---|
| all | Token valid (ES256 by the header `jwk`, `aud`, `nonce`, `kid`). `device.policy` present and without `raw_ecdh_enabled`. Firmware ≥ `fw_min`. `device.fw_cid` present (only a warning in trial). Not a known test key unless trial. `key.pubkey.primary` = the announced pub. Same signing key (SKID) as the seat's entry, where that applies. |
| session | `type = CURVE448`, `modes = ["ECDH"]`, `privatekey = true`, `derived = false`, `descr = "KO1:S:" ‖ cid` |
| pq | `type = MLKEM768`, `modes = {HPKE, MLKEM}`, `privatekey = true`, `derived = false`, `descr = "KO1:Q:" ‖ cid` |
| node | `type = CURVE448`, `modes = ["ECDH"]`, `privatekey = true`, `derived = true` |
| result | `type = P.result.type`, `derived = true`, `label = P.result.label`, `kid` = own KID |

In addition, for each seat:

- the certificate path is valid at `attest.encedo.com` (in privacy mode: up to the pinned root and against the CRLs, locally) and its `assurance` is in `P.accept.levels` (the level comes from the path, not from the token);
- one module holds one seat (SKIDs are distinct, except in trial);
- the module is on `P.accept.skids` when a list is set;
- `auth.org` ≠ `P.origin` gives only a warning.

---

## 7. Claims

| # | Claim | KO1 on FW 1.3 | KO2 (FW 1.4, section 10) |
|---|---|---|---|
| C1 | Against the service, the network and outsiders, K is secret | yes | yes |
| C2 | A seat accepts only a K that every other seat sealed in the same transcript (agreement) | yes, given the voice comparison | yes |
| C3 | Against **one** dishonest participant, K stays in the modules | **only for N = 2**, or for a participant with no working key on its path (9.1) | yes |
| C4 | Against two participants who share a working key, K stays in the modules | **no** (9.2) | yes (model: not finished, section 11) |
| C5 | A recording of the ceremony plus a later break of X448 does not give K | yes, against outsiders (the participants know `S`) | yes, `S` stays in the modules |
| C6 | Each module contributes; nobody chooses K | yes: K depends on every session key, which every module generates from its own RNG and attests as such | yes |

---

## 8. What the service learns

The service learns the number of seats, timing, sizes, and which module (attestation SKID) took which seat (from the gate). It does not learn `P`, the public keys, the key type, or the label.

---

## 9. Known gaps on FW 1.3

### 9.1 A derived key can be derived again with raw ECDH (DEV-537)

`derive` is deterministic and its `info` does not depend on `mode`. A participant whose path has a working key `w` (for example `w12` in the tree `((1,2),3)`) can do the following:

1. delete `w` (only because one KID cannot be stored twice);
2. derive it again from the same parent, peer and salt with `mode: "ECDH_RAW"`. This gives the same scalar and the same KID, now with raw ECDH allowed;
3. call `crypto/ecdh` with `w` and the sibling's pub, and receive the raw Z;
4. compute K outside: HKDF, the salt and `S` are known to every participant.

An attestation of `w` taken before step 1 is still valid and shows `modes: ["ECDH"]`.

Who is exposed:

- With N = 2 there is no working key, so this does not apply.
- With N ≥ 3, every seat with a working key on its path is exposed. In `((1,2),3)`, seats 1 and 2 are exposed and seat 3 is not.

This was confirmed on the playground (`trial/03-dev537.mjs`).

**Fix (FW 1.4):** for a target with the RAW flag, the info becomes `encedo-derive:v1:<type>:raw`. The RAW twin is then a different key. Keys derived without RAW keep their values.

### 9.2 The node attestation does not say what a key was derived from (DEV-536)

Two members of one subtree, for example seats 1 and 2 holding `w12`, can each call `derive(kid = w12, pubkey = x·G)` with a scalar `x` they chose. Both modules get the same key `c`. It is attested as `derived`, `modes: ["ECDH"]`, `privatekey: true`, so every check of section 6 passes. They announce `pub(c)` as `w12`. But `c` can be computed outside the modules, because its IKM is `x · pub(w12)`. Everything above it, including K, follows.

This was confirmed on the playground (`trial/04-dev536.mjs`).

**Fix (FW 1.4):** `create` and `derive` accept an `attest` block. It has the same fields as the attestation endpoint (`nonce`, `aud`, `include_metadata`, `pop_args`); a `kid` in it is ignored. The reply carries the token issued in that call, so one call gives the key, its public key and its attestation.

For `create`, the token is the usual one. For `derive`, it adds a top-level block:

```json
"op": {
  "name": "derive",
  "parent": "<kid as sent>",
  "peer": { "pubkey": "<as sent>" } | { "ext_kid": "<as sent>" },
  "hkdf_salt": "<as sent>",
  "info": "encedo-derive:v1:curve448"
}
```

The host checks:

- `parent` = the attested key of that seat on the node's side;
- `peer.pubkey` = the attested pub of the sibling;
- `hkdf_salt` = its own `salt_v`.

### 9.3 The PQ layer on FW 1.3

`hpke/open` returns `S_i` to the host, so the participants know `S`. Also, `S` enters the module only as the HKDF **salt** of the last `derive`. The PQ property therefore holds against outsiders who record the ceremony, not against participants. It rests on HKDF-Extract with a public-but-unpredictable salt as the key.

**Fix (FW 1.4, DEV-538):** `derive` takes ML-KEM as a second IKM input inside the module.

### 9.4 Other limits

- The fingerprint is 66 bits, compared by voice. It must be read before any working key is made, and it is.
- Agreement in a ceremony of N people rests on each person comparing with every other. The page asks for confirmation from all N.
- The service sees which module took which seat (gate).
- Every host is trusted with its own module's token for the duration of the ceremony. A compromised host can use its module against the ceremony, which is exactly the "dishonest participant" of C3/C4.

---

## 10. KO2 (FW 1.4)

KO2 is the same ceremony, with three changes:

- `fw_min` raised;
- node keys announced with the `op` attestation of 9.2, checked as described there;
- session and PQ keys attested in the `create` call, which removes one login per seat;
- `S` fed into the module (9.3).

Versions never mix in one ceremony: `P.v` and `fw_min` pin them, and a module below `fw_min` is refused.

---

## 11. Formal model (ProVerif)

The directory `proverif/` contains a symbolic model of the ceremony for N = 3, tree `((1,2),3)`, in ProVerif 2.05. `proverif/run.sh` runs every scenario and compares each result with the expected one, including the negative controls.

**What is modelled:**

- all of section 5;
- the board as the public channel (the link secret is given away, which only strengthens the attacker);
- the voice comparison as an authenticated channel per person;
- four genuine modules: one per seat, plus M4, held by the attacker and seated nowhere;
- the API of every module whose host the attacker holds, offered as an oracle (create, derive with or without RAW, raw ECDH for RAW keys, attest any key, HPKE open, result derive and attest);
- two firmware switches: f4 (DEV-537) and f1 (DEV-536).

**Abstractions:**

- X448 is a DH group without cofactor or low-order points.
- SHA-256 and HKDF are random oracles.
- ES256 is unforgeable.
- ML-KEM HPKE is ideal.
- Derive chains are bounded at depth two (enough for the protocol and both attacks).
- The attacker gets no attestation of a RAW key: every check refuses one.
- With f4 on, the API offers no RAW keys at all. A RAW key is then a key of its own, and the one thing it gives (a scalar the attacker can compute) the attacker also gets by deriving against a point of its own. With f4 off, RAW is fully in the model, since that is DEV-537.
- In the two attack scenarios (`ko1-insider`, `ko1-pair`) the foreign module M4 is left out. An attack found without it is still an attack.
- One ceremony is modelled.
- Device policy, firmware version, `fw_cid` and assurance are assumed to pass.
- Tokens, scopes, the server gate, timing and key deletion are not modelled.

**Settings that matter for running it:**

- `set redundancyElim = no`: a seat reads twenty-odd board messages, and the subsumption test between such clauses does not finish otherwise.
- `set unifyDerivation = false`: otherwise reachable events come back as "cannot be proved".
- Every fresh value of a seat is drawn before its first input.
- The attestation keys and the HPKE coins carry `not attacker` assumptions, which ProVerif checks.

**Results** (ProVerif 2.05, Apple M-series, one core per scenario):

| Scenario | Attacker holds | Firmware | Query | Expected | Result | Time |
|---|---|---|---|---|---|---|
| `ko1-sanity` | network, service, M4 | 1.3 | each seat can accept | reachable | reachable | 16 s |
| `ko1-outsider` | network, service, M4 | 1.3 | K secret (3); agreement with each seat (3) | true ×6 | **true ×6** | 32 s |
| `ko1-insider` | seat 1 | 1.3 | K of seats 2, 3 secret | attack | **attack** (9.1) | 2 s |
| `ko1-insider-f4` | seat 1, M4 | 1.4 + DEV-537 | K of seats 2, 3 secret | true | **true** | 4 s |
| `ko1-insider-leaf` | seat 3, M4 | 1.3 | K of seats 1, 2 secret | true | **true** | 3 s |
| `ko1-pair` | seats 1 and 2 | 1.4 + DEV-537 | K of seat 3 secret | attack | **attack** (9.2) | 16 min |
| `ko1-pair-f1` | seats 1 and 2 | 1.4 + DEV-537 + DEV-536 | K of seat 3 secret | true | **no result yet**: the search had not ended after 70 min | - |
| `ko1-pq` | network, service, M4; every X448 key after the ceremony | 1.3 | K secret | true ×3 | **true ×3** | 15 s |
| `ko1-pq-control` | the same, PQ round off | 1.3 | K secret | attack (control) | **attack** | 12 s |
| `ko1-fingerprint-control` | network, service, M4; nobody compares the words | 1.4 + DEV-537 | agreement with seat 2 | violated (control) | **violated**: M4 sits in seat 2 | 12 min |

`ko1-pair-f1` is the one open item. Its saturation still grows after more than an hour, with and without M4. Until it ends, the claim that DEV-536 stops the pair rests on the argument in 9.2, not on the model. The model does show that the attack exists without the check (`ko1-pair`).

The attack ProVerif finds in `ko1-insider` is the one of 9.1, step for step: `derive` from the seat's own session key with the raw flag, raw ECDH with seat 3's pub, the root HKDF, then decryption of what seat 2 sealed under K. In `ko1-insider-f4` the same moves give a different scalar and K stays secret. `ko1-insider-leaf` shows why N = 2 is safe on FW 1.3: a seat whose only key in the tree is a created one has no working key to derive again.

**Scope of the participant scenarios.** They run without the PQ round. A participant learns `S` anyway, because `hpke/open` gives each share to the host, so the round changes nothing against one, and the attack traces become much shorter. Against outsiders the round is in (`ko1-outsider`, `ko1-pq`).

---

## 12. Questions for the reviewer

1. **The tree on derived keys.** Is the composition sound once DEV-536 and DEV-537 are fixed? The X448 scalar of a node is `HKDF-SHA512(salt_v, X448(a, B))`, truncated to 56 bytes and used as an X448 private key after clamping. Is there a better-known construction (TGDH-style) whose analysis we can cite?
2. **The transcript in the salt.** Is `TH1`/`TH2` in the HKDF salt (rather than in `info`, which the firmware fixes) an adequate binding?
3. **The PQ layer on FW 1.3.** Is a host-known `S` in the HKDF salt of the last derive enough for "record now, break later" against outsiders? How much does KO2 (S in the IKM) change?
4. **Agreement.** Is a 66-bit fingerprint compared by voice, plus N result attestations bound to `TH2`, enough for agreement? Would you require a longer comparison for N > 8?
5. **Gaps we have not found.** For example: the gate, the board AEAD with a key every participant holds, `auth.org`, or the `trial` switch.
6. **The model.** Do the abstractions listed in section 11 hide something that matters here?
