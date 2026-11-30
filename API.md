# Key Orchestrator: server API

The HTTP API of the Key Orchestrator service (`server/server.mjs`), version 1, 2026-11-29. The protocol that runs on top of it is in [KO1-CRYPTO.md](KO1-CRYPTO.md).

## What the server is

The server is a contact box. It keeps ceremony messages and hands them out, and it serves the page.

It cannot read the messages. Every message is encrypted on the participant's device with a key derived from the link secret, which sits in the URL fragment and never reaches the server. The server checks only one thing: opening a ceremony or taking a seat requires a fresh attestation of an Encedo HEM module.

All state is in memory, on purpose. A restart drops every open ceremony; the participants start a new one.

| | |
|---|---|
| Base URL | `https://orchestrator.encedo.com` (or your own instance, `KO_ORIGIN`) |
| Paths | `/api/{version}/{action}`: `/api` the API tree, `v1` the version, then the action (`/api/v1/gate`, `/api/v1/c/{cid}/join`). A change that breaks a client gets `/api/v2/`, and `/api/v1/` stays until no page in use calls it. Before 2026-11-29 there was no version (`/api/gate`, …); those paths answer 404 now. |
| Format | JSON in and out (`content-type: application/json`), UTF-8 |
| Errors | an HTTP status and `{"error": "<message>"}` |
| Accounts | none. The only credentials are a module attestation (to open or join) and a seat token (to post and to read). |
| Transport | plain HTTP on `127.0.0.1:8090`; TLS is terminated by the front (nginx) |

---

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/config` | none | Instance settings for the page |
| `GET` | `/api/v1/gate` | none | A single-use nonce for the module attestation |
| `POST` | `/api/v1/c` | gate | Open a ceremony; the caller takes seat 1 |
| `POST` | `/api/v1/c/{cid}/join` | gate | Take the next free seat |
| `GET` | `/api/v1/c/{cid}` | none | Ceremony status |
| `POST` | `/api/v1/c/{cid}/msg` | seat token | Post one encrypted record |
| `GET` | `/api/v1/c/{cid}/msgs` | seat token (without: record 1 only) | Read the records for this seat, optionally by long poll |
| `GET` | `/healthz` | none | Liveness |
| `GET` | `/`, `/c/{cid}`, `/app.css`, `/app.js`, `/ceremony.js`, `/hem-sdk.js` | none | The page: five files |

`{cid}` is the ceremony id: exactly 32 lowercase hex characters (16 bytes). A path with any other form matches no route: `404 {"error": "not found"}`.

### GET /api/v1/config

Returns the settings the page needs.

```json
{
  "origin": "https://orchestrator.encedo.com",
  "trial": false,
  "maxSeats": 16,
  "gate": true,
  "attest": "https://attest.encedo.com"
}
```

| Field | Meaning |
|---|---|
| `origin` | The public address of this instance (`KO_ORIGIN`). The page puts it into the ceremony parameters. |
| `trial` | `true`: the page offers trial ceremonies with playground modules (`KO_TRIAL`) |
| `maxSeats` | The upper limit of seats per ceremony (`KO_MAX_SEATS`) |
| `gate` | `false` only in local development (`KO_GATE=off`): no attestation is asked for |
| `attest` | The attestation service this instance uses |

### GET /api/v1/gate

Issues a nonce for the module attestation that `POST /api/v1/c` and `POST /api/v1/c/{cid}/join` require.

```json
{ "nonce": "<base64, 32 bytes>", "aud": "ko1-gate", "expires": 1795700000 }
```

- The nonce is valid for **5 minutes** and for **one use**.
- `expires` is a Unix time in seconds.

The client then asks its own module for a device attestation (no `kid`) on that nonce and audience:

```
POST https://<module>/api/system/config/attestation   {"nonce": <nonce>, "aud": "ko1-gate"}
GET  https://<module>/api/system/config/attestation   -> crt
```

It sends both in the `gate` object:

```json
"gate": { "jwt": "<attestation JWT>", "crt": "<base64 DER, the module's attestation certificate>" }
```

**What the server checks:**

1. The JWT can be read, and its `nonce` (base64 or base64url) is one this server issued, unexpired and unused. The nonce is consumed here, whatever happens next.
2. `aud` is `"ko1-gate"`.
3. `POST {KO_ATTEST}/v1/device/validate` with `{jwt, crt}` returns `status: "valid"`. That service checks the signature and the certificate path to the Encedo root. A `429` from it is retried with a growing pause, up to about 20 s in total.

The module's attestation key id (the JWT header `kid`, its SKID) is kept with the seat. It is not returned by any endpoint.

**Errors:** `403` with one of these messages:

- `gate: no attestation`
- `gate: unknown or expired nonce`
- `gate: wrong audience`
- `gate: the module is not attested (<status>)`

### POST /api/v1/c

Opens a ceremony. The caller gets seat 1.

**Request:**

```json
{ "cid": "<32 hex>", "n": 5, "gate": { "jwt": "...", "crt": "..." } }
```

| Field | Rule |
|---|---|
| `cid` | Chosen by the client at random (16 bytes, hex). It must not be in use. |
| `n` | The number of seats, an integer from 2 to `maxSeats` |
| `gate` | As above; not needed with `KO_GATE=off` |

**Response:**

```json
{ "seat": 1, "seatToken": "<base64url, 24 random bytes>" }
```

The ceremony lives **12 hours** from this moment. After that it is gone: `404`, and long polls in progress return.

**Errors:**

| Status | Message |
|---|---|
| 400 | `bad or used ceremony id`; `seats: 2..16` |
| 403 | the gate (above) |
| 503 | `too many open ceremonies` (`KO_MAX_CEREMONIES`, 500 by default) |

### POST /api/v1/c/{cid}/join

Takes the next free seat. Seats are numbered in the order they are taken: 2, 3, …

**Request:** `{ "gate": { "jwt": "...", "crt": "..." } }`

**Response:** `{ "seat": 3, "seatToken": "..." }`

**Errors:**

| Status | Message |
|---|---|
| 403 | the gate |
| 404 | `no such ceremony` (unknown or expired) |
| 409 | `every seat is taken` (also when the last seat went while the gate was being checked) |
| 409 | `this module already holds a seat`: the attested module (its SKID) already sits in this ceremony |

One module, one seat. The exception is the playground attestation key, which all playground modules share: with `KO_TRIAL=on` it may hold several seats. With `KO_GATE=off` there is no module to compare and the check is skipped. The participants' clients refuse a roster with a repeated module as well (KO1-CRYPTO.md, section 6).

### GET /api/v1/c/{cid}

**Response:**

```json
{ "n": 5, "seated": 3, "records": 12, "expires": 1795743200 }
```

`seated` is the number of seats taken, `records` the number of records posted so far, and `expires` a Unix time in seconds.

### POST /api/v1/c/{cid}/msg

Posts one encrypted record as the holder of a seat.

**Header:** `Authorization: Seat <seatToken>`

**Request:**

```json
{ "rec": { "iv": "<base64, 12 bytes>", "ct": "<base64, AES-256-GCM ciphertext and tag>" }, "to": 3 }
```

| Field | Meaning |
|---|---|
| `rec` | The encrypted record |
| `to` | Optional. The one seat this record is for (an integer from 1 to `n`, not the sender's). Without it the record is for every seat. The page sets it on the `pq` messages only. |

**Response:** `{ "seq": 13 }`, the number of this record in the ceremony (1, 2, …).

The server stores the record together with the seat of the token, `to` and the time. It never stores a sender seat the client names. The seat in the stored record is always the one the token belongs to. `to` is a delivery hint: the reader checks the `to` inside the record.

**Errors:**

| Status | Message |
|---|---|
| 400 | `bad record`: `iv` or `ct` missing or not a string, `iv` over 32 characters, `ct` over 49 152 characters |
| 400 | `bad addressee`: `to` is not an integer from 1 to `n`, or it is the sender's own seat |
| 403 | `not a seat of this ceremony` |
| 404 | `no such ceremony` |
| 413 | `body too large` (over 64 KiB) |
| 507 | `the ceremony is full` (4 000 records) |

### GET /api/v1/c/{cid}/msgs

Reads the records after a given number that are meant for the reader.

**Header:** `Authorization: Seat <seatToken>`, optional.

| Reader | Gets |
|---|---|
| a seat (valid token) | every record without `to`, every record with `to` = its seat, and its own records |
| no token | record 1 only: the parameters, which the person reads before taking a seat |
| a token of no seat in this ceremony | `403 not a seat of this ceremony` |

The `seq` numbers a seat sees therefore have gaps.

**Query:**

| Parameter | Meaning |
|---|---|
| `after` | Return records with `seq` > `after` (default 0: all) |
| `wait` | Seconds to wait when there is nothing new for the reader (long poll), at most 25. The call returns as soon as such a record arrives, when the time runs out, or when the client goes away. |

**Response:**

```json
{ "recs": [
  { "seq": 1, "seat": 1, "rec": { "iv": "...", "ct": "..." }, "at": 1795700012 },
  { "seq": 9, "seat": 2, "to": 1, "rec": { "iv": "...", "ct": "..." }, "at": 1795700047 }
] }
```

`at` is a Unix time in seconds. The page reads with `after=<last seq>&wait=20` in a loop, without a token until it has a seat.

### GET /healthz

`200`, `text/plain`, `ok`.

### Static files

| Path | File |
|---|---|
| `/` and `/c/{cid}` | `index.html`. The link `…/c/{cid}#<secret>` opens the page; the fragment stays in the browser. |
| `/app.css` | The styles (`app/manager.css` + `app/ko.css`) |
| `/app.js` | The page: screens and the board client (`app/*.mjs`, `core/board-http.mjs`). Imports the two files below |
| `/ceremony.js` | The ceremony algorithm (`core/ko1.mjs`, `core/ceremony.mjs`). Imports nothing; the page hands it the module and the board |
| `/hem-sdk.js` | The HEM SDK, byte for byte `vendor/hem-sdk/hem-sdk.browser.js` (hem-sdk-js, commit in `vendor/hem-sdk/VERSION`) |

`build.sh` makes these five files into `dist/`, not minified; the server reads them once at start and serves nothing else.

---

## The records

The server treats `rec` as opaque. This section is for client authors. The normative description is in [KO1-CRYPTO.md](KO1-CRYPTO.md), section 5.2.

```
link      = <origin>/c/<cid>#<base64url(t)>          t = 32 random bytes
key       = HKDF-SHA256(ikm = t, salt = cid (16 bytes), info = "KO1 board")      AES-256-GCM
record    = { iv: 12 random bytes, ct: AES-GCM(key, iv, aad, canonical JSON of the message) }
aad       = "KO1" || cid (16 bytes) || u32 big-endian(seat)
```

The `seat` in the AAD is the seat the server reports for the record. A record that the server shows under another seat fails to decrypt, and the reader ignores it. A message that names a seat must name that same seat.

**Message types** (`t`):

| `t` | Sent by | Fields | When |
|---|---|---|---|
| `params` | seat 1 | `P` (the ceremony parameters) | first, on opening |
| `seat` | every seat | `sessionKid`, `sessionPub`, `pqKid`, `pqPub`, `skid`, `attSession`, `attPq`, `crt` | after taking the seat |
| `confirm` | every seat | `th1` (hex) | after the person confirmed the fingerprint |
| `pq` | every seat, N−1 times | `to`, `enc`, `ct` (HPKE to seat `to`); posted with `to` so only that seat gets it | post-quantum round |
| `node` | every member of a tree node | `id`, `kid`, `pub`, `att` | each tree round |
| `sealed` | every seat | `kid`, `att` (attestation of the result key) | at the end |
| `abort` | any seat | `reason` | a seat stopped the ceremony |

Every message also carries `seat`. A full ceremony with N seats has 1 + N + N + N(N−1) + (node messages) + N records, plus any `abort`.

---

## Limits

| Limit | Value | Where |
|---|---|---|
| Ceremony lifetime | 12 h from opening | server |
| Gate nonce | 5 min, single use | server |
| Seats | 2 … `KO_MAX_SEATS` (16) | server |
| Open ceremonies | `KO_MAX_CEREMONIES` (500) | server |
| Request body | 64 KiB | server (nginx: 80 KiB) |
| Record | `iv` ≤ 32, `ct` ≤ 49 152 characters | server |
| Records per ceremony | 4 000 | server |
| Long poll | ≤ 25 s | server (nginx waits 40 s) |
| Request / header timeout | 60 s / 15 s | server |
| Per IP, `POST /api/*` | 5 per second, burst 60 | nginx |
| Per IP, reads and the page | 10 per second, burst 60 | nginx |
| Per IP, connections | 40 | nginx |

nginx answers `429` when a limit is hit.

## Headers

Every response has:

- `cache-control: no-store` (static files: `no-cache`);
- `x-content-type-options: nosniff`, `referrer-policy: no-referrer`, `x-frame-options: DENY`;
- `content-security-policy: default-src 'self'; connect-src 'self' https:; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`.

`connect-src https:` lets the page reach the participant's own module at any address, and the attestation service.

`/api/*` also has `access-control-allow-origin: <KO_CORS>` (`*` by default), `access-control-allow-headers: content-type, authorization` and `access-control-allow-methods: GET, POST`, and answers `OPTIONS` with `204`. This lets a copy of the page served elsewhere (for example from IPFS) use the instance.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `KO_PORT`, `KO_HOST` | `8090`, `127.0.0.1` | Where to listen |
| `KO_ORIGIN` | `https://orchestrator.encedo.com` | The public address |
| `KO_ATTEST` | `https://attest.encedo.com` | The attestation service |
| `KO_GATE` | `on` | `off`: no attestation at the gate (local development only) |
| `KO_TRIAL` | `off` | `on`: the page offers trial ceremonies with playground modules |
| `KO_MAX_SEATS` | `16` | Seats per ceremony |
| `KO_MAX_CEREMONIES` | `500` | Open ceremonies at once |
| `KO_CORS` | `*` | `access-control-allow-origin` for `/api/*` |

## What the server learns

| It learns | It does not learn |
|---|---|
| that a ceremony exists, its `cid`, `n` and lifetime | the parameters: key type, label, description, who opened it |
| which attested module (SKID) took which seat, and when (from the gate) | any public key, attestation or certificate inside the records |
| the size and time of every record, which seat posted it and, for `pq`, which seat it is for | the fingerprint, the tree, the result KID |
| the IP addresses (through nginx) | the link secret `t` |

The server can withhold, delay or reorder records, or refuse a seat. It cannot add a record that a client would accept, read one, or make two clients agree on a different key. Section 9.4 of KO1-CRYPTO.md covers what that leaves.

---

## Example (local, gate off)

```sh
KO_GATE=off KO_TRIAL=on node server/server.mjs &

CID=$(openssl rand -hex 16)
curl -s localhost:8090/api/v1/c -H 'content-type: application/json' -d "{\"cid\":\"$CID\",\"n\":2}"
# {"seat":1,"seatToken":"Xq…"}
curl -s localhost:8090/api/v1/c/$CID/join -H 'content-type: application/json' -d '{}'
# {"seat":2,"seatToken":"9d…"}
curl -s localhost:8090/api/v1/c/$CID/msg -H 'content-type: application/json' \
     -H 'authorization: Seat Xq…' -d '{"rec":{"iv":"AAAAAAAAAAAAAAAA","ct":"AAAA"}}'
# {"seq":1}
curl -s localhost:8090/api/v1/c/$CID/msg -H 'content-type: application/json' \
     -H 'authorization: Seat 9d…' -d '{"rec":{"iv":"AAAAAAAAAAAAAAAA","ct":"BBBB"},"to":1}'
# {"seq":2}
curl -s "localhost:8090/api/v1/c/$CID/msgs?after=0&wait=5" -H 'authorization: Seat Xq…'
# {"recs":[{"seq":1,"seat":1,"rec":{…}},{"seq":2,"seat":2,"to":1,"rec":{…}}]}
curl -s "localhost:8090/api/v1/c/$CID/msgs"
# {"recs":[{"seq":1,"seat":1,"rec":{…}}]}           no token: record 1 only
```

The client in this repository is `core/board-http.mjs` (`HttpBoard`).
