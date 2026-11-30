// The board client for the contact box (server/server.mjs). Same interface as MemoryBoard,
// plus gate(): a device attestation on a nonce from the server, asked for before a seat.
export class HttpBoard {
  #base;
  constructor(base) { this.#base = base.replace(/\/+$/, ''); }

  async #call(method, path, body = null, seatToken = null) {
    const r = await fetch(`${this.#base}${path}`, {
      method, headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(seatToken ? { authorization: `Seat ${seatToken}` } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(data.error ?? `HTTP ${r.status}`); e.status = r.status; throw e; }
    return data;
  }

  config() { return this.#call('GET', '/api/v1/config'); }

  /** The attestation the server asks for at the door: the module, no key. */
  async gate(hem, authorize) {
    const cfg = await this.config();
    if (!cfg.gate) return null;
    const { nonce, aud } = await this.#call('GET', '/api/v1/gate');
    const token = await authorize(['keymgmt:gen'], 'Show the service that this is an HEM module');
    const n = Uint8Array.from(atob(nonce), (c) => c.charCodeAt(0));
    const jwt = await hem.attest(token, { nonce: n, aud });
    const { crt } = await hem.getAttestation(token);
    return { jwt, crt };
  }

  // The seat token does not carry the ceremony id: the client remembers which one it belongs to.
  #seats = new Map();
  async open(cid, n, gate, privacy = false) { const r = await this.#call('POST', '/api/v1/c', { cid, n, gate, ...(privacy ? { privacy: true } : {}) }); this.#seats.set(r.seatToken, cid); return r; }
  async join(cid, gate) { const r = await this.#call('POST', `/api/v1/c/${cid}/join`, { gate }); this.#seats.set(r.seatToken, cid); return r; }
  async post(seatToken, rec, to) {
    return (await this.#call('POST', `/api/v1/c/${this.#seats.get(seatToken)}/msg`, { rec, ...(to ? { to } : {}) }, seatToken)).seq;
  }
  async read(cid, after = 0, seatToken = null) { return (await this.#call('GET', `/api/v1/c/${cid}/msgs?after=${after}&wait=20`, null, seatToken)).recs; }
  status(cid) { return this.#call('GET', `/api/v1/c/${cid}`); }
}
