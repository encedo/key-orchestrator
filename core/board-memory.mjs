// An in-process board for tests: the same interface and the same rules as the server (server/server.mjs).
//   open(cid, n, gate)            -> {seat: 1, seatToken}
//   join(cid, gate)               -> {seat, seatToken}
//   post(seatToken, rec, to)      -> seq           to: the one seat the record is for (optional)
//   read(cid, after, seatToken)   -> [{seq, seat, rec, to?}]
// A seat reads every record without `to`, the ones to it and its own. Without a seat token: record 1 only
// (the parameters). The server never sees inside `rec` (AES-GCM under the link secret).
export class MemoryBoard {
  #c = new Map();

  async open(cid, n) {
    if (this.#c.has(cid)) throw new Error('ceremony exists');
    this.#c.set(cid, { n, seats: 1, recs: [], tokens: new Map([['s1-' + cid, 1]]) });
    return { seat: 1, seatToken: 's1-' + cid };
  }
  async join(cid) {
    const c = this.#c.get(cid);
    if (!c) throw new Error('no such ceremony');
    if (c.seats >= c.n) throw new Error('every seat is taken');
    const seat = ++c.seats, seatToken = `s${seat}-${cid}`;
    c.tokens.set(seatToken, seat);
    return { seat, seatToken };
  }
  async post(seatToken, rec, to) {
    const cid = seatToken.split('-')[1], c = this.#c.get(cid), seat = c?.tokens.get(seatToken);
    if (!seat) throw new Error('not a seat');
    if (to !== undefined && (!Number.isInteger(to) || to < 1 || to > c.n || to === seat)) throw new Error('bad addressee');
    const seq = c.recs.length + 1;
    c.recs.push({ seq, seat, rec, ...(to ? { to } : {}) });
    return seq;
  }
  async read(cid, after = 0, seatToken = null) {
    const c = this.#c.get(cid);
    if (!c) return [];
    const me = seatToken ? c.tokens.get(seatToken) : null;
    if (seatToken && !me) throw new Error('not a seat');
    const mine = (r) => (me ? !r.to || r.to === me || r.seat === me : r.seq === 1);
    return c.recs.filter((r) => r.seq > after && mine(r));
  }
}
