'use strict';
// One million VRPs in typed arrays with an index, so a validation looks at a few entries instead of all of them.
// IPv4: sorted by length and network, binary search per length. IPv6: one map per length.

const { parse } = require('./prefix.js');

const ORD = 2 ** 21; // position inside one length, packed below the 32-bit network in a double (53 bits)

const ip4Text = n => `${n >>> 24}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;

// RFC 5952 text of four 32-bit words
function ip6Text(w) {
  const g = w.flatMap(x => [x >>> 16, x & 65535]);
  let at = -1;
  let len = 1; // a single zero group is not shortened
  for (let i = 0; i < 8; i++) {
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > len) { at = i; len = j - i; }
    if (j > i) i = j;
  }
  const hex = a => a.map(x => x.toString(16)).join(':');
  return at < 0 ? hex(g) : `${hex(g.slice(0, at))}::${hex(g.slice(at + len))}`;
}

const words = big => [96n, 64n, 32n, 0n].map(s => Number((big >> s) & 0xffffffffn));
// Up to /48 the network fits a safe integer, which keeps the maps small
const key6 = (w, len) => (len <= 48 ? w[0] * 65536 + (w[1] >>> 16) : `${w[0]},${w[1]},${w[2]},${w[3]}`);

class Grow {
  constructor(Type) { this.Type = Type; this.a = new Type(1024); this.n = 0; }
  push(v) {
    if (this.n === this.a.length) { const b = new this.Type(this.a.length * 2); b.set(this.a); this.a = b; }
    this.a[this.n++] = v;
  }
  done() { return this.a.slice(0, this.n); }
}

class VrpStore {
  constructor() {
    this.tas = [];
    this.b4 = { start: new Grow(Uint32Array), len: new Grow(Uint8Array), max: new Grow(Uint8Array), asn: new Grow(Uint32Array), ta: new Grow(Uint8Array) };
    this.b6 = { w: new Grow(Uint32Array), len: new Grow(Uint8Array), max: new Grow(Uint8Array), asn: new Grow(Uint32Array), ta: new Grow(Uint8Array), next: new Grow(Int32Array) };
    this.maps = [];
  }

  taIndex(name) {
    let i = this.tas.indexOf(name);
    if (i < 0) i = this.tas.push(name) - 1;
    return i;
  }

  /** False when the line does not hold a usable prefix. */
  add(prefix, asn, max, ta) {
    const p = parse(prefix);
    if (!p || !(asn >= 0 && asn < 2 ** 32) || !(max >= p.len && max <= p.bits)) return false;
    const t = this.taIndex(ta);
    if (p.v === 4) {
      const b = this.b4;
      b.start.push(Number(p.start)); b.len.push(p.len); b.max.push(max); b.asn.push(asn); b.ta.push(t);
    } else {
      const b = this.b6;
      const w = words(p.start);
      const map = this.maps[p.len] || (this.maps[p.len] = new Map());
      const k = key6(w, p.len);
      const before = map.get(k);
      map.set(k, b.len.n);
      b.next.push(before === undefined ? -1 : before);
      for (const x of w) b.w.push(x);
      b.len.push(p.len); b.max.push(max); b.asn.push(asn); b.ta.push(t);
    }
    return true;
  }

  /** Sorts IPv4; gives the event loop a turn between lengths. */
  async finish() {
    const b = this.b4;
    const n = b.start.n;
    const out = { start: new Uint32Array(n), max: new Uint8Array(n), asn: new Uint32Array(n), ta: new Uint8Array(n), off: new Uint32Array(34) };
    const ids = Array.from({ length: 33 }, () => new Grow(Uint32Array));
    for (let i = 0; i < n; i++) ids[b.len.a[i]].push(i);
    let at = 0;
    for (let len = 0; len <= 32; len++) {
      out.off[len] = at;
      const id = ids[len].done();
      const keys = new Float64Array(id.length);
      for (let i = 0; i < id.length; i++) keys[i] = b.start.a[id[i]] * ORD + i;
      keys.sort();
      for (let i = 0; i < keys.length; i++) {
        const src = id[keys[i] % ORD];
        out.start[at] = b.start.a[src]; out.max[at] = b.max.a[src]; out.asn[at] = b.asn.a[src]; out.ta[at] = b.ta.a[src];
        at++;
      }
      if (id.length > 20000) await new Promise(r => setImmediate(r));
    }
    out.off[33] = at;
    this.v4 = out;
    const s = this.b6;
    this.v6 = { w: s.w.done(), len: s.len.done(), max: s.max.done(), asn: s.asn.done(), ta: s.ta.done(), next: s.next.done() };
    this.b4 = this.b6 = null;
    this.count4 = n;
    this.count6 = this.v6.len.length;
    return this;
  }

  row4(i, len) {
    const d = this.v4;
    return { prefix: `${ip4Text(d.start[i])}/${len}`, len, max: d.max[i], asn: d.asn[i], ta: this.tas[d.ta[i]] };
  }

  row6(i) {
    const d = this.v6;
    return { prefix: `${ip6Text([...d.w.subarray(i * 4, i * 4 + 4)])}/${d.len[i]}`, len: d.len[i], max: d.max[i], asn: d.asn[i], ta: this.tas[d.ta[i]] };
  }

  /** Every VRP that covers the prefix, shortest first. p: parsed prefix. */
  covering(p) {
    const out = [];
    for (let len = 0; len <= p.len; len++) {
      if (p.v === 4) {
        const d = this.v4;
        const end = d.off[len + 1];
        let lo = d.off[len];
        if (lo === end) continue;
        const net = Number((p.start >> BigInt(32 - len)) << BigInt(32 - len));
        let hi = end;
        while (lo < hi) { const mid = (lo + hi) >>> 1; if (d.start[mid] < net) lo = mid + 1; else hi = mid; }
        for (; lo < end && d.start[lo] === net; lo++) out.push(this.row4(lo, len));
      } else if (this.maps[len]) {
        const h = BigInt(128 - len);
        const first = this.maps[len].get(key6(words((p.start >> h) << h), len));
        const rows = [];
        for (let i = first === undefined ? -1 : first; i >= 0; i = this.v6.next[i]) rows.push(this.row6(i));
        out.push(...rows.reverse());
      }
    }
    return out;
  }

  /** Every VRP of the given ASNs (Set of numbers). */
  ofAsns(asns) {
    const out = [];
    const d = this.v4;
    for (let len = 0; len <= 32; len++) for (let i = d.off[len]; i < d.off[len + 1]; i++) if (asns.has(d.asn[i])) out.push(this.row4(i, len));
    for (let i = 0; i < this.count6; i++) if (asns.has(this.v6.asn[i])) out.push(this.row6(i));
    return out;
  }
}

module.exports = { VrpStore, ip6Text, ip4Text };
