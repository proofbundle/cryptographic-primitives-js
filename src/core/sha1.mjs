// SPDX-License-Identifier: AGPL-3.0-or-later
// SHA-1 from scratch, FIPS 180-4 §6.1. Present for completeness and legacy
// formats; it is in the catalog's deprecated list and must not be chosen for
// new signatures.
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

export function sha1(bytes) {
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const bitLen = BigInt(bytes.length) * 8n;
  const padLen = (bytes.length + 9 + 63) & ~63;
  const msg = new Uint8Array(padLen);
  msg.set(bytes); msg[bytes.length] = 0x80;
  for (let i = 0; i < 8; i++) msg[padLen - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
  const w = new Uint32Array(80);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = (msg[off + 4 * i] << 24) | (msg[off + 4 * i + 1] << 16) |
             (msg[off + 4 * i + 2] << 8) | msg[off + 4 * i + 3];
    }
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, b = h1, cc = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & cc) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ cc ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdc; }
      else { f = b ^ cc ^ d; k = 0xca62c1d6; }
      const t = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d; d = cc; cc = rotl(b, 30); b = a; a = t;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + cc) >>> 0;
    h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  [h0, h1, h2, h3, h4].forEach((v, i) => {
    out[4 * i] = v >>> 24; out[4 * i + 1] = (v >>> 16) & 0xff;
    out[4 * i + 2] = (v >>> 8) & 0xff; out[4 * i + 3] = v & 0xff;
  });
  return out;
}
