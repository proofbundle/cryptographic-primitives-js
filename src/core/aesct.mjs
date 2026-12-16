// SPDX-License-Identifier: AGPL-3.0-or-later
// AES with a table-free S-box.
//
// The conventional S-box is a 256-byte lookup indexed by a secret byte, which is
// a cache-timing channel. Here the substitution is computed: multiplicative
// inverse in GF(2^8) by fixed-pattern exponentiation (a^254), then the affine
// map. No secret index, no secret branch. Cost is roughly an order of magnitude
// more instructions per byte, which is the honest price.

const xtime = (a) => ((a << 1) ^ (0x1b & -(a >> 7))) & 0xff;

/** GF(2^8) multiply, branch-free in both operands. */
export function gmul(a, b) {
  let r = 0;
  for (let i = 0; i < 8; i++) {
    const m = -((b >> i) & 1);      // 0 or -1
    r ^= a & m;
    a = xtime(a);
  }
  return r & 0xff;
}

/** a^254 = a^-1 for a != 0, 0 for a = 0. Fixed 8 iterations over the exponent. */
export function ginv(a) {
  const E = 254;                    // 11111110b
  let r = 1, b = a;
  for (let i = 0; i < 8; i++) {
    const bit = (E >> i) & 1;
    const m = -bit;
    const prod = gmul(r, b);
    r = (prod & m) | (r & ~m & 0xff);
    b = gmul(b, b);
  }
  return r & 0xff;
}

const rotl8 = (x, n) => ((x << n) | (x >>> (8 - n))) & 0xff;

/** S-box value without a table lookup. */
export function sboxCT(a) {
  const x = ginv(a);
  return (x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3) ^ rotl8(x, 4) ^ 0x63) & 0xff;
}

const RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

function expandKeyCT(key) {
  const Nk = key.length / 4;
  if (Nk !== 4 && Nk !== 8) throw new Error('AES: key must be 128 or 256 bits');
  const Nr = Nk + 6, total = 4 * (Nr + 1);
  const w = new Uint8Array(total * 4);
  w.set(key);
  for (let i = Nk; i < total; i++) {
    let t = Array.from(w.subarray((i - 1) * 4, i * 4));
    if (i % Nk === 0) {
      t = [sboxCT(t[1]) ^ RCON[i / Nk], sboxCT(t[2]), sboxCT(t[3]), sboxCT(t[0])];
    } else if (Nk > 6 && i % Nk === 4) {
      t = t.map(sboxCT);
    }
    for (let j = 0; j < 4; j++) w[i * 4 + j] = w[(i - Nk) * 4 + j] ^ t[j];
  }
  return { w, Nr };
}

const mul2 = (a) => xtime(a);
const mul3 = (a) => xtime(a) ^ a;

/** AES block encryption, 128 or 256-bit key, table-free S-box. */
export function encryptBlockCT(key, block) {
  const { w, Nr } = expandKeyCT(key);
  const s = Uint8Array.from(block);
  for (let i = 0; i < 16; i++) s[i] ^= w[i];
  for (let round = 1; round <= Nr; round++) {
    for (let i = 0; i < 16; i++) s[i] = sboxCT(s[i]);
    // ShiftRows on a column-major state
    const t = Uint8Array.from(s);
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) s[c * 4 + r] = t[((c + r) % 4) * 4 + r];
    if (round !== Nr) {
      for (let c = 0; c < 4; c++) {
        const a0 = s[c * 4], a1 = s[c * 4 + 1], a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
        s[c * 4] = mul2(a0) ^ mul3(a1) ^ a2 ^ a3;
        s[c * 4 + 1] = a0 ^ mul2(a1) ^ mul3(a2) ^ a3;
        s[c * 4 + 2] = a0 ^ a1 ^ mul2(a2) ^ mul3(a3);
        s[c * 4 + 3] = mul3(a0) ^ a1 ^ a2 ^ mul2(a3);
      }
    }
    for (let i = 0; i < 16; i++) s[i] ^= w[round * 16 + i];
  }
  return s;
}
