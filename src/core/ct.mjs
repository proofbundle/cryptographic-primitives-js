// SPDX-License-Identifier: AGPL-3.0-or-later
// Constant-time building blocks.
//
// What this buys: no secret-dependent branches, no secret-indexed table lookups.
// What it cannot buy: a timing guarantee. V8 compiles to machine code with its own
// scheduling, BigInt allocates variable-length heap objects, and GC pauses are
// observable from outside the process. Code here is *constant-time disciplined*,
// not constant-time guaranteed. Do not write that stronger claim anywhere.

/** mask from a 0/1 bit: 0n -> 0n, 1n -> -1n */
export const ctMask = (bit) => -bit;

/** Select a when mask == -1n, b when mask == 0n, for BigInt values of known width. */
export function ctSelectBig(mask, a, b, bits = 256) {
  const full = (1n << BigInt(bits)) - 1n;
  return ((a & mask) | (b & ~mask)) & full;
}

/** Byte-wise select, same convention. Lengths must match. */
export function ctSelectBytes(mask, a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = (a[i] & mask) | (b[i] & ~mask & 0xff);
  return out;
}

/** 0xff if x === y, else 0x00, without branching on the values. */
export function ctEqByte(x, y) {
  let d = (x ^ y) & 0xff;
  d = (d | -d) & 0xff;          // 0 when equal, non-zero otherwise
  return (d - 1) & 0xff;        // 0xff when equal
}

/** Equality of two byte strings: 1 or 0, no early exit on the first difference. */
export function ctEqual(a, b) {
  if (a.length !== b.length) return 0;
  let acc = 0;
  for (let i = 0; i < a.length; i++) acc |= a[i] ^ b[i];
  return ((acc | -acc) >>> 31) ^ 1;
}

/** Conditional swap of two BigInts under a 0n/1n bit, width-limited. */
export function ctSwapBig(bit, a, b, bits = 256) {
  const m = ctMask(bit);
  return [ctSelectBig(m, b, a, bits), ctSelectBig(m, a, b, bits)];
}

/** Conditional move on a point in extended coordinates (edwards25519). */
export function ctSelectPoint(mask, P, Q) {
  return {
    X: ctSelectBig(mask, P.X, Q.X, 256),
    Y: ctSelectBig(mask, P.Y, Q.Y, 256),
    Z: ctSelectBig(mask, P.Z, Q.Z, 256),
    T: ctSelectBig(mask, P.T, Q.T, 256),
  };
}

export const POLICY = {
  discipline: 'no secret-dependent branches, no secret-indexed table lookups',
  guarantee: 'none -- JavaScript runtime cannot provide one',
  reviewed: ['x25519', 'ed25519', 'rsa modexp', 'aes sbox (ct path)'],
  not_reviewed: 'everything else: correct against vectors, but branches on secret material may remain',
};
