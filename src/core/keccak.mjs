// SPDX-License-Identifier: AGPL-3.0-or-later
// Keccak-f[1600] from scratch, for SHA-3 (FIPS 202) and SHAKE (FIPS 202 §6.2).
// 64-bit lanes as BigInt: slower than a hi/lo pair, but each step maps one
// line of the specification.

const M64 = 0xffffffffffffffffn;
const RC = ['0000000000000001','0000000000008082','800000000000808a','8000000080008000',
  '000000000000808b','0000000080000001','8000000080008081','8000000000008009',
  '000000000000008a','0000000000000088','0000000080008009','000000008000000a',
  '000000008000808b','800000000000008b','8000000000008089','8000000000008003',
  '8000000000008002','8000000000000080','000000000000800a','800000008000000a',
  '8000000080008081','8000000000008080','0000000080000001','8000000080008008'].map((x) => BigInt('0x' + x));

// Rho rotation offsets, indexed [x][y].
const ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];

const rotl = (v, n) => n === 0n ? v : (((v << n) | (v >> (64n - n))) & M64);

function keccakF(A) {
  for (let round = 0; round < 24; round++) {
    const C = new Array(5);
    for (let x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
    for (let x = 0; x < 5; x++) {
      const D = C[(x + 4) % 5] ^ rotl(C[(x + 1) % 5], 1n);
      for (let y = 0; y < 5; y++) A[x + 5 * y] = (A[x + 5 * y] ^ D) & M64;
    }
    const B = new Array(25).fill(0n);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(A[x + 5 * y], BigInt(ROT[x][y]));
    }
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      A[x + 5 * y] = (B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y] & M64) & B[((x + 2) % 5) + 5 * y])) & M64;
    }
    A[0] = (A[0] ^ RC[round]) & M64;
  }
  return A;
}

/** Sponge: rate in bytes, domain padding byte (0x06 SHA-3, 0x1f SHAKE). */
export function sponge(bytes, rate, pad, outLen) {
  const A = new Array(25).fill(0n);
  const block = new Uint8Array(rate);
  const absorb = (buf) => {
    for (let i = 0; i < rate; i++) {
      const lane = (i >> 3), shift = BigInt(8 * (i & 7));
      A[lane] = (A[lane] ^ (BigInt(buf[i]) << shift)) & M64;
    }
    keccakF(A);
  };
  let off = 0;
  while (bytes.length - off >= rate) {
    block.set(bytes.subarray(off, off + rate));
    absorb(block);
    off += rate;
  }
  block.fill(0);
  block.set(bytes.subarray(off));
  block[bytes.length - off] ^= pad;
  block[rate - 1] ^= 0x80;
  absorb(block);

  const out = new Uint8Array(outLen);
  let produced = 0;
  while (produced < outLen) {
    for (let i = 0; i < rate && produced + i < outLen; i++) {
      out[produced + i] = Number((A[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn);
    }
    produced += rate;
    if (produced < outLen) keccakF(A);
  }
  return out;
}

export const sha3_224 = (b) => sponge(b, 144, 0x06, 28);
export const sha3_256 = (b) => sponge(b, 136, 0x06, 32);
export const sha3_384 = (b) => sponge(b, 104, 0x06, 48);
export const sha3_512 = (b) => sponge(b, 72, 0x06, 64);
export const shake128 = (b, n = 32) => sponge(b, 168, 0x1f, n);
export const shake256 = (b, n = 64) => sponge(b, 136, 0x1f, n);

// Original Keccak padding (0x01), not the FIPS 202 SHA-3 padding (0x06).
// Distinct from sha3_256 by exactly that byte; both are in the catalog.
export const keccak256 = (b) => sponge(b, 136, 0x01, 32);
