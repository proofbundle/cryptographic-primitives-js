// SPDX-License-Identifier: AGPL-3.0-or-later
// Legacy and non-NIST Merkle-Damgard hashes, written from their specifications:
// MD4 (RFC 1320), MD5 (RFC 1321), SHA-0 (FIPS 180 original), RIPEMD-160
// (Dobbertin/Bosselaers/Preneel 1996), SM3 (GB/T 32905-2016).

const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
const add = (...xs) => xs.reduce((a, b) => (a + b) >>> 0, 0) >>> 0;

function pad(msg, littleEndian = false) {
  const bitLen = msg.length * 8;
  const withOne = msg.length + 1;
  const total = Math.ceil((withOne + 8) / 64) * 64;
  const out = new Uint8Array(total);
  out.set(msg);
  out[msg.length] = 0x80;
  const hi = Math.floor(bitLen / 2 ** 32), lo = bitLen >>> 0;
  const dv = new DataView(out.buffer);
  // MD4/MD5/RIPEMD-160 append an 8-byte little-endian bit length: low word first.
  if (littleEndian) {
    dv.setUint32(total - 8, lo, true);
    dv.setUint32(total - 4, hi, true);
  } else {
    dv.setUint32(total - 8, hi, false);
    dv.setUint32(total - 4, lo, false);
  }
  return out;
}

const le32 = (dv, off) => dv.getUint32(off, true);
const be32 = (dv, off) => dv.getUint32(off, false);
function outLE(words) {
  const b = new Uint8Array(words.length * 4);
  const dv = new DataView(b.buffer);
  words.forEach((w, i) => dv.setUint32(i * 4, w >>> 0, true));
  return b;
}
function outBE(words) {
  const b = new Uint8Array(words.length * 4);
  const dv = new DataView(b.buffer);
  words.forEach((w, i) => dv.setUint32(i * 4, w >>> 0, false));
  return b;
}

// ------------------------------------------------------------------ MD4
export function md4(msg) {
  let a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
  const p = pad(msg, true), dv = new DataView(p.buffer);
  for (let off = 0; off < p.length; off += 64) {
    const X = [];
    for (let i = 0; i < 16; i++) X.push(le32(dv, off + 4 * i));
    let [A, B, C, D] = [a, b, c, d];
    const F = (x, y, z) => (x & y) | (~x & z);
    const G = (x, y, z) => (x & y) | (x & z) | (y & z);
    const H = (x, y, z) => x ^ y ^ z;
    const r1 = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
    const r2 = [0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15];
    const r3 = [0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15];
    const s1 = [3,7,11,19], s2 = [3,5,9,13], s3 = [3,9,11,15];
    for (let i = 0; i < 16; i++) {
      const k = i % 4, s = s1[k];
      if (k === 0) A = rotl(add(A, F(B, C, D), X[r1[i]]), s);
      else if (k === 1) D = rotl(add(D, F(A, B, C), X[r1[i]]), s);
      else if (k === 2) C = rotl(add(C, F(D, A, B), X[r1[i]]), s);
      else B = rotl(add(B, F(C, D, A), X[r1[i]]), s);
    }
    for (let i = 0; i < 16; i++) {
      const k = i % 4, s = s2[k];
      if (k === 0) A = rotl(add(A, G(B, C, D), X[r2[i]], 0x5a827999), s);
      else if (k === 1) D = rotl(add(D, G(A, B, C), X[r2[i]], 0x5a827999), s);
      else if (k === 2) C = rotl(add(C, G(D, A, B), X[r2[i]], 0x5a827999), s);
      else B = rotl(add(B, G(C, D, A), X[r2[i]], 0x5a827999), s);
    }
    for (let i = 0; i < 16; i++) {
      const k = i % 4, s = s3[k];
      if (k === 0) A = rotl(add(A, H(B, C, D), X[r3[i]], 0x6ed9eba1), s);
      else if (k === 1) D = rotl(add(D, H(A, B, C), X[r3[i]], 0x6ed9eba1), s);
      else if (k === 2) C = rotl(add(C, H(D, A, B), X[r3[i]], 0x6ed9eba1), s);
      else B = rotl(add(B, H(C, D, A), X[r3[i]], 0x6ed9eba1), s);
    }
    a = add(a, A); b = add(b, B); c = add(c, C); d = add(d, D);
  }
  return outLE([a, b, c, d]);
}

// ------------------------------------------------------------------ MD5
const MD5_S = [7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
               5,9,14,20, 5,9,14,20, 5,9,14,20, 5,9,14,20,
               4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
               6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21];
// T[i] = floor(abs(sin(i+1)) * 2^32) -- computed, never transcribed.
const MD5_T = Array.from({length: 64}, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0);

export function md5(msg) {
  let a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
  const p = pad(msg, true), dv = new DataView(p.buffer);
  for (let off = 0; off < p.length; off += 64) {
    const X = [];
    for (let i = 0; i < 16; i++) X.push(le32(dv, off + 4 * i));
    let [A, B, C, D] = [a, b, c, d];
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (B & C) | (~B & D); g = i; }
      else if (i < 32) { f = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { f = C ^ (B | ~D); g = (7 * i) % 16; }
      const tmp = D; D = C; C = B;
      B = add(B, rotl(add(A, f, MD5_T[i], X[g]), MD5_S[i]));
      A = tmp;
    }
    a = add(a, A); b = add(b, B); c = add(c, C); d = add(d, D);
  }
  return outLE([a, b, c, d]);
}

// ------------------------------------------------------------------ SHA-0
// Identical to SHA-1 except the message schedule is not rotated.
export function sha0(msg) {
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const p = pad(msg), dv = new DataView(p.buffer);
  for (let off = 0; off < p.length; off += 64) {
    const W = new Array(80);
    for (let i = 0; i < 16; i++) W[i] = be32(dv, off + 4 * i);
    for (let i = 16; i < 80; i++) W[i] = (W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16]) >>> 0;
    let [A, B, C, D, E] = [h0, h1, h2, h3, h4];
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (B & C) | (~B & D); k = 0x5a827999; }
      else if (i < 40) { f = B ^ C ^ D; k = 0x6ed9eba1; }
      else if (i < 60) { f = (B & C) | (B & D) | (C & D); k = 0x8f1bbcdc; }
      else { f = B ^ C ^ D; k = 0xca62c1d6; }
      const t = add(rotl(A, 5), f, E, k, W[i]);
      E = D; D = C; C = rotl(B, 30); B = A; A = t;
    }
    h0 = add(h0, A); h1 = add(h1, B); h2 = add(h2, C); h3 = add(h3, D); h4 = add(h4, E);
  }
  return outBE([h0, h1, h2, h3, h4]);
}

// -------------------------------------------------------------- RIPEMD-160
const RMD_R = [
  0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
  7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
  3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
  1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
  4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13];
const RMD_RP = [
  5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
  6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
  15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
  8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
  12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11];
const RMD_S = [
  11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
  7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
  11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
  11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
  9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6];
const RMD_SP = [
  8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
  9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
  9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
  15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
  8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11];
const RMD_K = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RMD_KP = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
const rf = [
  (x, y, z) => x ^ y ^ z,
  (x, y, z) => (x & y) | (~x & z),
  (x, y, z) => (x | ~y) ^ z,
  (x, y, z) => (x & z) | (y & ~z),
  (x, y, z) => x ^ (y | ~z)];

export function ripemd160(msg) {
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const p = pad(msg, true), dv = new DataView(p.buffer);
  for (let off = 0; off < p.length; off += 64) {
    const X = [];
    for (let i = 0; i < 16; i++) X.push(le32(dv, off + 4 * i));
    let [al, bl, cl, dl, el] = [h0, h1, h2, h3, h4];
    let [ar, br, cr, dr, er] = [h0, h1, h2, h3, h4];
    for (let j = 0; j < 80; j++) {
      const round = Math.floor(j / 16);
      const t = add(rotl(add(al, rf[round](bl, cl, dl), X[RMD_R[j]], RMD_K[round]), RMD_S[j]), el);
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;
      const rround = 4 - round;
      const tp = add(rotl(add(ar, rf[rround](br, cr, dr), X[RMD_RP[j]], RMD_KP[round]), RMD_SP[j]), er);
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = tp;
    }
    const t2 = add(h1, cl, dr);
    h1 = add(h2, dl, er);
    h2 = add(h3, el, ar);
    h3 = add(h4, al, br);
    h4 = add(h0, bl, cr);
    h0 = t2;
  }
  return outLE([h0, h1, h2, h3, h4]);
}

// ------------------------------------------------------------------ SM3
const SM3_IV = [0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e];
const P0 = (x) => (x ^ rotl(x, 9) ^ rotl(x, 17)) >>> 0;
const P1 = (x) => (x ^ rotl(x, 15) ^ rotl(x, 23)) >>> 0;

export function sm3(msg) {
  let [A, B, C, D, E, F, G, H] = SM3_IV;
  const p = pad(msg), dv = new DataView(p.buffer);
  for (let off = 0; off < p.length; off += 64) {
    const W = new Array(68);
    for (let i = 0; i < 16; i++) W[i] = be32(dv, off + 4 * i);
    for (let j = 16; j < 68; j++) W[j] = P1((W[j - 16] ^ W[j - 9] ^ rotl(W[j - 3], 15)) >>> 0) ^ rotl(W[j - 13], 7) ^ W[j - 6];
    const Wp = [];
    for (let j = 0; j < 64; j++) Wp[j] = (W[j] ^ W[j + 4]) >>> 0;
    let [a, b, c, d, e, f, g, h] = [A, B, C, D, E, F, G, H];
    for (let j = 0; j < 64; j++) {
      const T = j < 16 ? 0x79cc4519 : 0x7a879d8a;
      const ss1 = rotl(add(rotl(a, 12), e, rotl(T, j % 32)), 7);
      const ss2 = (ss1 ^ rotl(a, 12)) >>> 0;
      const ff = j < 16 ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
      const gg = j < 16 ? (e ^ f ^ g) : ((e & f) | (~e & g));
      const tt1 = add(ff, d, ss2, Wp[j]);
      const tt2 = add(gg, h, ss1, W[j]);
      d = c; c = rotl(b, 9); b = a; a = tt1;
      h = g; g = rotl(f, 19); f = e; e = P0(tt2);
    }
    A ^= a; B ^= b; C ^= c; D ^= d; E ^= e; F ^= f; G ^= g; H ^= h;
  }
  return outBE([A, B, C, D, E, F, G, H].map(x => x >>> 0));
}
