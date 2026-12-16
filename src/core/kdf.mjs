// SPDX-License-Identifier: AGPL-3.0-or-later
// PBKDF2 (RFC 8018) and scrypt (RFC 7914) from scratch.
import { sha256 } from './sha2.mjs';
import { hmac } from './hmac.mjs';
import { hkdfExpand } from './hkdf.mjs';

const hmac256 = (k, m) => hmac(sha256, 64, k, m);

export function pbkdf2(password, salt, iterations, dkLen, prf = hmac256) {
  if (iterations < 1) throw new Error('PBKDF2: iterations must be >= 1');
  const hLen = 32;
  const blocks = Math.ceil(dkLen / hLen);
  const out = new Uint8Array(blocks * hLen);
  for (let i = 1; i <= blocks; i++) {
    const idx = new Uint8Array([(i >>> 24) & 0xff, (i >>> 16) & 0xff, (i >>> 8) & 0xff, i & 0xff]);
    const u0 = new Uint8Array([...salt, ...idx]);
    let u = prf(password, u0);
    const t = Uint8Array.from(u);
    for (let j = 1; j < iterations; j++) {
      u = prf(password, u);
      for (let k = 0; k < hLen; k++) t[k] ^= u[k];
    }
    out.set(t, (i - 1) * hLen);
  }
  return out.subarray(0, dkLen);
}

// Salsa20/8 core (RFC 7914 §3), 64-byte block, no key schedule.
function salsa20_8(B) {
  const x = new Uint32Array(16), z = new Uint32Array(16);
  for (let i = 0; i < 16; i++) z[i] = x[i] = B[i * 4] | (B[i * 4 + 1] << 8) | (B[i * 4 + 2] << 16) | (B[i * 4 + 3] << 24);
  const R = (a, n) => (a << n) | (a >>> (32 - n));
  const qr = (a, b, c, d) => {
    x[b] ^= R((x[a] + x[d]) | 0, 7); x[c] ^= R((x[b] + x[a]) | 0, 9);
    x[d] ^= R((x[c] + x[b]) | 0, 13); x[a] ^= R((x[d] + x[c]) | 0, 18);
  };
  for (let i = 0; i < 8; i += 2) {
    qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11);
    qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const v = (x[i] + z[i]) | 0;
    out[i * 4] = v & 0xff; out[i * 4 + 1] = (v >>> 8) & 0xff; out[i * 4 + 2] = (v >>> 16) & 0xff; out[i * 4 + 3] = (v >>> 24) & 0xff;
  }
  return out;
}

function blockMix(B, r) {
  const X = Uint8Array.from(B.subarray((2 * r - 1) * 64, 2 * r * 64));
  const Y = new Uint8Array(B.length);
  for (let i = 0; i < 2 * r; i++) {
    for (let k = 0; k < 64; k++) X[k] ^= B[i * 64 + k];
    const s = salsa20_8(X);
    X.set(s);
    const dst = i % 2 === 0 ? (i / 2) : (r + (i - 1) / 2);
    Y.set(X, dst * 64);
  }
  return Y;
}

export function scrypt(password, salt, N, r, p, dkLen) {
  if (N < 2 || (N & (N - 1)) !== 0) throw new Error('scrypt: N must be a power of 2 greater than 1');
  const B = pbkdf2(password, salt, 1, p * 128 * r);
  for (let i = 0; i < p; i++) {
    const chunk = Uint8Array.from(B.subarray(i * 128 * r, (i + 1) * 128 * r));
    const V = [];
    let X = chunk;
    for (let j = 0; j < N; j++) { V.push(Uint8Array.from(X)); X = blockMix(X, r); }
    for (let j = 0; j < N; j++) {
      const last = X.subarray((2 * r - 1) * 64);
      let jIdx = 0n;
      for (let k = 0; k < 4; k++) jIdx |= BigInt(last[k]) << BigInt(8 * k);
      const idx = Number(jIdx % BigInt(N));
      for (let k = 0; k < X.length; k++) X[k] ^= V[idx][k];
      X = blockMix(X, r);
    }
    B.set(X, i * 128 * r);
  }
  return pbkdf2(password, B, 1, dkLen);
}

/** ANSI X9.63 KDF (SEC 1 §3.6.1): Hash(Z || Counter_be32 || SharedInfo), counter from 1. */
export function x963Kdf(sharedSecret, sharedInfo, length) {
  const out = new Uint8Array(length);
  let off = 0, counter = 1;
  while (off < length) {
    const c = new Uint8Array([(counter >>> 24) & 0xff, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff]);
    const block = new Uint8Array([...sharedSecret, ...c, ...sharedInfo]);
    const h = sha256(block);
    out.set(h.subarray(0, Math.min(32, length - off)), off);
    off += 32; counter++;
  }
  return out;
}

/** TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1). */
export function hkdfExpandLabel(prk, label, context, length) {
  const full = new Uint8Array([...Buffer.from('tls13 ' + label, 'utf8')]);
  const struct = new Uint8Array(2 + 1 + full.length + 1 + context.length);
  struct[0] = (length >>> 8) & 0xff; struct[1] = length & 0xff;
  struct[2] = full.length; struct.set(full, 3);
  struct[3 + full.length] = context.length; struct.set(context, 4 + full.length);
  return hkdfExpand(sha256, 64, 32, prk, struct, length);
}
