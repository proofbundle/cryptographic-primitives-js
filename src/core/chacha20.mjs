// SPDX-License-Identifier: AGPL-3.0-or-later
// ChaCha20 from scratch (RFC 8439 §2.3-2.4), 32-bit words, 20 rounds.
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;  // RFC 8439 rotates LEFT
const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function qr(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 7);
}

function le32(b, o) { return ((b[o] ?? 0) | ((b[o+1] ?? 0) << 8) | ((b[o+2] ?? 0) << 16) | ((b[o+3] ?? 0) << 24)) >>> 0; }

/** One 64-byte keystream block. */
export function block(key, counter, nonce) {
  const s = new Array(16);
  s[0] = SIGMA[0]; s[1] = SIGMA[1]; s[2] = SIGMA[2]; s[3] = SIGMA[3];
  for (let i = 0; i < 8; i++) s[4 + i] = le32(key, 4 * i);
  s[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) s[13 + i] = le32(nonce, 4 * i);
  let x = s.slice();
  for (let i = 0; i < 10; i++) {
    qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
    qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const v = (x[i] + s[i]) >>> 0;
    out[4*i] = v & 0xff; out[4*i+1] = (v >>> 8) & 0xff; out[4*i+2] = (v >>> 16) & 0xff; out[4*i+3] = (v >>> 24) & 0xff;
  }
  return out;
}

export function chacha20(key, nonce, counter, data) {
  const out = new Uint8Array(data.length);
  let c = counter >>> 0;
  for (let off = 0; off < data.length; off += 64) {
    const ks = block(key, c++, nonce);
    for (let i = 0; i < 64 && off + i < data.length; i++) out[off + i] = data[off + i] ^ ks[i];
  }
  return out;
}

/** HChaCha20 (draft-irtf-cfrg-xchacha §2.2): 16-byte nonce in, 32-byte subkey out.
 *  Same rounds as ChaCha20 but no counter and no final feed-forward. */
export function hchacha20(key, nonce16) {
  if (key.length !== 32) throw new Error('HChaCha20: key must be 32 bytes');
  if (nonce16.length !== 16) throw new Error('HChaCha20: nonce must be 16 bytes');
  const x = new Array(16);
  x[0] = SIGMA[0]; x[1] = SIGMA[1]; x[2] = SIGMA[2]; x[3] = SIGMA[3];
  for (let i = 0; i < 8; i++) x[4 + i] = le32(key, 4 * i);
  for (let i = 0; i < 4; i++) x[12 + i] = le32(nonce16, 4 * i);
  for (let i = 0; i < 10; i++) {
    qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
    qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    for (let b = 0; b < 4; b++) out[i * 4 + b] = (x[i] >>> (8 * b)) & 0xff;
    for (let b = 0; b < 4; b++) out[16 + i * 4 + b] = (x[12 + i] >>> (8 * b)) & 0xff;
  }
  return out;
}

/** XChaCha20 stream cipher: 24-byte nonce, subkey from the first 16 bytes. */
export function xchacha20(key, nonce24, counter, data) {
  if (nonce24.length !== 24) throw new Error('XChaCha20: nonce must be 24 bytes');
  const sub = hchacha20(key, nonce24.subarray(0, 16));
  // The inner ChaCha20 nonce is 0x00000000 || n[16:24] -- the zeros go FIRST.
  // Appending them instead shifts the nonce and silently produces wrong keystream.
  const n12 = new Uint8Array(12);
  n12.set(nonce24.subarray(16, 24), 4);
  return chacha20(sub, n12, counter, data);
}
