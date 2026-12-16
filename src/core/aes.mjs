// SPDX-License-Identifier: AGPL-3.0-or-later
// AES from scratch (FIPS 197): key expansion, block encrypt/decrypt, CTR mode.
// The S-box is computed from the GF(2^8) inverse plus the affine transform
// rather than copied from a table, so it can be checked against FIPS 197 §5.

function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

const SBOX = new Uint8Array(256), RSBOX = new Uint8Array(256);
(() => {
  for (let x = 0; x < 256; x++) {
    let inv = 0;
    if (x) for (let y = 0; y < 256; y++) if (gmul(x, y) === 1) { inv = y; break; }
    let s = inv;
    for (let i = 0; i < 4; i++) { inv = ((inv << 1) | (inv >> 7)) & 0xff; s ^= inv; }
    s ^= 0x63;
    SBOX[x] = s; RSBOX[s] = x;
  }
})();

function expandKey(key) {
  const Nk = key.length / 4, Nr = Nk + 6;
  const w = new Uint8Array(16 * (Nr + 1));
  w.set(key);
  let rcon = 1;
  for (let i = Nk; i < 4 * (Nr + 1); i++) {
    let t0 = w[4 * (i - 1)], t1 = w[4 * (i - 1) + 1], t2 = w[4 * (i - 1) + 2], t3 = w[4 * (i - 1) + 3];
    if (i % Nk === 0) {
      [t0, t1, t2, t3] = [SBOX[t1] ^ rcon, SBOX[t2], SBOX[t3], SBOX[t0]];
      rcon = gmul(rcon, 2);
    } else if (Nk > 6 && i % Nk === 4) {
      t0 = SBOX[t0]; t1 = SBOX[t1]; t2 = SBOX[t2]; t3 = SBOX[t3];
    }
    w[4 * i] = w[4 * (i - Nk)] ^ t0;
    w[4 * i + 1] = w[4 * (i - Nk) + 1] ^ t1;
    w[4 * i + 2] = w[4 * (i - Nk) + 2] ^ t2;
    w[4 * i + 3] = w[4 * (i - Nk) + 3] ^ t3;
  }
  return { w, Nr };
}

function addRoundKey(s, w, round) { for (let i = 0; i < 16; i++) s[i] ^= w[16 * round + i]; }
function subBytes(s, box) { for (let i = 0; i < 16; i++) s[i] = box[s[i]]; }
function shiftRows(s) {
  // Every output column is written, including column 0: it receives bytes from
  // columns 1, 2 and 3. Starting the loop at c=1 leaves column 0 stale.
  const t = s.slice();
  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) s[4 * c + r] = t[4 * ((c + r) % 4) + r];
}
function invShiftRows(s) {
  const t = s.slice();
  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) s[4 * ((c + r) % 4) + r] = t[4 * c + r];
}
function mixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const a = s.slice(4 * c, 4 * c + 4);
    s[4 * c]     = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3];
    s[4 * c + 1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3];
    s[4 * c + 2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3);
    s[4 * c + 3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2);
  }
}
function invMixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const a = s.slice(4 * c, 4 * c + 4);
    s[4 * c]     = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
    s[4 * c + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
    s[4 * c + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
    s[4 * c + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
  }
}

export function encryptBlock(key, block) {
  const { w, Nr } = expandKey(key);
  const s = Uint8Array.from(block);
  addRoundKey(s, w, 0);
  for (let r = 1; r < Nr; r++) { subBytes(s, SBOX); shiftRows(s); mixColumns(s); addRoundKey(s, w, r); }
  subBytes(s, SBOX); shiftRows(s); addRoundKey(s, w, Nr);
  return s;
}

export function decryptBlock(key, block) {
  const { w, Nr } = expandKey(key);
  const s = Uint8Array.from(block);
  addRoundKey(s, w, Nr);
  for (let r = Nr - 1; r > 0; r--) { invShiftRows(s); subBytes(s, RSBOX); addRoundKey(s, w, r); invMixColumns(s); }
  invShiftRows(s); subBytes(s, RSBOX); addRoundKey(s, w, 0);
  return s;
}

/** CTR mode, FIPS SP 800-38A §6.5: 16-byte counter block, incremented per block. */
export function ctr(key, counterBlock, data) {
  const out = new Uint8Array(data.length);
  const ctr = Uint8Array.from(counterBlock);
  for (let off = 0; off < data.length; off += 16) {
    const ks = encryptBlock(key, ctr);
    for (let i = 0; i < 16 && off + i < data.length; i++) out[off + i] = data[off + i] ^ ks[i];
    for (let i = 15; i >= 0; i--) { ctr[i] = (ctr[i] + 1) & 0xff; if (ctr[i]) break; }
  }
  return out;
}
