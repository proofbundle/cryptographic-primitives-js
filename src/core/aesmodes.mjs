// SPDX-License-Identifier: AGPL-3.0-or-later
// AES modes beyond raw block encryption: GCM (SP 800-38D), CMAC (SP 800-38B),
// key wrap (RFC 3394). GHASH is carry-less multiplication in GF(2^128) -- a
// different ring from the integer arithmetic used elsewhere in this repo.
import { encryptBlock, ctr } from './aes.mjs';

const R = 0xe1000000000000000000000000000000n;
const MASK128 = (1n << 128n) - 1n;

const toBig = (b) => BigInt('0x' + (Buffer.from(b).toString('hex') || '0'));
function toBytes(x, n = 16) {
  const h = x.toString(16).padStart(2 * n, '0');
  const o = new Uint8Array(n);
  for (let i = 0; i < n; i++) o[i] = parseInt(h.substr(2 * i, 2), 16);
  return o;
}
const xor = (a, b) => a.map((v, i) => v ^ b[i]);

/** GF(2^128) multiplication as specified for GHASH (SP 800-38D §6.3). */
export function gfMul(x, y) {
  let z = 0n, v = y;
  for (let i = 0; i < 128; i++) {
    if ((x >> BigInt(127 - i)) & 1n) z ^= v;
    v = (v & 1n) ? ((v >> 1n) ^ R) : (v >> 1n);
  }
  return z & MASK128;
}

function ghash(h, aad, ct) {
  let y = 0n;
  const feed = (bytes) => {
    for (let i = 0; i < bytes.length; i += 16) {
      const block = new Uint8Array(16);
      block.set(bytes.subarray(i, Math.min(i + 16, bytes.length)));
      y = gfMul(y ^ toBig(block), h);
    }
  };
  feed(aad);
  feed(ct);
  const lens = new Uint8Array(16);
  const aBits = aad.length * 8, cBits = ct.length * 8;
  for (let i = 0; i < 8; i++) {
    lens[7 - i] = Number((BigInt(aBits) >> BigInt(8 * i)) & 0xffn);
    lens[15 - i] = Number((BigInt(cBits) >> BigInt(8 * i)) & 0xffn);
  }
  return toBytes(gfMul(y ^ toBig(lens), h));
}

function inc32(block) {
  const b = Uint8Array.from(block);
  let carry = 1;
  for (let i = 15; i >= 12 && carry; i--) { const v = b[i] + carry; b[i] = v & 0xff; carry = v >> 8; }
  return b;
}

/** AES-GCM authenticated encryption (SP 800-38D), 96-bit IV. */
export function gcmEncrypt(key, iv, plaintext, aad = new Uint8Array(0)) {
  if (iv.length !== 12) throw new Error('AES-GCM: this implementation requires a 96-bit IV');
  const h = toBig(encryptBlock(key, new Uint8Array(16)));
  const j0 = new Uint8Array(16); j0.set(iv); j0[15] = 1;
  const ct = new Uint8Array(plaintext.length);
  let counter = j0;
  for (let off = 0; off < plaintext.length; off += 16) {
    counter = inc32(counter);
    const ks = encryptBlock(key, counter);
    const n = Math.min(16, plaintext.length - off);
    for (let i = 0; i < n; i++) ct[off + i] = plaintext[off + i] ^ ks[i];
  }
  const s = ghash(h, aad, ct);
  const tag = xor(encryptBlock(key, j0), s);
  return { ct, tag };
}

const dbl = (b) => {
  let x = toBig(b);
  const msb = (x >> 127n) & 1n;
  x = ((x << 1n) & MASK128);
  if (msb) x ^= 0x87n;   // SP 800-38B Rb, not the GCM carry constant
  return toBytes(x);
};

/** AES-CMAC (SP 800-38B / RFC 4493). */
export function cmac(key, msg) {
  const l = encryptBlock(key, new Uint8Array(16));
  const k1 = dbl(l), k2 = dbl(k1);
  const n = Math.ceil(msg.length / 16) || 1;
  const last = msg.subarray((n - 1) * 16);
  let block;
  let state = new Uint8Array(16);
  for (let i = 0; i < n - 1; i++) {
    state = encryptBlock(key, xor(state, msg.subarray(i * 16, (i + 1) * 16)));
  }
  if (last.length === 16) block = xor(last, k1);
  else {
    const padded = new Uint8Array(16);
    padded.set(last); padded[last.length] = 0x80;
    block = xor(padded, k2);
  }
  return encryptBlock(key, xor(state, block));
}

/** AES Key Wrap (RFC 3394) with the default IV A6A6A6A6A6A6A6A6. */
export function keyWrap(kek, plaintext) {
  if (plaintext.length % 8 !== 0 || plaintext.length < 16) throw new Error('AES-KW: plaintext must be a multiple of 8 bytes, at least 16');
  const n = plaintext.length / 8;
  let a = Uint8Array.from([0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6]);
  const r = [];
  for (let i = 0; i < n; i++) r.push(Uint8Array.from(plaintext.subarray(i * 8, (i + 1) * 8)));
  for (let j = 0; j < 6; j++) {
    for (let i = 0; i < n; i++) {
      const b = encryptBlock(kek, Uint8Array.from([...a, ...r[i]]));
      a = Uint8Array.from(b.subarray(0, 8));
      const t = n * j + i + 1;
      const tv = toBig(a) ^ BigInt(t);
      a = toBytes(tv, 8);
      r[i] = Uint8Array.from(b.subarray(8, 16));
    }
  }
  const out = new Uint8Array(8 * (n + 1));
  out.set(a, 0);
  r.forEach((v, i) => out.set(v, 8 * (i + 1)));
  return out;
}

/** GMAC (SP 800-38D §7.1): GCM with an empty plaintext, so the tag covers AAD only. */
export function gmac(key, iv, aad) {
  return gcmEncrypt(key, iv, new Uint8Array(0), aad).tag;
}

/** CBC-MAC over complete blocks: CBC with a zero IV, last ciphertext block is the MAC.
 *  Fixed-length only -- for variable-length use CMAC, which is what CBC-MAC becomes
 *  when you fix its length-extension problem. */
export function cbcMac(key, msg) {
  if (msg.length === 0 || msg.length % 16 !== 0) throw new Error('CBC-MAC: message must be a non-empty multiple of the block size');
  let state = new Uint8Array(16);
  for (let i = 0; i < msg.length; i += 16) state = encryptBlock(key, xor(state, msg.subarray(i, i + 16)));
  return state;
}

// ------------------------------------------------------------------ modes
// All of these are defined only on complete blocks; padding is a policy, not a
// mode, so it is deliberately absent here.
const requireBlocks = (m, what) => {
  if (m.length === 0 || m.length % 16 !== 0) throw new Error(what + ': input must be a non-empty multiple of the block size');
};

/** ECB (SP 800-38A §6.1). Deterministic and structurally unsafe; kept for test-vector work. */
export function ecbEncrypt(key, msg) {
  requireBlocks(msg, 'ECB');
  const out = new Uint8Array(msg.length);
  for (let i = 0; i < msg.length; i += 16) out.set(encryptBlock(key, msg.subarray(i, i + 16)), i);
  return out;
}

/** CBC encryption (SP 800-38A §6.2). */
export function cbcEncrypt(key, iv, msg) {
  requireBlocks(msg, 'CBC');
  if (iv.length !== 16) throw new Error('CBC: IV must be 16 bytes');
  const out = new Uint8Array(msg.length);
  let prev = iv;
  for (let i = 0; i < msg.length; i += 16) {
    prev = encryptBlock(key, xor(prev, msg.subarray(i, i + 16)));
    out.set(prev, i);
  }
  return out;
}

/** CFB-128 (SP 800-38A §6.3). */
export function cfbEncrypt(key, iv, msg) {
  requireBlocks(msg, 'CFB');
  if (iv.length !== 16) throw new Error('CFB: IV must be 16 bytes');
  const out = new Uint8Array(msg.length);
  let prev = iv;
  for (let i = 0; i < msg.length; i += 16) {
    prev = xor(msg.subarray(i, i + 16), encryptBlock(key, prev));
    out.set(prev, i);
  }
  return out;
}

/** OFB (SP 800-38A §6.4). */
export function ofbEncrypt(key, iv, msg) {
  requireBlocks(msg, 'OFB');
  if (iv.length !== 16) throw new Error('OFB: IV must be 16 bytes');
  const out = new Uint8Array(msg.length);
  let prev = iv;
  for (let i = 0; i < msg.length; i += 16) {
    prev = encryptBlock(key, prev);
    out.set(xor(msg.subarray(i, i + 16), prev), i);
  }
  return out;
}

// GF(2^128) multiply by x (alpha) for XTS tweak advance: x128 + x7 + x2 + x + 1.
function xtsMulAlpha(t) {
  const b = Uint8Array.from(t);
  let carry = 0;
  for (let i = 0; i < 16; i++) {
    const nc = (b[i] >> 7) & 1;
    b[i] = ((b[i] << 1) | carry) & 0xff;
    carry = nc;
  }
  if (carry) b[0] ^= 0x87;
  return b;
}

/** XTS-AES (SP 800-38E). Key is key1||key2; the IV is the 128-bit tweak (sector number). */
export function xtsEncrypt(key, tweak, msg) {
  if (key.length !== 32 && key.length !== 64) throw new Error('XTS: key must be 32 or 64 bytes (two AES keys)');
  requireBlocks(msg, 'XTS');
  if (tweak.length !== 16) throw new Error('XTS: tweak must be 16 bytes');
  const k1 = key.subarray(0, key.length / 2), k2 = key.subarray(key.length / 2);
  let T = encryptBlock(k2, tweak);
  const out = new Uint8Array(msg.length);
  for (let i = 0; i < msg.length; i += 16) {
    out.set(xor(encryptBlock(k1, xor(msg.subarray(i, i + 16), T)), T), i);
    T = xtsMulAlpha(T);
  }
  return out;
}

/** CTR (SP 800-38A §6.5): 128-bit counter block, incremented as a big-endian integer. */
export function ctrMode(key, counterBlock, msg) {
  if (counterBlock.length !== 16) throw new Error('CTR: counter block must be 16 bytes');
  const out = new Uint8Array(msg.length);
  let ctr = BigInt(0x0);
  for (let i = 0; i < 16; i++) ctr = (ctr << 8n) | BigInt(counterBlock[i]);
  const base = ctr;
  for (let off = 0; off < msg.length; off += 16) {
    const blk = Uint8Array.from(toBytes(base + BigInt(off / 16), 16));
    const ks = encryptBlock(key, blk);
    const n = Math.min(16, msg.length - off);
    for (let i = 0; i < n; i++) out[off + i] = msg[off + i] ^ ks[i];
  }
  return out;
}
