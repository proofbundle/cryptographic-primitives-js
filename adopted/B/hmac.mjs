// From-scratch HMAC (FIPS 198-1) and HKDF (RFC 5869) over the local SHA-2.
// Pure JS, no external crypto library, no WebCrypto, no node:crypto -- the only
// dependency is sha256.mjs / sha512.mjs in this directory, so the MAC layer
// stays inside the from-scratch graph.
//
// Spec: FIPS 198-1 (HMAC), RFC 2104 (construction), RFC 5869 (HKDF).
//
// HMAC is the primitive both the crypto core and any signer need, and its two
// classic bugs are (a) failing to hash keys longer than the block size and
// (b) confusing the block size with the digest size. The conformance corpus
// covers both: RFC 4231 cases 1-7 include a 131-byte key against a 64-byte block,
// and the DERIVED keylen pins walk 0,1,31,32,33,63,64,65,127,128,129.

import { sha256 } from './sha256.mjs';
import { sha512 } from './sha512.mjs';

const BLOCK = { sha256: 64, sha512: 128 };
const DIGEST = { sha256: 32, sha512: 64 };
const FN = { sha256, sha512 };

const toBytes = (x) => (typeof x === 'string' ? new TextEncoder().encode(x) : x);

function xorPad(key, pad) {
  const out = new Uint8Array(key.length);
  for (let i = 0; i < key.length; i++) out[i] = key[i] ^ pad;
  return out;
}

function concat(...arrs) {
  let n = 0;
  for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

// ipad/opad and the message must hold together as one buffer for a single-pass
// hash, which is why the pads are prepended rather than streamed.
export function hmac(hashName, key, message) {
  const fn = FN[hashName];
  const block = BLOCK[hashName];
  if (!fn) throw new Error(`hmac: unsupported hash "${hashName}"`);
  let k = toBytes(key);
  if (k.length > block) k = fn(k);          // (a) over-long keys are hashed
  const padded = new Uint8Array(block);     // (b) zero-pad to the BLOCK size
  padded.set(k);
  const inner = fn(concat(xorPad(padded, 0x36), toBytes(message)));
  return fn(concat(xorPad(padded, 0x5c), inner));
}

export const hmacSha256 = (key, message) => hmac('sha256', key, message);
export const hmacSha512 = (key, message) => hmac('sha512', key, message);

// RFC 5869: salt defaults to HashLen zero bytes, and the label (info) is bound
// into every block so two uses of the same PRK cannot collide.
export function hkdfExtract(hashName, salt, ikm) {
  const s = salt && salt.length ? toBytes(salt) : new Uint8Array(DIGEST[hashName]);
  return hmac(hashName, s, toBytes(ikm));
}

export function hkdfExpand(hashName, prk, info, length) {
  const hLen = DIGEST[hashName];
  if (length > 255 * hLen) {
    throw new Error(`hkdf: requested ${length} bytes, limit is 255*${hLen} = ${255 * hLen}`);
  }
  const label = info ? toBytes(info) : new Uint8Array(0);
  const blocks = Math.ceil(length / hLen);
  const out = new Uint8Array(blocks * hLen);
  let prev = new Uint8Array(0);
  for (let i = 0; i < blocks; i++) {
    prev = hmac(hashName, prk, concat(prev, label, Uint8Array.of(i + 1)));
    out.set(prev, i * hLen);
  }
  return out.slice(0, length);
}

export function hkdf(hashName, ikm, salt, info, length) {
  const prk = hkdfExtract(hashName, salt, ikm);
  return { prk, okm: hkdfExpand(hashName, prk, info, length) };
}

export const hkdfSha256 = (ikm, salt, info, length) => hkdf('sha256', ikm, salt, info, length);
export const hkdfSha512 = (ikm, salt, info, length) => hkdf('sha512', ikm, salt, info, length);

// Comparison for MAC/tag checks. Length is not secret; content is. The early
// length return is deliberate and documented rather than accidental.
export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
