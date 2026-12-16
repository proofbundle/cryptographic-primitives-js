// SPDX-License-Identifier: AGPL-3.0-or-later
// HKDF from scratch (RFC 5869), extract-then-expand over a scratch HMAC.
import { hmac } from './hmac.mjs';
import { concat } from './hmac.mjs';

export function hkdfExtract(hashFn, blockSize, hashLen, salt, ikm) {
  const s = salt && salt.length ? salt : new Uint8Array(hashLen);
  return hmac(hashFn, blockSize, s, ikm);
}

export function hkdfExpand(hashFn, blockSize, hashLen, prk, info, length) {
  if (length > 255 * hashLen) throw new Error('HKDF: requested length exceeds 255*HashLen');
  const out = new Uint8Array(length);
  let t = new Uint8Array(0), pos = 0, counter = 1;
  while (pos < length) {
    t = hmac(hashFn, blockSize, prk, concat(concat(t, info || new Uint8Array(0)), new Uint8Array([counter])));
    const take = Math.min(t.length, length - pos);
    out.set(t.subarray(0, take), pos);
    pos += take; counter++;
  }
  return out;
}

export function hkdf(hashFn, blockSize, hashLen, ikm, salt, info, length) {
  return hkdfExpand(hashFn, blockSize, hashLen, hkdfExtract(hashFn, blockSize, hashLen, salt, ikm), info, length);
}
