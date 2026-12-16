// SPDX-License-Identifier: AGPL-3.0-or-later
// HMAC from scratch (RFC 2104 / FIPS 198-1), parameterised by a scratch hash.

export function hmac(hashFn, blockSize, key, msg) {
  let k = key;
  if (k.length > blockSize) k = hashFn(k);
  const padded = new Uint8Array(blockSize);
  padded.set(k);
  const ipad = new Uint8Array(blockSize), opad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    ipad[i] = padded[i] ^ 0x36;
    opad[i] = padded[i] ^ 0x5c;
  }
  const inner = hashFn(concat(ipad, msg));
  return hashFn(concat(opad, inner));
}

export function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0); out.set(b, a.length);
  return out;
}
