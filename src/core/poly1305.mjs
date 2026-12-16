// SPDX-License-Identifier: AGPL-3.0-or-later
// Poly1305 from scratch (RFC 8439 §2.5), BigInt arithmetic modulo 2^130-5.
const P = (1n << 130n) - 5n;

const le = (b) => { let x = 0n; for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]); return x; };

function leBytes(x, n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}

export function poly1305(key, msg) {
  if (key.length !== 32) throw new Error('poly1305: key must be 32 bytes');
  const r = le(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = le(key.subarray(16, 32));
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = msg.subarray(i, Math.min(i + 16, msg.length));
    const n = le(chunk) + (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % P;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  return leBytes(acc, 16);
}
