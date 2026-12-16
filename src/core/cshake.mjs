// SPDX-License-Identifier: AGPL-3.0-or-later
// cSHAKE, TupleHash and ParallelHash (NIST SP 800-185), over the Keccak sponge.
import { sponge } from './keccak.mjs';

/** left_encode(x): big-endian with a leading byte count. */
export function leftEncode(x) {
  if (x === 0n) return new Uint8Array([1, 0]);
  const bytes = [];
  let v = x;
  while (v > 0n) { bytes.unshift(Number(v & 0xffn)); v >>= 8n; }
  return new Uint8Array([bytes.length, ...bytes]);
}

/** right_encode(x): big-endian with a trailing byte count. */
export function rightEncode(x) {
  if (x === 0n) return new Uint8Array([0, 1]);
  const bytes = [];
  let v = x;
  while (v > 0n) { bytes.unshift(Number(v & 0xffn)); v >>= 8n; }
  return new Uint8Array([...bytes, bytes.length]);
}

const encodeString = (s) => {
  const b = typeof s === 'string' ? new TextEncoder().encode(s) : Uint8Array.from(s);
  return new Uint8Array([...leftEncode(BigInt(b.length * 8)), ...b]);
};

function bytepad(input, w) {
  const out = [new Uint8Array([...leftEncode(BigInt(w)), ...input])];
  const total = out[0].length;
  const pad = (w - (total % w)) % w;
  out.push(new Uint8Array(pad));
  const len = out.reduce((a, x) => a + x.length, 0);
  const res = new Uint8Array(len);
  let off = 0;
  for (const x of out) { res.set(x, off); off += x.length; }
  return res;
}

function cat(...parts) {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/** cSHAKE128 (SP 800-185 §3.3). Empty N and S reduce to SHAKE128. */
export function cshake128(data, outLen, N = '', S = '') {
  if (N === '' && S === '') return sponge(data, 168, 0x1f, outLen);
  const prefix = bytepad(cat(encodeString(N), encodeString(S)), 168);
  return sponge(cat(prefix, data), 168, 0x04, outLen);
}

/** cSHAKE256 (SP 800-185 §3.3). */
export function cshake256(data, outLen, N = '', S = '') {
  if (N === '' && S === '') return sponge(data, 136, 0x1f, outLen);
  const prefix = bytepad(cat(encodeString(N), encodeString(S)), 136);
  return sponge(cat(prefix, data), 136, 0x04, outLen);
}

/** TupleHash256 (SP 800-185 §4.2): unambiguous over a sequence of byte strings. */
export function tuplehash256(tuples, outLen, S = '') {
  // SP 800-185 §4.2, confirmed against NIST sample #5: the output length goes in as
  // right_encode at the END, and S reaches the body through cSHAKE's own prefix.
  const body = cat(...tuples.map((t) => encodeString(t)), rightEncode(BigInt(outLen * 8)));
  return cshake256(body, outLen, 'TupleHash', S);
}

/** ParallelHash256 (SP 800-185 §5.2). Each block is hashed with its own cSHAKE,
 *  then the outer cSHAKE commits to the sequence. */
export function parallelhash256(data, outLen, blockBytes = 8192, S = '') {
  if (blockBytes < 1) throw new Error('ParallelHash: block size must be >= 1');
  const blocks = [];
  for (let i = 0; i < data.length; i += blockBytes) blocks.push(data.subarray(i, Math.min(i + blockBytes, data.length)));
  const inner = blocks.length
    ? cat(...blocks.map((b) => cshake256(b, 32, 'ParallelHash', S)))
    : new Uint8Array(0);
  const body = cat(leftEncode(BigInt(blockBytes)), rightEncode(BigInt(outLen * 8)), inner, rightEncode(BigInt(outLen * 8)));
  return cshake256(body, outLen, 'ParallelHash', S);
}
