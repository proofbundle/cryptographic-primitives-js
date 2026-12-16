// SPDX-License-Identifier: AGPL-3.0-or-later
// BLAKE3 from scratch (spec 2021-06-03), unkeyed, 32-byte default output.
// Chunk = 1024 bytes; the tree splits at the largest power of two below the
// chunk count, and the ROOT flag is applied inside the final compression.
const IV = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
const CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8, KEYED_HASH = 16;
let BASE = IV, EXTRA = 0;   // set by blake3() for the keyed variant
const rotr = (x,n) => ((x >>> n) | (x << (32-n))) >>> 0;

function g(v, a, b, c, d, x, y) {
  v[a] = (v[a] + v[b] + x) >>> 0; v[d] = rotr(v[d] ^ v[a], 16);
  v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr(v[b] ^ v[c], 12);
  v[a] = (v[a] + v[b] + y) >>> 0; v[d] = rotr(v[d] ^ v[a], 8);
  v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr(v[b] ^ v[c], 7);
}

function compress(cv, block, counter, blockLen, flags) {
  const v = new Array(16);
  for (let i = 0; i < 8; i++) v[i] = cv[i];
  v[8] = IV[0]; v[9] = IV[1]; v[10] = IV[2]; v[11] = IV[3];
  v[12] = counter >>> 0; v[13] = Math.floor(counter / 4294967296) >>> 0;
  v[14] = blockLen >>> 0; v[15] = flags >>> 0;
  let m = block.slice();
  for (let r = 0; r < 7; r++) {
    g(v,0,4,8,12, m[0], m[1]);  g(v,1,5,9,13, m[2], m[3]);
    g(v,2,6,10,14, m[4], m[5]); g(v,3,7,11,15, m[6], m[7]);
    g(v,0,5,10,15, m[8], m[9]); g(v,1,6,11,12, m[10], m[11]);
    g(v,2,7,8,13, m[12], m[13]); g(v,3,4,9,14, m[14], m[15]);
    printf:{
      const next = new Array(16);
      for (let i = 0; i < 16; i++) next[i] = m[PERM[i]];
      m = next;
    }
  }
  const out = new Array(16);
  for (let i = 0; i < 8; i++) { out[i] = (v[i] ^ v[i+8]) >>> 0; out[i+8] = (v[i+8] ^ cv[i]) >>> 0; }
  return out;
}

function wordsLE(bytes) {
  const w = new Array(16).fill(0);
  for (let i = 0; i < 16; i++) {
    const b0 = bytes[4*i] ?? 0, b1 = bytes[4*i+1] ?? 0, b2 = bytes[4*i+2] ?? 0, b3 = bytes[4*i+3] ?? 0;
    w[i] = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
  }
  return w;
}

/** Compress a chunk; returns 16 words when root, else the first 8 as CV. */
function chunkOutput(chunk, chunkIndex, isRoot) {
  const blocks = Math.max(1, Math.ceil(chunk.length / 64));
  let cv = BASE.slice();
  for (let i = 0; i < blocks; i++) {
    const off = i * 64;
    const slice = chunk.subarray(off, Math.min(off + 64, chunk.length));
    let flags = EXTRA;
    if (i === 0) flags |= CHUNK_START;
    const last = i === blocks - 1;
    if (last) flags |= CHUNK_END;
    if (last && isRoot) flags |= ROOT;
    const out = compress(cv, wordsLE(slice), (last && isRoot) ? 0 : chunkIndex, slice.length, flags);
    if (last && isRoot) return out;
    cv = out.slice(0, 8);
  }
  return cv;
}

function parentOutput(left, right, isRoot) {
  const block = new Array(16);
  for (let i = 0; i < 8; i++) { block[i] = left[i]; block[i+8] = right[i]; }
  const out = compress(BASE.slice(), block, 0, 64, PARENT | (isRoot ? ROOT : 0) | EXTRA);
  return isRoot ? out : out.slice(0, 8);
}

function subtree(chunks, start, end, isRoot) {
  const n = end - start;
  if (n === 1) return chunkOutput(chunks[start], start, isRoot);
  let split = 1;
  while (split * 2 < n) split *= 2;      // largest power of two strictly below n
  const left = subtree(chunks, start, start + split, false);
  const right = subtree(chunks, start + split, end, false);
  return parentOutput(left.slice(0, 8), right.slice(0, 8), isRoot);
}

export function blake3(bytes, outLen = 32, key = null) {
  if (key) { BASE = wordsLE(key).slice(0, 8); EXTRA = KEYED_HASH; } else { BASE = IV; EXTRA = 0; }
  const chunks = [];
  for (let i = 0; i < Math.max(1, Math.ceil(bytes.length / 1024)); i++) {
    chunks.push(bytes.subarray(i * 1024, Math.min((i + 1) * 1024, bytes.length)));
  }
  const outWords = subtree(chunks, 0, chunks.length, true);
  const full = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    full[4*i] = outWords[i] & 0xff; full[4*i+1] = (outWords[i] >>> 8) & 0xff;
    full[4*i+2] = (outWords[i] >>> 16) & 0xff; full[4*i+3] = (outWords[i] >>> 24) & 0xff;
  }
  return full.subarray(0, outLen);
}

/** Return the root node's inputs so the output stream can be extended.
 *  A root chunk needs the CV before its last block; a root parent needs the two
 *  child CVs. Block i of the XOF output is compress(cv, block, i, blockLen, flags|ROOT).
 */
function rootNode(chunks) {
  if (chunks.length === 1) {
    const chunk = chunks[0];
    const blocks = Math.max(1, Math.ceil(chunk.length / 64));
    let cv = BASE.slice();
    for (let i = 0; i < blocks - 1; i++) {
      const slice = chunk.subarray(i * 64, (i + 1) * 64);
      const flags = EXTRA | (i === 0 ? CHUNK_START : 0);
      cv = compress(cv, wordsLE(slice), 0, 64, flags).slice(0, 8);
    }
    const off = (blocks - 1) * 64;
    const last = chunk.subarray(off, Math.min(off + 64, chunk.length));
    const flags = EXTRA | CHUNK_END | (blocks === 1 ? CHUNK_START : 0);
    return { cv, block: wordsLE(last), blockLen: last.length, flags };
  }
  let split = 1;
  while (split * 2 < chunks.length) split *= 2;
  const left = subtree(chunks, 0, split, false).slice(0, 8);
  const right = subtree(chunks, split, chunks.length, false).slice(0, 8);
  const block = new Array(16);
  for (let i = 0; i < 8; i++) { block[i] = left[i]; block[i + 8] = right[i]; }
  return { cv: BASE.slice(), block, blockLen: 64, flags: EXTRA | PARENT };
}

/** BLAKE3 in extendable-output mode, any length, unkeyed or keyed. */
export function blake3Xof(bytes, outLen, key = null) {
  if (key) { BASE = wordsLE(key).slice(0, 8); EXTRA = KEYED_HASH; } else { BASE = IV; EXTRA = 0; }
  const chunks = [];
  for (let i = 0; i < Math.max(1, Math.ceil(bytes.length / 1024)); i++) {
    chunks.push(bytes.subarray(i * 1024, Math.min((i + 1) * 1024, bytes.length)));
  }
  const { cv, block, blockLen, flags } = rootNode(chunks);
  const out = new Uint8Array(outLen);
  for (let i = 0; i * 64 < outLen; i++) {
    const words = compress(cv, block, i, blockLen, flags | ROOT);
    for (let w = 0; w < 16 && i * 64 + w * 4 < outLen; w++) {
      for (let b = 0; b < 4 && i * 64 + w * 4 + b < outLen; b++) {
        out[i * 64 + w * 4 + b] = (words[w] >>> (8 * b)) & 0xff;
      }
    }
  }
  return out;
}
