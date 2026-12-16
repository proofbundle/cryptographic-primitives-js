// SPDX-License-Identifier: AGPL-3.0-or-later
// BLAKE2b and BLAKE2s from scratch (RFC 7693). Unkeyed, 64/32-byte output.
const M64 = 0xffffffffffffffffn;
const IV64 = ['6a09e667f3bcc908','bb67ae8584caa73b','3c6ef372fe94f82b','a54ff53a5f1d36f1',
  '510e527fade682d1','9b05688c2b3e6c1f','1f83d9abfb41bd6b','5be0cd19137e2179'].map(x => BigInt('0x'+x));
const IV32 = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const SIGMA = [[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]];
const rotr64 = (x,n) => ((x >> n) | (x << (64n-n))) & M64;
const rotr32 = (x,n) => ((x >>> n) | (x << (32-n))) >>> 0;

export function blake2b(bytes, outLen = 64) {
  const h = IV64.slice();
  h[0] ^= 0x01010000n ^ BigInt(outLen);
  const blocks = Math.max(1, Math.ceil(bytes.length / 128));
  const m = new Array(16).fill(0n);
  const v = new Array(16).fill(0n);
  for (let bi = 0; bi < blocks; bi++) {
    const off = bi * 128;
    const chunk = bytes.subarray(off, Math.min(off + 128, bytes.length));
    for (let i = 0; i < 16; i++) {
      let x = 0n;
      for (let k = 7; k >= 0; k--) { const b = chunk[8*i+k]; x = (x << 8n) | BigInt(b ?? 0); }
      m[i] = x;
    }
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i+8] = IV64[i]; }
    v[12] ^= BigInt(off + chunk.length) & M64;
    v[13] ^= 0n;
    if (bi === blocks - 1) v[14] = v[14] ^ M64;   // final-block flag, RFC 7693 sign of last block
    const G = (a,b,c,d,x,y) => {
      v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr64(v[d] ^ v[a], 32n);
      v[c] = (v[c] + v[d]) & M64;     v[b] = rotr64(v[b] ^ v[c], 24n);
      v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr64(v[d] ^ v[a], 16n);
      v[c] = (v[c] + v[d]) & M64;     v[b] = rotr64(v[b] ^ v[c], 63n);
    };
    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10];
      G(0,4,8,12,m[s[0]],m[s[1]]);   G(1,5,9,13,m[s[2]],m[s[3]]);
      G(2,6,10,14,m[s[4]],m[s[5]]);  G(3,7,11,15,m[s[6]],m[s[7]]);
      G(0,5,10,15,m[s[8]],m[s[9]]);  G(1,6,11,12,m[s[10]],m[s[11]]);
      G(2,7,8,13,m[s[12]],m[s[13]]); G(3,4,9,14,m[s[14]],m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] = (h[i] ^ v[i] ^ v[i+8]) & M64;
  }
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    out[i] = Number((h[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn);
  }
  return out;
}

export function blake2s(bytes, outLen = 32) {
  const h = IV32.slice();
  h[0] ^= 0x01010000 ^ outLen;
  const blocks = Math.max(1, Math.ceil(bytes.length / 64));
  const m = new Array(16).fill(0);
  const v = new Array(16).fill(0);
  for (let bi = 0; bi < blocks; bi++) {
    const off = bi * 64;
    const chunk = bytes.subarray(off, Math.min(off + 64, bytes.length));
    for (let i = 0; i < 16; i++) {
      const a = chunk[4*i], b = chunk[4*i+1], c2 = chunk[4*i+2], d2 = chunk[4*i+3];
      m[i] = ((a ?? 0) | ((b ?? 0) << 8) | ((c2 ?? 0) << 16) | ((d2 ?? 0) << 24)) >>> 0;
    }
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i+8] = IV32[i]; }
    v[12] ^= (off + chunk.length) >>> 0;
    v[13] ^= 0;
    if (bi === blocks - 1) v[14] = (v[14] ^ 0xffffffff) >>> 0;
    const G = (a,b,c,d,x,y) => {
      v[a] = (v[a] + v[b] + x) >>> 0; v[d] = rotr32(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr32(v[b] ^ v[c], 12);
      v[a] = (v[a] + v[b] + y) >>> 0; v[d] = rotr32(v[d] ^ v[a], 8);
      v[c] = (v[c] + v[d]) >>> 0;     v[b] = rotr32(v[b] ^ v[c], 7);
    };
    for (let r = 0; r < 10; r++) {
      const s = SIGMA[r];
      G(0,4,8,12,m[s[0]],m[s[1]]);   G(1,5,9,13,m[s[2]],m[s[3]]);
      G(2,6,10,14,m[s[4]],m[s[5]]);  G(3,7,11,15,m[s[6]],m[s[7]]);
      G(0,5,10,15,m[s[8]],m[s[9]]);  G(1,6,11,12,m[s[10]],m[s[11]]);
      G(2,7,8,13,m[s[12]],m[s[13]]); G(3,4,9,14,m[s[14]],m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] = (h[i] ^ v[i] ^ v[i+8]) >>> 0;
  }
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) out[i] = (h[i >> 2] >>> (8 * (i & 3))) & 0xff;
  return out;
}
