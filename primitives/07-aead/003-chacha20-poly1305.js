// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    8
//   text lines  259-259 of catalog/tor-doc.txt
//   section     'Authenticated encryption (AEAD)'
//   family      'RFC 8439'
//   bits        ''
//   catalog status 'Current'
//
import { chacha20, block } from '../../src/core/chacha20.mjs';
import { poly1305 } from '../../src/core/poly1305.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'ChaCha20-Poly1305',
  slug: 'chacha20-poly1305',
  category: 'aead',
  ordinal: '07.003',
  section: 'Authenticated encryption (AEAD)',
  family: 'RFC 8439',
  outputBits: '',
  catalogStatus: 'Current',
  catalogPage: 8,
  sourceLines: [259, 259],
  catalogPdfSha256: 'ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff',
  catalog: '2026-11-09 Cryptographic Primitives Catalog',
};

/**
 * Externally referenced ground truth: the standard that defines this entry and
 * the vectors an implementation must reproduce. Vectors live in
 * repo/vectors/<category>/<slug>.vectors.json and are classified
 * ground-truth / adversarial / hostile. Implementation alone is not evidence.
 */
export const GROUND_TRUTH = {
  standard: 'RFC 8439',
  vectorsFile: 'repo/vectors/aead/chacha20-poly1305.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

const pad16 = (b) => b.length % 16 ? new Uint8Array(16 - (b.length % 16)) : new Uint8Array(0);
function cat(...parts) {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function le64(n) {
  const o = new Uint8Array(8); let x = BigInt(n);
  for (let i = 0; i < 8; i++) { o[i] = Number(x & 0xffn); x >>= 8n; }
  return o;
}

/** AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8): returns ciphertext:tag. */
export function run(input = {}) {
  const key = fromHex(input.key_hex), nonce = fromHex(input.nonce_hex);
  if (key.length !== 32) throw new Error('ChaCha20-Poly1305: key must be 32 bytes');
  if (nonce.length !== 12) throw new Error('ChaCha20-Poly1305: nonce must be 12 bytes');
  const aad = fromHex(input.aad_hex), msg = fromHex(input.data_hex);
  const otk = block(key, 0, nonce).subarray(0, 32);
  const ct = chacha20(key, nonce, 1, msg);
  const mac = cat(aad, pad16(aad), ct, pad16(ct), le64(aad.length), le64(ct.length));
  return toHex(ct) + ':' + toHex(poly1305(otk, mac));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
