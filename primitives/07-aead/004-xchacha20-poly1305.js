// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    8
//   text lines  260-260 of catalog/tor-doc.txt
//   section     'Authenticated encryption (AEAD)'
//   family      'IRTF CFRG draft, libsodium'
//   bits        ''
//   catalog status 'Current; random nonces'
//
import { hchacha20, chacha20, block } from '../../src/core/chacha20.mjs';
import { poly1305 } from '../../src/core/poly1305.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'XChaCha20-Poly1305',
  slug: 'xchacha20-poly1305',
  category: 'aead',
  ordinal: '07.004',
  section: 'Authenticated encryption (AEAD)',
  family: 'IRTF CFRG draft, libsodium',
  outputBits: '',
  catalogStatus: 'Current; random nonces',
  catalogPage: 8,
  sourceLines: [260, 260],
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
  standard: 'IRTF CFRG draft, libsodium',
  vectorsFile: 'repo/vectors/aead/xchacha20-poly1305.vectors.json',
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

/** XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): 24-byte nonce, returns ct:tag. */
export function run(input = {}) {
  const key = fromHex(input.key_hex), nonce = fromHex(input.nonce_hex);
  if (key.length !== 32) throw new Error('XChaCha20-Poly1305: key must be 32 bytes');
  if (nonce.length !== 24) throw new Error('XChaCha20-Poly1305: nonce must be 24 bytes');
  const aad = fromHex(input.aad_hex || ''), msg = fromHex(input.data_hex || '');
  const sub = hchacha20(key, nonce.subarray(0, 16));
  // IETF construction: the inner ChaCha20-Poly1305 nonce is 0x00000000 || n[16:24].
  const n12 = new Uint8Array(12);
  n12.set(nonce.subarray(16, 24), 4);
  const n8 = n12;
  const otk = block(sub, 0, n8).subarray(0, 32);
  const ct = chacha20(sub, n8, 1, msg);
  const mac = cat(aad, pad16(aad), ct, pad16(ct), le64(aad.length), le64(ct.length));
  return toHex(ct) + ':' + toHex(poly1305(otk, mac));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
