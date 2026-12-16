// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    0
//   text lines  25-25 of catalog/tor-doc.txt
//   section     'Hash functions'
//   family      'SHA-2, FIPS 180-4'
//   bits        '224'
//   catalog status 'Current; truncated SHA-'
//
import { sha512_224 } from '../../src/core/sha2.mjs';
import { messageOf, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'SHA-512/224',
  slug: 'sha-512-224',
  category: 'hash',
  ordinal: '01.005',
  section: 'Hash functions',
  family: 'SHA-2, FIPS 180-4',
  outputBits: '224',
  catalogStatus: 'Current; truncated SHA-',
  catalogPage: 0,
  sourceLines: [25, 25],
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
  standard: 'SHA-2, FIPS 180-4',
  vectorsFile: 'repo/vectors/hash/sha-512-224.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** Scratch implementation; vectors are the evidence, not this code. */
export function run(input = {}) {
  const msg = messageOf(input);
  return toHex(sha512_224(msg));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
