// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    1
//   text lines  36-36 of catalog/tor-doc.txt
//   section     'Hash functions'
//   family      'SHA-3 (Keccak), FIPS 202'
//   bits        '512'
//   catalog status 'Current'
//
import { sha3_512 } from '../../src/core/keccak.mjs';
import { messageOf, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'SHA3-512',
  slug: 'sha3-512',
  category: 'hash',
  ordinal: '01.010',
  section: 'Hash functions',
  family: 'SHA-3 (Keccak), FIPS 202',
  outputBits: '512',
  catalogStatus: 'Current',
  catalogPage: 1,
  sourceLines: [36, 36],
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
  standard: 'SHA-3 (Keccak), FIPS 202',
  vectorsFile: 'repo/vectors/hash/sha3-512.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** Scratch implementation; vectors are the evidence, not this code. */
export function run(input = {}) {
  const msg = messageOf(input);
  return toHex(sha3_512(msg));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
