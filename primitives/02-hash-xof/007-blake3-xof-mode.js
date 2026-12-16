// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    3
//   text lines  110-110 of catalog/tor-doc.txt
//   section     'Extendable-output and customizable hash functions'
//   family      'BLAKE3'
//   bits        ''
//   catalog status 'Any output length'
//
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'BLAKE3 XOF mode',
  slug: 'blake3-xof-mode',
  category: 'hash-xof',
  ordinal: '02.007',
  section: 'Extendable-output and customizable hash functions',
  family: 'BLAKE3',
  outputBits: '',
  catalogStatus: 'Any output length',
  catalogPage: 3,
  sourceLines: [110, 110],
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
  standard: 'BLAKE3',
  vectorsFile: 'repo/vectors/hash-xof/blake3-xof-mode.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = false;

/** Honest failure: a registry stub must never return a plausible wrong value. */
export function run() {
  throw new Error('BLAKE3 XOF mode' + ': catalog entry only, no implementation');
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
