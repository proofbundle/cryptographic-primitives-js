// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    43
//   text lines  1349-1349 of catalog/tor-doc.txt
//   section     'Key storage and module validation'
//   family      'TPM 2.0'
//   bits        ''
//   catalog status ''
//
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'TPM 2.0',
  slug: 'tpm-2-0',
  category: 'unclassified',
  ordinal: '20.003',
  section: 'Key storage and module validation',
  family: 'TPM 2.0',
  outputBits: '',
  catalogStatus: '',
  catalogPage: 43,
  sourceLines: [1349, 1349],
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
  standard: 'TPM 2.0',
  vectorsFile: 'repo/vectors/unclassified/tpm-2-0.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = false;

/** Honest failure: a registry stub must never return a plausible wrong value. */
export function run() {
  throw new Error('TPM 2.0' + ': catalog entry only, no implementation');
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
