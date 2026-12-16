// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    4
//   text lines  144-145 of catalog/tor-doc.txt
//   section     'Password hashing and key derivation'
//   family      'NIST SP 800-56C'
//   bits        ''
//   catalog status 'Current'
//
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'One-step and two-step KDF',
  slug: 'one-step-and-two-step-kdf',
  category: 'kdf',
  ordinal: '03.009',
  section: 'Password hashing and key derivation',
  family: 'NIST SP 800-56C',
  outputBits: '',
  catalogStatus: 'Current',
  catalogPage: 4,
  sourceLines: [144, 145],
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
  standard: 'NIST SP 800-56C',
  vectorsFile: 'repo/vectors/kdf/one-step-and-two-step-kdf.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = false;

/** Honest failure: a registry stub must never return a plausible wrong value. */
export function run() {
  throw new Error('One-step and two-step KDF' + ': catalog entry only, no implementation');
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
