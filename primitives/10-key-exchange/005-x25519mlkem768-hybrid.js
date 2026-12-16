// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    12
//   text lines  347-347 of catalog/tor-doc.txt
//   section     'Key exchange and key agreement'
//   family      'IETF TLS hybrid key exchange'
//   bits        ''
//   catalog status 'Deployed in browsers and'
//
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'X25519MLKEM768 (hybrid)',
  slug: 'x25519mlkem768-hybrid',
  category: 'key-exchange',
  ordinal: '10.005',
  section: 'Key exchange and key agreement',
  family: 'IETF TLS hybrid key exchange',
  outputBits: '',
  catalogStatus: 'Deployed in browsers and',
  catalogPage: 12,
  sourceLines: [347, 347],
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
  standard: 'IETF TLS hybrid key exchange',
  vectorsFile: 'repo/vectors/key-exchange/x25519mlkem768-hybrid.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = false;

/** Honest failure: a registry stub must never return a plausible wrong value. */
export function run() {
  throw new Error('X25519MLKEM768 (hybrid)' + ': catalog entry only, no implementation');
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
