// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    11
//   text lines  335-337 of catalog/tor-doc.txt
//   section     'Key exchange and key agreement'
//   family      'RFC 7919, NIST SP 800-56A'
//   bits        ''
//   catalog status 'Current'
//
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'Finite-field Diffie-Hellman (FFDHE groups ffdhe2048 to ffdhe8192)',
  slug: 'finite-field-diffie-hellman-ffdhe-groups-ffdhe2048-to-ffdhe8192',
  category: 'key-exchange',
  ordinal: '10.001',
  section: 'Key exchange and key agreement',
  family: 'RFC 7919, NIST SP 800-56A',
  outputBits: '',
  catalogStatus: 'Current',
  catalogPage: 11,
  sourceLines: [335, 337],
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
  standard: 'RFC 7919, NIST SP 800-56A',
  vectorsFile: 'repo/vectors/key-exchange/finite-field-diffie-hellman-ffdhe-groups-ffdhe2048-to-ffdhe8192.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = false;

/** Honest failure: a registry stub must never return a plausible wrong value. */
export function run() {
  throw new Error('Finite-field Diffie-Hellman (FFDHE groups ffdhe2048 to ffdhe8192)' + ': catalog entry only, no implementation');
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
