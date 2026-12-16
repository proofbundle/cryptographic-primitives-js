// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    3
//   text lines  93-93 of catalog/tor-doc.txt
//   section     'Extendable-output and customizable hash functions'
//   family      'FIPS 202'
//   bits        ''
//   catalog status 'Any output length; longer'
//
import { shake256 } from '../../src/core/keccak.mjs';
import { messageOf, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'SHAKE256',
  slug: 'shake256',
  category: 'hash-xof',
  ordinal: '02.002',
  section: 'Extendable-output and customizable hash functions',
  family: 'FIPS 202',
  outputBits: '',
  catalogStatus: 'Any output length; longer',
  catalogPage: 3,
  sourceLines: [93, 93],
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
  standard: 'FIPS 202',
  vectorsFile: 'repo/vectors/hash-xof/shake256.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** Scratch implementation; vectors are the evidence, not this code. */
export function run(input = {}) {
  const msg = messageOf(input);
  return toHex(shake256(msg, input.out_len ?? 32));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
