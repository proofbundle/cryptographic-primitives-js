// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    1
//   text lines  59-59 of catalog/tor-doc.txt
//   section     'Hash functions'
//   family      'RIPEMD family'
//   bits        '160'
//   catalog status 'No practical collision;'
//
import { ripemd160 } from '../../src/core/mdhashes.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'RIPEMD-160',
  slug: 'ripemd-160',
  category: 'hash',
  ordinal: '01.022',
  section: 'Hash functions',
  family: 'RIPEMD family',
  outputBits: '160',
  catalogStatus: 'No practical collision;',
  catalogPage: 1,
  sourceLines: [59, 59],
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
  standard: 'RIPEMD family',
  vectorsFile: 'repo/vectors/hash/ripemd-160.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** RIPEMD-160 (Dobbertin/Bosselaers/Preneel). */
export function run(input = {}) {
  return toHex(ripemd160(fromHex(input.msg_hex || '')));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
