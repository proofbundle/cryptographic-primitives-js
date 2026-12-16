// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    2
//   text lines  71-71 of catalog/tor-doc.txt
//   section     'Hash functions'
//   family      'RFC 1321'
//   bits        '128'
//   catalog status 'Broken: collisions 2004;'
//
import { md5 } from '../../src/core/mdhashes.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'MD5',
  slug: 'md5',
  category: 'hash',
  ordinal: '01.027',
  section: 'Hash functions',
  family: 'RFC 1321',
  outputBits: '128',
  catalogStatus: 'Broken: collisions 2004;',
  catalogPage: 2,
  sourceLines: [71, 71],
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
  standard: 'RFC 1321',
  vectorsFile: 'repo/vectors/hash/md5.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** MD5 (RFC 1321) -- broken digest, kept for verification of legacy data only. */
export function run(input = {}) {
  return toHex(md5(fromHex(input.msg_hex || '')));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
