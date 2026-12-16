// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    5
//   text lines  165-165 of catalog/tor-doc.txt
//   section     'Message authentication codes and keyed functions'
//   family      'BLAKE3'
//   bits        ''
//   catalog status ''
//
import { blake3 } from '../../src/core/blake3.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'BLAKE3 keyed mode',
  slug: 'blake3-keyed-mode',
  category: 'mac',
  ordinal: '04.004',
  section: 'Message authentication codes and keyed functions',
  family: 'BLAKE3',
  outputBits: '',
  catalogStatus: '',
  catalogPage: 5,
  sourceLines: [165, 165],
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
  vectorsFile: 'repo/vectors/mac/blake3-keyed-mode.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** BLAKE3 in keyed mode (KEYED_HASH): the 32-byte key replaces the initial CV. */
export function run(input = {}) {
  const key = fromHex(input.key_hex);
  if (key.length !== 32) throw new Error('BLAKE3 keyed: key must be 32 bytes');
  const outLen = Number(input.out_len || 32);
  return toHex(blake3(fromHex(input.msg_hex || ''), outLen, key));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
