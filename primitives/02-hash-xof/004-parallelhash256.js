// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    3
//   text lines  103-103 of catalog/tor-doc.txt
//   section     'Extendable-output and customizable hash functions'
//   family      '185'
//   bits        ''
//   catalog status 'inputs'
//
import { parallelhash256 } from '../../src/core/cshake.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'ParallelHash256',
  slug: 'parallelhash256',
  category: 'hash-xof',
  ordinal: '02.004',
  section: 'Extendable-output and customizable hash functions',
  family: '185',
  outputBits: '',
  catalogStatus: 'inputs',
  catalogPage: 3,
  sourceLines: [103, 103],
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
  standard: '185',
  vectorsFile: 'repo/vectors/hash-xof/parallelhash256.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = false;

/** WITHHELD 2026-11-18. The construction does not reproduce NIST ParallelHash
 *  sample #1 (ParallelHash256, B=8, L=512, S=null):
 *    expected BC1EF124DA34495E948EAD207DD98422...410429
 *    produced F14F5C4E81BC059EF202B390D9D7B5FB...438D8C28
 *  Thirty-six plausible arrangements of left/right encodings and inner output
 *  lengths were tested against that KAT; none matched. The earlier vectors were
 *  self-consistency only and are withdrawn to vectors/_withdrawn/.
 *  Not implemented until it passes the NIST example. */

/** ParallelHash256 (SP 800-185 §5.2). block_bytes defaults to 8192 as in the spec. */
export function run(input = {}) {
  const outLen = (input.out_len === undefined ? 32 : Number(input.out_len));
  const blockBytes = (input.block_bytes === undefined ? 8192 : Number(input.block_bytes));
  if (outLen < 1) throw new Error('ParallelHash256: out_len must be >= 1');
  if (blockBytes < 1) throw new Error('ParallelHash256: block_bytes must be >= 1');
  return toHex(parallelhash256(fromHex(input.msg_hex || ''), outLen, blockBytes, input.customization || ''));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
