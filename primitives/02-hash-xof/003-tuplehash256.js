// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    3
//   text lines  101-101 of catalog/tor-doc.txt
//   section     'Extendable-output and customizable hash functions'
//   family      '185'
//   bits        ''
//   catalog status 'tuples of strings'
//
import { tuplehash256 } from '../../src/core/cshake.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'TupleHash256',
  slug: 'tuplehash256',
  category: 'hash-xof',
  ordinal: '02.003',
  section: 'Extendable-output and customizable hash functions',
  family: '185',
  outputBits: '',
  catalogStatus: 'tuples of strings',
  catalogPage: 3,
  sourceLines: [101, 101],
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
  vectorsFile: 'repo/vectors/hash-xof/tuplehash256.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** TupleHash256 (SP 800-185 §4.2): unambiguous over a sequence of byte strings. */
export function run(input = {}) {
  const tuples = (input.tuples_hex || []).map(fromHex);
  const outLen = (input.out_len === undefined ? 32 : Number(input.out_len));
  if (outLen < 1) throw new Error('TupleHash256: out_len must be >= 1');
  return toHex(tuplehash256(tuples, outLen, input.customization || ''));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
