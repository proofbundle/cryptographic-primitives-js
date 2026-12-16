// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    20
//   text lines  608-608 of catalog/tor-doc.txt
//   section     'Commitments, zero-knowledge proofs and computation on'
//   family      ''
//   bits        ''
//   catalog status 'Threshold'
//
import { shamirSplit, shamirCombine } from '../../src/core/commit.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'Shamir secret sharing',
  slug: 'shamir-secret-sharing',
  category: 'commitment',
  ordinal: '14.012',
  section: 'Commitments, zero-knowledge proofs and computation on',
  family: '',
  outputBits: '',
  catalogStatus: 'Threshold',
  catalogPage: 20,
  sourceLines: [608, 608],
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
  standard: '',
  vectorsFile: 'repo/vectors/commitment/shamir-secret-sharing.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** Shamir secret sharing over GF(2^8).
 *  op 'split': {secret_hex, k, n, rand_hex} -> shares as x||y pairs, one line per byte.
 *  op 'combine': {shares_hex, k} where shares_hex is concatenated x||y pairs. */
export function run(input = {}) {
  const op = input.op || 'split';
  if (op === 'split') {
    const k = Number(input.k), n = Number(input.n);
    const shares = shamirSplit(fromHex(input.secret_hex || ''), k, n, fromHex(input.rand_hex || ''));
    return shares.map((perByte) => perByte.map(([x, y]) => x.toString(16).padStart(2, '0') + y.toString(16).padStart(2, '0')).join('')).join('|');
  }
  const raw = fromHex(input.shares_hex || '');
  if (raw.length % 2 !== 0 || raw.length === 0) throw new Error('Shamir: shares must be x||y byte pairs');
  const shares = [];
  for (let i = 0; i < raw.length; i += 2) shares.push([raw[i], raw[i + 1]]);
  return shamirCombine(shares).toString(16).padStart(2, '0');
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
