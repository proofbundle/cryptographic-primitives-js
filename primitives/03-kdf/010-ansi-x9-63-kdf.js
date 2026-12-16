// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    4
//   text lines  146-146 of catalog/tor-doc.txt
//   section     'Password hashing and key derivation'
//   family      'ANSI X9.63'
//   bits        ''
//   catalog status 'Legacy'
//
import { x963Kdf } from '../../src/core/kdf.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'ANSI X9.63 KDF',
  slug: 'ansi-x9-63-kdf',
  category: 'kdf',
  ordinal: '03.010',
  section: 'Password hashing and key derivation',
  family: 'ANSI X9.63',
  outputBits: '',
  catalogStatus: 'Legacy',
  catalogPage: 4,
  sourceLines: [146, 146],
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
  standard: 'ANSI X9.63',
  vectorsFile: 'repo/vectors/kdf/ansi-x9-63-kdf.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** ANSI X9.63 KDF (SEC 1 §3.6.1), SHA-256. */
export function run(input = {}) {
  const len = Number(input.length || 0);
  if (len < 1) throw new Error('X9.63 KDF: length must be >= 1');
  return toHex(x963Kdf(fromHex(input.shared_hex || ''), fromHex(input.shared_info_hex || ''), len));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
