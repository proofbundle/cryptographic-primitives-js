// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    4
//   text lines  121-121 of catalog/tor-doc.txt
//   section     'Password hashing and key derivation'
//   family      'RFC 7914'
//   bits        ''
//   catalog status 'Current'
//
import { scrypt } from '../../src/core/kdf.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'scrypt',
  slug: 'scrypt',
  category: 'kdf',
  ordinal: '03.002',
  section: 'Password hashing and key derivation',
  family: 'RFC 7914',
  outputBits: '',
  catalogStatus: 'Current',
  catalogPage: 4,
  sourceLines: [121, 121],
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
  standard: 'RFC 7914',
  vectorsFile: 'repo/vectors/kdf/scrypt.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** scrypt (RFC 7914). */
export function run(input = {}) {
  const N = Number(input.N || 0), r = Number(input.r || 0), p = Number(input.p || 0), dk = Number(input.dklen || 0);
  if (N < 2 || (N & (N - 1)) !== 0) throw new Error('scrypt: N must be a power of two greater than 1');
  if (r < 1 || p < 1 || dk < 1) throw new Error('scrypt: r, p and dklen must be >= 1');
  return toHex(scrypt(fromHex(input.password_hex || ''), fromHex(input.salt_hex || ''), N, r, p, dk));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
