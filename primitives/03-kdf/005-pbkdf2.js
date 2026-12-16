// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    4
//   text lines  130-130 of catalog/tor-doc.txt
//   section     'Password hashing and key derivation'
//   family      'RFC 8018, NIST SP 800-132'
//   bits        ''
//   catalog status 'Current only with high'
//
import { pbkdf2 } from '../../src/core/kdf.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'PBKDF2',
  slug: 'pbkdf2',
  category: 'kdf',
  ordinal: '03.005',
  section: 'Password hashing and key derivation',
  family: 'RFC 8018, NIST SP 800-132',
  outputBits: '',
  catalogStatus: 'Current only with high',
  catalogPage: 4,
  sourceLines: [130, 130],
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
  standard: 'RFC 8018, NIST SP 800-132',
  vectorsFile: 'repo/vectors/kdf/pbkdf2.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** PBKDF2-HMAC-SHA256 (RFC 8018 §5.2). */
export function run(input = {}) {
  const it = Number(input.iterations || 0), dk = Number(input.dklen || 0);
  if (it < 1) throw new Error('PBKDF2: iterations must be >= 1');
  if (dk < 1) throw new Error('PBKDF2: dklen must be >= 1');
  return toHex(pbkdf2(fromHex(input.password_hex || ''), fromHex(input.salt_hex || ''), it, dk));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
