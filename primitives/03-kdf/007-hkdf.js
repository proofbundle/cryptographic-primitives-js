// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    4
//   text lines  138-138 of catalog/tor-doc.txt
//   section     'Password hashing and key derivation'
//   family      'RFC 5869'
//   bits        ''
//   catalog status 'Current'
//
import { hkdf } from '../../src/core/hkdf.mjs';
import { sha256 } from '../../src/core/sha2.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'HKDF',
  slug: 'hkdf',
  category: 'kdf',
  ordinal: '03.007',
  section: 'Password hashing and key derivation',
  family: 'RFC 5869',
  outputBits: '',
  catalogStatus: 'Current',
  catalogPage: 4,
  sourceLines: [138, 138],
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
  standard: 'RFC 5869',
  vectorsFile: 'repo/vectors/kdf/hkdf.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** HKDF-SHA256 (RFC 5869), extract-then-expand. */
export function run(input = {}) {
  const ikm = fromHex(input.ikm_hex);
  const salt = input.salt_hex != null ? fromHex(input.salt_hex) : new Uint8Array(0);
  const info = input.info_hex != null ? fromHex(input.info_hex) : new Uint8Array(0);
  return toHex(hkdf(sha256, 64, 32, ikm, salt, info, input.length ?? 42));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
