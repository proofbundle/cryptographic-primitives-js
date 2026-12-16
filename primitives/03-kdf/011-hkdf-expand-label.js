// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    4
//   text lines  149-149 of catalog/tor-doc.txt
//   section     'Password hashing and key derivation'
//   family      '8446'
//   bits        ''
//   catalog status ''
//
import { hkdfExpandLabel } from '../../src/core/kdf.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'HKDF-Expand-Label',
  slug: 'hkdf-expand-label',
  category: 'kdf',
  ordinal: '03.011',
  section: 'Password hashing and key derivation',
  family: '8446',
  outputBits: '',
  catalogStatus: '',
  catalogPage: 4,
  sourceLines: [149, 149],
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
  standard: '8446',
  vectorsFile: 'repo/vectors/kdf/hkdf-expand-label.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1), SHA-256. */
export function run(input = {}) {
  const len = Number(input.length || 0);
  if (len < 1) throw new Error('HKDF-Expand-Label: length must be >= 1');
  return toHex(hkdfExpandLabel(fromHex(input.prk_hex), input.label || '', fromHex(input.context_hex || ''), len));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
