// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    8
//   text lines  255-255 of catalog/tor-doc.txt
//   section     'Authenticated encryption (AEAD)'
//   family      'NIST SP 800-38D'
//   bits        ''
//   catalog status 'Current; nonce reuse leaks'
//
import { gcmEncrypt } from '../../src/core/aesmodes.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'AES-GCM',
  slug: 'aes-gcm',
  category: 'aead',
  ordinal: '07.001',
  section: 'Authenticated encryption (AEAD)',
  family: 'NIST SP 800-38D',
  outputBits: '',
  catalogStatus: 'Current; nonce reuse leaks',
  catalogPage: 8,
  sourceLines: [255, 255],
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
  standard: 'NIST SP 800-38D',
  vectorsFile: 'repo/vectors/aead/aes-gcm.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** AES-GCM (SP 800-38D), 96-bit IV. Returns ciphertext followed by the 16-byte tag. */
export function run(input = {}) {
  const key = fromHex(input.key_hex), iv = fromHex(input.iv_hex);
  if (key.length !== 16 && key.length !== 32) throw new Error('AES-GCM: key must be 128 or 256 bits');
  const { ct, tag } = gcmEncrypt(key, iv, fromHex(input.pt_hex || ''), fromHex(input.aad_hex || ''));
  return toHex(ct) + toHex(tag);
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
