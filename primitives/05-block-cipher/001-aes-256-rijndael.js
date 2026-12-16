// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    6
//   text lines  178-179 of catalog/tor-doc.txt
//   section     'Block ciphers'
//   family      ''
//   bits        ''
//   catalog status ''
//
import { encryptBlock } from '../../src/core/aes.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'AES-256 (Rijndael)',
  slug: 'aes-256-rijndael',
  category: 'block-cipher',
  ordinal: '05.001',
  section: 'Block ciphers',
  family: '',
  outputBits: '',
  catalogStatus: '',
  catalogPage: 6,
  sourceLines: [178, 179],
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
  vectorsFile: 'repo/vectors/block-cipher/aes-256-rijndael.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** FIPS 197 single-block encryption under a 256-bit key. */
export function run(input = {}) {
  const key = fromHex(input.key_hex), block = fromHex(input.block_hex);
  if (key.length !== 32) throw new Error('AES-256: key must be 32 bytes');
  if (block.length !== 16) throw new Error('AES-256: block must be 16 bytes');
  return toHex(encryptBlock(key, block));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
