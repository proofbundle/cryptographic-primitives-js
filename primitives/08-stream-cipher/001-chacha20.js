// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    9
//   text lines  288-288 of catalog/tor-doc.txt
//   section     'Stream ciphers'
//   family      ''
//   bits        ''
//   catalog status 'Current'
//
import { chacha20 } from '../../src/core/chacha20.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'ChaCha20',
  slug: 'chacha20',
  category: 'stream-cipher',
  ordinal: '08.001',
  section: 'Stream ciphers',
  family: '',
  outputBits: '',
  catalogStatus: 'Current',
  catalogPage: 9,
  sourceLines: [288, 288],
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
  vectorsFile: 'repo/vectors/stream-cipher/chacha20.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** ChaCha20 (RFC 8439 §2.4), IETF 96-bit nonce, 32-bit block counter. */
export function run(input = {}) {
  const key = fromHex(input.key_hex), nonce = fromHex(input.nonce_hex);
  if (key.length !== 32) throw new Error('ChaCha20: key must be 32 bytes');
  if (nonce.length !== 12) throw new Error('ChaCha20: nonce must be 12 bytes');
  return toHex(chacha20(key, nonce, input.counter ?? 0, fromHex(input.data_hex)));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
