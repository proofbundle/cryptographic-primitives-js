// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    8
//   text lines  237-237 of catalog/tor-doc.txt
//   section     'Modes of operation'
//   family      'NIST SP 800-38A'
//   bits        ''
//   catalog status 'Keystream mode; nonce'
//
import { ctr } from '../../src/core/aes.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'CTR',
  slug: 'ctr',
  category: 'mode',
  ordinal: '06.005',
  section: 'Modes of operation',
  family: 'NIST SP 800-38A',
  outputBits: '',
  catalogStatus: 'Keystream mode; nonce',
  catalogPage: 8,
  sourceLines: [237, 237],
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
  standard: 'NIST SP 800-38A',
  vectorsFile: 'repo/vectors/mode/ctr.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** CTR mode over AES (SP 800-38A §6.5). */
export function run(input = {}) {
  const key = fromHex(input.key_hex), cblock = fromHex(input.counter_hex);
  if (![16, 24, 32].includes(key.length)) throw new Error('AES-CTR: key must be 16, 24 or 32 bytes');
  if (cblock.length !== 16) throw new Error('AES-CTR: counter block must be 16 bytes');
  return toHex(ctr(key, cblock, fromHex(input.data_hex)));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
