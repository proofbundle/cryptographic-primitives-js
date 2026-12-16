// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    7
//   text lines  228-228 of catalog/tor-doc.txt
//   section     'Modes of operation'
//   family      'NIST SP 800-38A'
//   bits        ''
//   catalog status 'Insecure for more than one'
//
import { ecbEncrypt } from '../../src/core/aesmodes.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'ECB',
  slug: 'ecb',
  category: 'mode',
  ordinal: '06.001',
  section: 'Modes of operation',
  family: 'NIST SP 800-38A',
  outputBits: '',
  catalogStatus: 'Insecure for more than one',
  catalogPage: 7,
  sourceLines: [228, 228],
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
  vectorsFile: 'repo/vectors/mode/ecb.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** ECB (SP 800-38A §6.1). Deterministic: equal plaintext blocks give equal ciphertext blocks. */
function keyOf(input) {
  const key = fromHex(input.key_hex || '');
  if (key.length !== 16 && key.length !== 32 && key.length !== 64) throw new Error('AES: key must be 16, 32 or 64 bytes');
  return key;
}

export function run(input = {}) {
  return toHex(ecbEncrypt(keyOf(input), fromHex(input.msg_hex || '')));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
