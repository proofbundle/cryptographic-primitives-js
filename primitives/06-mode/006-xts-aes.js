// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    8
//   text lines  239-239 of catalog/tor-doc.txt
//   section     'Modes of operation'
//   family      'NIST SP 800-38E, IEEE 1619'
//   bits        ''
//   catalog status 'Disk and sector encryption'
//
import { xtsEncrypt } from '../../src/core/aesmodes.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'XTS-AES',
  slug: 'xts-aes',
  category: 'mode',
  ordinal: '06.006',
  section: 'Modes of operation',
  family: 'NIST SP 800-38E, IEEE 1619',
  outputBits: '',
  catalogStatus: 'Disk and sector encryption',
  catalogPage: 8,
  sourceLines: [239, 239],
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
  standard: 'NIST SP 800-38E, IEEE 1619',
  vectorsFile: 'repo/vectors/mode/xts-aes.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** XTS-AES (SP 800-38E). 32- or 64-byte key, 16-byte tweak. */
function keyOf(input) {
  const key = fromHex(input.key_hex || '');
  if (key.length !== 16 && key.length !== 32 && key.length !== 64) throw new Error('AES: key must be 16, 32 or 64 bytes');
  return key;
}

export function run(input = {}) {
  return toHex(xtsEncrypt(keyOf(input), fromHex(input.tweak_hex || ''), fromHex(input.msg_hex || '')));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
