// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    10
//   text lines  313-313 of catalog/tor-doc.txt
//   section     'Public-key encryption and key encapsulation (classical)'
//   family      'RFC 8017'
//   bits        ''
//   catalog status 'Legacy;'
//
import { pkcs1v15Encrypt, pkcs1v15Decrypt } from '../../src/core/rsa.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'RSAES-PKCS1-v1_5',
  slug: 'rsaes-pkcs1-v1-5',
  category: 'pke',
  ordinal: '09.001',
  section: 'Public-key encryption and key encapsulation (classical)',
  family: 'RFC 8017',
  outputBits: '',
  catalogStatus: 'Legacy;',
  catalogPage: 10,
  sourceLines: [313, 313],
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
  standard: 'RFC 8017',
  vectorsFile: 'repo/vectors/pke/rsaes-pkcs1-v1-5.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

function keyOf(input) {
  const big = (h) => BigInt('0x' + (h || '0'));
  return { n: big(input.n_hex), e: big(input.e_hex), d: big(input.d_hex) };
}

/** RSAES-PKCS1-v1_5 (RFC 8017 §7.2). op: 'encrypt' (default) or 'decrypt'. */
export function run(input = {}) {
  const key = keyOf(input);
  if (input.op === 'decrypt') return toHex(pkcs1v15Decrypt(key, fromHex(input.ct_hex || '')));
  return toHex(pkcs1v15Encrypt(key, fromHex(input.msg_hex || '')));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
