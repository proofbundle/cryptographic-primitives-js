// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    13
//   text lines  381-381 of catalog/tor-doc.txt
//   section     'Digital signatures (classical)'
//   family      'RFC 8017'
//   bits        ''
//   catalog status 'Current in practice; no'
//
import { signPkcs1v15, verifyPkcs1v15 } from '../../src/core/rsa.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'RSASSA-PKCS1-v1_5',
  slug: 'rsassa-pkcs1-v1-5',
  category: 'signature',
  ordinal: '11.008',
  section: 'Digital signatures (classical)',
  family: 'RFC 8017',
  outputBits: '',
  catalogStatus: 'Current in practice; no',
  catalogPage: 13,
  sourceLines: [381, 381],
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
  vectorsFile: 'repo/vectors/signature/rsassa-pkcs1-v1-5.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

function keyOf(input) {
  const big = (h) => BigInt('0x' + (h || '0'));
  return { n: big(input.n_hex), e: big(input.e_hex), d: big(input.d_hex) };
}

/** RSASSA-PKCS1-v1_5 (RFC 8017 §8.2). Deterministic. */
export function run(input = {}) {
  return toHex(signPkcs1v15(keyOf(input), fromHex(input.msg_hex || ''), input.hash || 'sha256'));
}

export function verify(input = {}) {
  return verifyPkcs1v15(keyOf(input), fromHex(input.msg_hex || ''), fromHex(input.sig_hex || ''), input.hash || 'sha256');
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
