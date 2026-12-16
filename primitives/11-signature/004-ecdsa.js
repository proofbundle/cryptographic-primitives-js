// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    13
//   text lines  375-375 of catalog/tor-doc.txt
//   section     'Digital signatures (classical)'
//   family      'FIPS 186-5, SEC 1, ANSI X9.62'
//   bits        ''
//   catalog status 'Current; nonce reuse leaks'
//
import { sign, verify as verifyPoint, publicKey } from '../../src/core/p256.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'ECDSA',
  slug: 'ecdsa',
  category: 'signature',
  ordinal: '11.004',
  section: 'Digital signatures (classical)',
  family: 'FIPS 186-5, SEC 1, ANSI X9.62',
  outputBits: '',
  catalogStatus: 'Current; nonce reuse leaks',
  catalogPage: 13,
  sourceLines: [375, 375],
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
  standard: 'FIPS 186-5, SEC 1, ANSI X9.62',
  vectorsFile: 'repo/vectors/signature/ecdsa.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** ECDSA over NIST P-256 with SHA-256 and an RFC 6979 deterministic nonce.
 *  Returns "r:s" as two 32-byte hex values. */
export function run(input = {}) {
  const priv = BigInt('0x' + (input.priv_hex || ''));
  const msg = fromHex(input.msg_hex);
  const { r, s } = sign(priv, msg);
  return r.toString(16).padStart(64, '0') + ':' + s.toString(16).padStart(64, '0');
}

/** Public key as SEC 1 uncompressed: 04 || x || y. */
export function derivePublicKey(input = {}) {
  const Q = publicKey(BigInt('0x' + (input.priv_hex || '')));
  return '04' + Q.x.toString(16).padStart(64, '0') + Q.y.toString(16).padStart(64, '0');
}

export function verify(input = {}) {
  const pk = fromHex(input.public_key_hex);
  if (pk.length !== 65 || pk[0] !== 4) throw new Error('ECDSA: public key must be uncompressed SEC1');
  const x = BigInt('0x' + toHex(pk.subarray(1, 33)));
  const y = BigInt('0x' + toHex(pk.subarray(33, 65)));
  return verifyPoint({ x, y }, fromHex(input.msg_hex),
                     BigInt('0x' + (input.r_hex || '0')), BigInt('0x' + (input.s_hex || '0')));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
