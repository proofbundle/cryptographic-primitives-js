// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    14
//   text lines  423-423 of catalog/tor-doc.txt
//   section     'Elliptic curves'
//   family      ''
//   bits        ''
//   catalog status ''
//
import { sign, verify as verifyPoint, publicKey } from '../../src/core/curves.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'secp256k1',
  slug: 'secp256k1',
  category: 'curve',
  ordinal: '12.006',
  section: 'Elliptic curves',
  family: '',
  outputBits: '',
  catalogStatus: '',
  catalogPage: 14,
  sourceLines: [423, 423],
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
  vectorsFile: 'repo/vectors/curve/secp256k1.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

const HERE = 'secp256k1';
const hex32 = (x) => x.toString(16).padStart(64, '0');

/** ECDSA over secp256k1, RFC 6979 deterministic nonce. Returns "r:s". */
export function run(input = {}) {
  const { r, s } = sign(HERE, BigInt('0x' + (input.priv_hex || '')), fromHex(input.msg_hex || ''));
  return hex32(r) + ':' + hex32(s);
}

/** SEC1 uncompressed public key: 04 || x || y. */
export function derivePublicKey(input = {}) {
  const Q = publicKey(HERE, BigInt('0x' + (input.priv_hex || '')));
  return '04' + hex32(Q.x) + hex32(Q.y);
}

export function verify(input = {}) {
  const pk = fromHex(input.public_key_hex || '');
  if (pk.length !== 65 || pk[0] !== 4) throw new Error('ECDSA: public key must be uncompressed SEC1');
  const Q = { x: BigInt('0x' + toHex(pk.subarray(1, 33))), y: BigInt('0x' + toHex(pk.subarray(33, 65))) };
  return verifyPoint(HERE, Q, fromHex(input.msg_hex || ''),
                BigInt('0x' + (input.r_hex || '0')), BigInt('0x' + (input.s_hex || '0')));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
