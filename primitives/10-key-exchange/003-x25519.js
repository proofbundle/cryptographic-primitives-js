// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    11
//   text lines  341-341 of catalog/tor-doc.txt
//   section     'Key exchange and key agreement'
//   family      'RFC 7748'
//   bits        ''
//   catalog status 'Current'
//
import { x25519 } from '../../src/core/curve25519.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'X25519',
  slug: 'x25519',
  category: 'key-exchange',
  ordinal: '10.003',
  section: 'Key exchange and key agreement',
  family: 'RFC 7748',
  outputBits: '',
  catalogStatus: 'Current',
  catalogPage: 11,
  sourceLines: [341, 341],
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
  standard: 'RFC 7748',
  vectorsFile: 'repo/vectors/key-exchange/x25519.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** X25519 scalar multiplication (RFC 7748 §5). */
export function run(input = {}) {
  const scalar = fromHex(input.scalar_hex), u = fromHex(input.u_hex);
  if (scalar.length !== 32) throw new Error('X25519: scalar must be 32 bytes');
  if (u.length !== 32) throw new Error('X25519: u-coordinate must be 32 bytes');
  return toHex(x25519(scalar, u));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
