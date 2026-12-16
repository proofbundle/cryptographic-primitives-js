// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    12
//   text lines  367-367 of catalog/tor-doc.txt
//   section     'Digital signatures (classical)'
//   family      'RFC 8032, FIPS 186-5'
//   bits        ''
//   catalog status 'Current; deterministic'
//
import { ed25519PublicKey, ed25519Sign, ed25519Verify } from '../../src/core/curve25519.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'Ed25519',
  slug: 'ed25519',
  category: 'signature',
  ordinal: '11.001',
  section: 'Digital signatures (classical)',
  family: 'RFC 8032, FIPS 186-5',
  outputBits: '',
  catalogStatus: 'Current; deterministic',
  catalogPage: 12,
  sourceLines: [367, 367],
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
  standard: 'RFC 8032, FIPS 186-5',
  vectorsFile: 'repo/vectors/signature/ed25519.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** Ed25519 (RFC 8032 §5.1): returns public_key:signature, both hex. */
export function run(input = {}) {
  const seed = fromHex(input.seed_hex);
  if (seed.length !== 32) throw new Error('Ed25519: seed must be 32 bytes');
  const msg = fromHex(input.msg_hex);
  return toHex(ed25519PublicKey(seed)) + ':' + toHex(ed25519Sign(seed, msg));
}

/** Verification is part of the primitive: a signature scheme that only signs
 *  is not evidence of anything. Returns a boolean. */
export function verify(input = {}) {
  return ed25519Verify(fromHex(input.public_key_hex), fromHex(input.msg_hex), fromHex(input.sig_hex));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
