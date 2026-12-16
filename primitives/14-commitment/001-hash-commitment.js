// SPDX-License-Identifier: AGPL-3.0-or-later
// ProofBundle primitive -- registry entry, catalog-derived.
//
// PROVENANCE
//   catalog     2026-11-09 Cryptographic Primitives Catalog (52 pp.)
//   pdf sha256  ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff
//   text sha256 c87bebd07fde2a545d4670a395a6f185ff5e099548fa5236c91bae84cd04a898
//   pdf page    19
//   text lines  573-573 of catalog/tor-doc.txt
//   section     'Commitments, zero-knowledge proofs and computation on'
//   family      ''
//   bits        ''
//   catalog status 'Simplest binding'
//
import { commit, verifyCommitment } from '../../src/core/commit.mjs';
import { fromHex, toHex } from '../../src/core/bytes.mjs';
// The META block is generated. The implementation and its vectors are
// hand-written and are never overwritten by 2026-11-18_gen-repo.py.

export const META = {
  name: 'Hash commitment',
  slug: 'hash-commitment',
  category: 'commitment',
  ordinal: '14.001',
  section: 'Commitments, zero-knowledge proofs and computation on',
  family: '',
  outputBits: '',
  catalogStatus: 'Simplest binding',
  catalogPage: 19,
  sourceLines: [573, 573],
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
  vectorsFile: 'repo/vectors/commitment/hash-commitment.vectors.json',
  verified: false,
  tripleHybrid: ['sha256', 'sha384', 'sha3-384', 'blake3'],
};

/** False until the verifier has pinned this module against its vectors. */
export const IMPLEMENTED = true;

/** commit = SHA-256(nonce || message). 32-byte nonce required: it is what makes
 *  the commitment hiding. Binding follows from second-preimage resistance. */
export function run(input = {}) {
  const nonce = fromHex(input.nonce_hex || '');
  if (nonce.length !== 32) throw new Error('commitment: nonce must be 32 bytes');
  return toHex(commit(fromHex(input.msg_hex || ''), nonce));
}

export function verify(input = {}) {
  return verifyCommitment(fromHex(input.msg_hex || ''), fromHex(input.nonce_hex || ''),
                          fromHex(input.commitment_hex || ''));
}

export default { META, GROUND_TRUTH, IMPLEMENTED, run };
