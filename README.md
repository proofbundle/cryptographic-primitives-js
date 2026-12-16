# ProofBundle primitives repo

One JS module per primitive in the *2026-11-09 Cryptographic Primitives Catalog*
(52 pp., sha256 `ceae395c430d1e810733a2f2d9379dec678d40760fe2bf2cccb529d8931803ff`).

## This public copy

Result: `node verify/verify.mjs` runs 612 vectors, 612 pass, 0 fail (ground-truth 75, adversarial 414, hostile 123), after the seal check (2,109 files, sha256, sha384, sha3-384 and BLAKE3 each verified) and the Ed25519 and ECDSA-P256 signature check over `SEAL.json`.

This copy differs from the private repository (last commit 2026-12-16T14:58:38-08:00, `SEAL.json` sha256 `a4ec2b03b1c21677e9581c2b799daf006f0e1a2ac5b16e201f09a6ef48d505e7`) in these ways. The seal private key file `keys/identity.json` is replaced by its public half. The estate census (`census/`) and one session transcript under `adopted/C/` are left out. Host paths are replaced by `<host path>`, and personal names by ProofBundle or `[name withheld]`; `redactions.tsv` counts every replacement per file. Because of these changes the repository is resealed: `SEAL.json` is rebuilt over the remaining files with the same four digests per file, its Merkle construction is stated in the file, and it is signed with a new seal key pair generated on 2026-12-17 whose public keys are in `keys/identity.json`.

`MANIFEST.tsv` and `signatures/` add SHA-256, SHA3-384 and BLAKE3 for every file, with Ed25519, ML-DSA-65, SLH-DSA-SHA2-128f and composite signatures, a salted RFC 6962 root for per-file proofs, and OpenTimestamps proofs. Check with `node signatures/verify.mjs ../proofbundle` after cloning https://github.com/proofbundle/proofbundle.

## Layout

```
primitives/NN-category/NNN-name.js   one module per catalog entry, in document order
src/core/                            from-scratch implementations (sha2, keccak, hmac, hkdf, encoding)
vectors/<category>/<slug>.vectors.json    ground-truth / adversarial / hostile vectors
verify/verify.mjs                    seal check -> signature check -> vector run
verify/sign.mjs                      keygen | sign | verify (Ed25519 + ECDSA-P256)
SEAL.json                            per-file sha256/sha384/sha3-384/blake3 + four merkle roots
SEAL.sig.json                        dual signatures over SEAL.json
ORDER.tsv                            directory order and entry counts
```

## Every module carries its provenance

```js
export const META = { name, slug, category, ordinal, section, family, outputBits,
                      catalogStatus, catalogPage, sourceLines, catalogPdfSha256 };
```

`sourceLines` points at the exact lines of `catalog/tor-doc.txt` the entry was read
from, so any claim can be re-derived from the PDF without trusting this parser.

## Verification

```
node repo/verify/verify.mjs
```

Three gates, in order:

1. **Seal.** Every file is re-hashed and compared with `SEAL.json`. A single byte
   of difference, or a file present but not in the seal, aborts with exit 2 before
   any vector runs.
2. **Signatures.** Ed25519 and ECDSA-P256 over the exact bytes of `SEAL.json`.
   Failure exits 3.
3. **Vectors.** Only modules exporting `IMPLEMENTED = true` are exercised. Exit 1
   on any failure.

Triple-hybrid: every file is committed in SHA-256, SHA-384, SHA3-384 and BLAKE3,
with a separate merkle root per family. Node has no BLAKE3, so the BLAKE3 leg is
computed by `2026-11-18_seal.py` (python blake3) and marked as such rather than
silently skipped.

## Vector classes

| class | what it is | what failure means |
|---|---|---|
| ground-truth | published expected values, quoted from FIPS 180-4 / FIPS 202 | the implementation is wrong |
| adversarial | padding-boundary lengths, all-zero/all-one fills, long messages; expectations **derived** from Node/OpenSSL and labelled as derived, never quoted | the implementation mishandles a boundary |
| hostile | malformed hex, odd-length hex, 1 MiB fill, distinctness control | the interface fails open, or stalls |

Ground-truth and derived values are never mixed silently: every vector names its
`source.document` and says whether it is quoted or derived.

## Conformance

`verify/conformance/` runs the operator's `PB-CONFORMANCE-1.0.0` definition (17,822 cases,
45 verdict codes) through the ProofBundle client's own `verify_bundle`, and reports what
came back.

```
node repo/verify/conformance/run_conformance.mjs --out <dir>
```

Result of 2026-11-18: **17,822 of 17,822 pass, 0 fail, all 45 codes reached** — against
client build `2047b90c…`, which is a later rebuild than the `7602f2aa…` build the
2026-11-02 note certifies. `REPORT.md` states which build the result belongs to, the two
places the harness had to adapt (realm, and `now` as epoch ms rather than ISO), and — more
importantly — that **294 of the 311 registry entries in this repo have no case in that
definition at all**, because the definition predates every KEM, MAC, AEAD, stream cipher,
curve, commitment and PQ signature here. `COVERAGE-GAP.tsv` is the per-entry mapping.

Conformance is never quoted as coverage in this repo, and a green run here is not evidence
about any primitive the definition does not exercise.

## Known defects and process failures

`ERROR-LEDGER.md` lists every defect introduced while building this repo, how each was
caught, and which claims were retracted. It ships with the seal on purpose: a suite
that only publishes PASS hides its own history.
