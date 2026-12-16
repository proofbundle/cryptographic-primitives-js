# ADOPTED-INDEX.md — byte-for-byte adoption of the five crypto implementation families

Written 2026-11-18 by lane `clinepass-adopt` (ClinePass), on the operator's instruction
"task_0001 — do the adoption now". Everything here was measured in this session; no
figure is carried over from the census without saying so.

Write paths used, and only these: `repo/adopted/` and
`<host path>`. Nothing else in `repo/` was written by this
lane. The seal, sign and audit scripts were **not** run.

Per-file evidence for everything below: `ADOPTED-PROVENANCE.tsv` (1,767 data rows,
10 columns).

---

## 1. What was adopted

| family | source path used | files | bytes | digest-identical | mismatched |
|---|---|---:|---:|---:|---:|
| A | `<host path>` | 57 | 445,138 | 57 | 0 |
| B | `<host path>` (recursive, `conformance/` included) | 25 | 377,846 | 25 | 0 |
| C | `<host path>` (recursive) | 1,607 | 18,404,888 | 1,607 | 0 |
| D | — **not adopted, see §4** | 0 | 0 | 0 | 0 |
| E | `<host path>` + `.../generated-tables/crypto/` | 78 | 751,102 | 78 | 0 |
| **total** | | **1,767** | **19,978,974** | **1,767** | **0** |

All 1,767 adopted files are digest-identical to their source. No row has
`identical=NO`; no family was stopped for a mismatch; no source path was missing.

Distinct content: 1,767 files carry **1,557 distinct SHA-256 digests** — 133 digest
groups contain more than one path, 343 files sit in those groups. That is the
preserved-copy collapse the census predicted (E is a byte-identical copy of A's tree;
C nests the family B tree; B itself ships `keccak(1).mjs` and `mlkem(1).mjs`).

### Family A — 57 files
34 non-test modules + 23 `t_*.mjs` test harnesses. The `*.mjs` glob was applied
literally, so this is all 57 `.mjs` in the directory. **Not copied** because the glob
did not name them: `MANIFEST.json`, `README.md`, `ref_vectors.json`, and the 17
`*.mjs.ots` + 17 `*.mjs.ots.bak` OpenTimestamps proofs that sit beside the modules —
see §6, finding 3.

### Family B — 25 files
12 modules (`blake2`, `blake3`, `ecdsa`, `ed25519`, `hmac`, `keccak`, `mldsa`,
`mlkem`, `sha256`, `sha512`, plus the duplicate downloads `keccak(1).mjs` and
`mlkem(1).mjs`) + 8 `*.test.mjs` harnesses + 5 conformance files (`vectors.json`,
`RESULTS.json`, `LINEAGE.json`, `t_conformance.mjs`, `t_lineage.mjs`).

Boundary decision, stated so it can be reviewed: the family's *census location* is
`crypto_core_active/crypto-core/`, and the conformance directory named in the brief is
`crypto-core/conformance/`. I adopted that subtree. I did **not** adopt the parent
`crypto_core_active/` directory, which also holds `node_modules/` (60 packages),
`session-transcript-full.txt` (5,147,795 B), a Windows `.lnk`, agent worklogs and
`proofbundle-crypto-core.html` — none of it crypto module source. If the intent was the
whole parent directory, say so and it is one more copy; nothing was deleted.

### Family C — 1,607 files
One archive tree, `crypto_core_from_scratch_20260727/`: 1,419 vendored npm files
(`node_modules/`, third-party packages such as `@csstools/css-color`,
`@asamuzakjp/css-color`), 62 `.mjs` modules (nested copies of the family B tree plus a
`crypto_core_from_scratch_copy/`), agent worklog/identity JSON, a nested `.git`
directory, licences, and `AUTO_TRANSFER.ps1`. Copied whole, as instructed.

Location note: the brief says locate C from the path listings. The census's shorthand
`raid2tb/Crypto_Accumulation_Algorithms/crypto_core_archive/` resolves to
`<host path>` — **that mount is empty** (root-owned, 2 entries, no
such directory). The tree itself is on the RAID image mount at
`<host path>`, which is what `r8_raid-image.tsv` indexes and what
I copied from. This is the volume the census calls `raid2tb-data`; it is not a
substitute copy.

Count note: `r8_raid-image.tsv` holds 1,608 rows whose path contains
`Crypto_Accumulation_Algorithms/crypto_core_archive/`, but only **1,607** are under this
tree; the 1,608th is under `INVESTIGATION_RESULTS_20260919/` and belongs to no family.

### Family E — 78 files
`claims/crypto/` and `generated-tables/crypto/`, 39 files each (36 `.mjs` +
`MANIFEST.json` + `README.md` + `ref_vectors.json`); the two directories have identical
size totals. All 36 `.mjs` in `claims/crypto/` — modules and test harnesses — are
byte-identical to family A's same-named files, verified by `sha256sum` comparison
rather than by name.

---

## 2. Method — exact commands

No `find` was run over any FUSE volume. Locations came from
`<host path>` and its per-volume lists, and from the
estate implementation census (actual path
`repo/census/2026-11-18_estate-implementations.tsv`, 23,366 data rows — the path in the
brief, `2026-11-18_ESTATE-IMPLEMENTATIONS.tsv` at job root, does not exist).

Family C's 1,607 relative paths were produced from the listing, not from a walk:

```
P='<host path>'
LC_ALL=C grep -F "$P" $D/r8_raid-image.tsv | cut -f1 | sed "s|^$P||" | LC_ALL=C sort
```

Each file was then copied and both sides digested in one pass
(`<host path>`):

```
ssh=$(sha256sum -- "$src" | cut -d' ' -f1)
mkdir -p -- "$dst/$(dirname -- "$rel")"
cp -p -- "$src" "$dst/$rel"
ash=$(sha256sum -- "$dst" | cut -d' ' -f1)
bytes=$(stat -c %s -- "$dst"); mt=$(stat -c %y -- "$src")
identical = (ssh == ash)
```

`cp -p` only: permissions and timestamps preserved, no rewriting, no reformatting. No
file was skipped, and `problems` was 0 for every family (A 57/57, B 25/25, C 1,607/1,607,
E 78/78). Copy timestamps in the provenance file run 17:44:41Z–17:45:32Z.

Keyfile screen before copying: `grep -c -F <prefix>` against
`2026-11-01_cls-keyfile_opus55-cc.tsv` for all five source trees returned **0** matches
for every prefix. No file named in the keyfile listing was opened, printed or copied.
(Only match *counts* were read, not paths.)

---

## 3. Catalog coverage — what these modules implement or touch

Catalog measured this session from `catalog/primitives.tsv`: **311 rows, 305 distinct
names**, with 6 names repeated (`Blowfish`, `Dual_EC_DRBG`, `ECDSA`, `MD5`,
`OpenTimestamps`, `curves`). The "305" in the brief is confirmed.

### How the count was made

1. Take the 305 distinct catalog names as the denominator.
2. For each adopted module, read its own `export` lines (`grep -h -o 'export ...'`) and,
   for family A, the family `README.md`; for family B, its conformance `vectors.json`
   families and `RESULTS.json`.
3. Count a catalog name only when a module's export surface exposes that named
   primitive **and** the name matches a catalog entry exactly as the catalog prints it.
4. Add names exercised by a conformance corpus only when the corpus families for them
   are recorded as run-and-passed in `RESULTS.json`. `ecdsa-secp256k1-*` are recorded
   as *unsupported*, so `secp256k1` is **not** counted.
5. Union across families A ∪ B ∪ C ∪ E.

### Per-family result

| family | catalog names covered | modules that carry them |
|---|---:|---|
| A | **31** | 34 modules incl. aes, aes-gcm-siv, aes-keywrap, blake2, blake3, cshake, chacha20-poly1305, ecdsa, ed25519, ed448, hkdf, hmac, keccak, keccak-raw, kmac, mldsa, mlkem, pbkdf2, rsa-pkcs1-v15-verify, scrypt, sha256, sha512, slh-dsa, x25519, x448, hybrids, confidential, aibom* |
| B | 16 | blake2, blake3, ecdsa, ed25519, hmac, keccak, keccak(1), mldsa, mlkem, mlkem(1), sha256, sha512 |
| C | 15 | same as B minus `hmac.mjs` (C's archive predates it), plus nested copies |
| E | 20 | A's subset: sha256, sha512, blake2, blake3, keccak, keccak-raw, hkdf, pbkdf2, ecdsa, ed25519, x25519, mldsa |
| **union A∪B∪C∪E** | **31** | — |
| union + corpus-exercised `P-256` | **32 of 305** | A's set + `P-256` via B's `ecdsa.mjs` and conformance families `ecdsa-p256-public`, `ecdsa-p256-sign` (ran, passed) |

31 covered by module; 32 counting `P-256` as *touched* (conformance-exercised only, not
a P-256-specific module); 273 of the 305 names are touched by nothing in this directory
(274 if only module-carried names count).

The 31 module-covered names:

`AES-256 (Rijndael)`, `AES-GCM-SIV`, `BLAKE2b`, `BLAKE2s`, `BLAKE3`,
`BLAKE3 keyed mode`, `CTR`, `ChaCha20`, `ChaCha20-Poly1305`, `ECDSA`, `Ed25519`,
`Ed448`, `HKDF`, `Keccak-256`, `ML-DSA-87`, `PBKDF2`, `Poly1305`,
`RSASSA-PKCS1-v1_5`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-224`, `SHA3-256`,
`SHA3-384`, `SHA3-512`, `SHAKE128`, `SHAKE256`,
`SLH-DSA limited-signature parameter sets`, `X25519`, `X448`, `scrypt`.

Family A/B surface difference worth recording: `SHA3-224` is covered by A and E only.
A's `keccak.mjs` exports `sha3_224`; B's does not (`keccakF1600`, `sha3_256`, `sha3_384`,
`sha3_512`, `shake128`, `shake256`).

### Implemented here but carrying no exact catalog name (not counted)

| module | implements | why not counted |
|---|---|---|
| `mlkem.mjs` (A, B) | ML-KEM-512/768/1024, FIPS 203 | catalog has only the hybrids `mlkem768x25519` and `X25519MLKEM768 (hybrid)`; no plain ML-KEM entry |
| `cshake.mjs` (A, E) | cSHAKE128/256 | catalog has SHAKE128/SHAKE256, not cSHAKE |
| `kmac.mjs` (A, E) | KMAC128/256 | no KMAC entry in the catalog |
| `hmac.mjs` (A, B, E) | HMAC-SHA256/384/512, HMAC-SHA3 | no HMAC entry in the catalog (only `example AES-CBC with HMAC-SHA-256)`) |
| `aes-keywrap.mjs` (A) | AES key wrap / wrap-pad, RFC 3394/5649 | no key-wrap entry in the catalog |
| `hybrids.mjs` (A) | generic hybrid KEM/signature combiner | catalog names specific hybrids only |
| `confidential.mjs` (A, E) | bespoke SHAKE256-keystream + encrypt-then-MAC envelope | not a catalogued construction; the family README itself calls it "we rolled our own AEAD" |

If those seven were admitted on a looser rule the number would be higher — that is why
the counting rule is spelled out above. `ML-KEM` is the significant one: three of the
four adopted families carry it and the catalog cannot name it.

---

## 4. Family D — NOT adopted (deliberate stop, not a missing path)

The path exists; I did not copy it. Reason: size and disk, measured, not estimated.

`<host path>`
per the 2026-11-01 images-a inventory (`zgrep` over the census `.tsv.gz`, no walk):

- **81,301 entries: 79,412 regular files, 1,830 directories, 59 symlinks**
- **10,324,041,027 bytes of regular-file content (9.62 GiB)**; directory entry sizes add
  12,238,848 B and symlinks 8,304 B, so all 81,301 rows total 10,336,288,179 B

| subdirectory | files | bytes |
|---|---:|---:|
| `crypto_consolidation_2026-08-15` | 74,925 | 6,950,978,325 |
| `pb_chunk_upload` | 6 | 2,851,079,706 |
| `crypto_consolidation_2026-08-17` | 22 | 451,333,805 |
| `crypto_core_active` | 1,617 | 18,408,909 |
| `crypto_core_archive` | 1,607 | 18,404,888 |
| `claude-from-temp-20260802-020341` | 459 | 16,875,598 |
| `proofbundle-deploy` | 265 | 5,988,425 |
| `proofbundle-public-from-temp-20260802-020147` | 252 | 5,408,131 |
| `Users<account>proofbundle-public-from-temp-20260802-020147` | 253 | 5,317,152 |
| `track_b_consolidated` | 6 | 246,088 |

Context that decided it: `/` (`/dev/nvme0n1p2`, where `repo/` lives) is **117 G, 103 G
used, 13 G free, 89 % full**. Copying D would consume 9.62 GiB of that remaining 13 GiB
and add 79,412 files plus 158,824 SHA-256 passes over an IMAGES-A FUSE mount, leaving
roughly 3.4 GiB free on a filesystem other lanes of this job are still writing to. That
is a risk I should not take on the operator's behalf, so the family is held at zero
files rather than partially copied — no partial substitution was made.

Two supporting observations:

- **Disk state changed after the measurement.** At 09:52 local the same filesystem read
  **17 G free (86 % used)** — other lanes released space during this session. So the
  headroom argument above is weaker now than when family D was held: a full copy would
  currently leave roughly 7.4 GiB free rather than 3.4 GiB. The stop stands only until
  the scope question in the last paragraph is answered, not because the copy has become
  impossible.
- D is largely duplicate content: its `crypto_core_archive` is **1,607 files / 18,404,888 B
  — the same file count and byte total as family C**, and its `crypto_core_active` is the
  family B tree. 76,953 of its 79,412 files (10.25 of its 10.32 GB of content) are the
  2026-08 consolidation dumps and `pb_chunk_upload`; all 59 of its symlinks are inside
  `crypto_consolidation_2026-08-15`.
- Step 1 of the brief lists `{A,B,C,E}` for directory creation and omits D, while step 2
  says to copy C **and D**. The two steps disagree. I followed step 1's set (D has no
  directory) and stopped D, rather than inventing a scope.

To proceed, one decision is needed. Either (a) authorise the full 9.62 GiB / 79,412-file
copy, or (b) authorise the module-bearing subtrees only — `crypto_core_active`,
`crypto_core_archive`, `claude-from-temp-*`, `proofbundle-deploy`,
`proofbundle-public-from-temp-*`, `Users<account>…`, `track_b_consolidated` = **4,459
files / 70,649,191 B (67.4 MiB); none of those subtrees contains a symlink** — and say
which. The census's own definition of family D is "1,039 basenames" of implementation
modules, which matches (b)'s shape, not (a)'s.

---

## 5. Numbers that disagree with the brief or the census

Measured on disk this session:

| claim | source | measured | note |
|---|---|---|---|
| Family A "23 modules per the census" | brief, census MD §"families" | **57 `.mjs`**: 34 non-test modules + 23 test harnesses | the census's 23-name list is stale: it names `vault-stream` and `x25519` but omits `aes.mjs`, `aes-gcm-siv.mjs`, `aes-keywrap.mjs`, `chacha20-poly1305.mjs`, `ed448.mjs`, `hybrids.mjs`, `rsa-pkcs1-v15-verify.mjs`, `scrypt.mjs`, `slh-dsa.mjs`, `ecdsa.der-strict-20261115.mjs`, `x448.mjs` |
| Family B "11 modules" | brief, census MD | **25 files**: 12 modules (2 of them duplicate downloads) + 8 tests + 5 conformance | census counted 9 modules + 2 conformance harnesses; `hmac.mjs` (added 2026-11-08) is in neither count |
| Family C "866 basenames" | census MD | **1,607 files**, 1,077 distinct basenames, 62 `.mjs` | basename counts are not file counts; the tree is 1,419 vendored npm files plus modules |
| Family E "24 basenames" | census MD | **78 files** across 2 directories (39 each) | 36 non-test `.mjs` + 2 json + 1 md per directory |
| 311 catalog entries → "304 distinct" | census MD §Limits | **305 distinct** | the MD says 304 in Limits and 305 in its coverage table; 305 is correct, 6 names repeat |
| estate census TSV at job root | brief | actual file is `repo/census/2026-11-18_estate-implementations.tsv` (23,366 rows) | no `2026-11-18_ESTATE-IMPLEMENTATIONS.tsv` exists at job root |

---

## 6. Findings a reviewer should see before sealing

1. **`ML-KEM` is implemented here and is not catalogueable.** `mlkem.mjs` is present in
   A, B and E (and nested in C) with `ML-KEM-512/768/1024` parameters in the source. The
   catalog's only ML-KEM names are the hybrids `mlkem768x25519` and
   `X25519MLKEM768 (hybrid)`. The census already flagged this trap for the AI-BOM
   binding; it now also means a name-based coverage number understates PQC by two
   primitives (ML-KEM, and ML-DSA-44/65 which collapse into `ML-DSA-87`).
2. **`HMAC` and `KMAC` have no catalog entry at all.** Both are implemented in family A
   and HMAC in B and E. A "305-name coverage" metric cannot represent them.
3. **No timestamp proof was adopted.** Family A carries 17 `*.mjs.ots` proofs and 17
   `*.mjs.ots.bak` beside the modules; the brief's glob was `*.mjs`, so none were copied.
   They cover `aes`, `aes-gcm-siv`, `aes-keywrap`, `chacha20-poly1305`,
   `ecdsa.der-strict-20261115`, `ed448`, `scrypt`, `slh-dsa`, `x448` and eight of their
   test harnesses. The census notes the core implementation modules (blake3, ed25519,
   mlkem, mldsa) have no `.ots` at all. If adopted proofs are wanted, that is an
   additional copy and should be stated as such; do not read this directory as
   timestamped.
4. **`confidential.mjs` self-describes a bespoke AEAD.** Its README says the symmetric
   layer is "a SHAKE256 keystream with encrypt-then-MAC … not a standardized AEAD". The
   module is adopted because it is family source; nothing here endorses the construction.
5. **Family B's conformance corpus is a partial pass, not a clean bill.**
   `RESULTS.json`: 96 pass, 0 fail, **44 unsupported**, and the unsupported set includes
   `aes-block`, `aes-128-ctr`, `aes-256-ctr`, `chacha20*`, `poly1305`, `x25519`,
   `x25519-public`, `kex-x25519-hkdf`, `hmac-drbg`, `rng-quality` and
   `ecdsa-secp256k1-sign/verify`. The census's separate point stands: `*.test.mjs`
   harnesses assert determinism and round-trips, not NIST KATs.
6. **Family C carries agent identity and worklog records** (`*_agent_identity.json`,
   `*_agent_worklog*.json`, AI-BOM JSON) and a nested `.git`. They are part of the
   archive tree and were copied as-is. None of them is named in the keyfile listing
   (screen: 0 matches on the tree prefix). If the custody repo is not the place for
   identity records, that is a scoping decision to make before sealing.
7. **Other lanes wrote to `repo/` during this window.** Between 17:42Z and 17:48Z,
   `repo/verify/conformance/*` and `repo/SEAL.sig.json.ots*` changed — not by this lane
   (this lane holds no seal/sign/audit authority and ran none of them). My writes are
   confined to `repo/adopted/`: copies 17:44:41Z–17:45:32Z, then this index and
   `ADOPTED-PROVENANCE.tsv`.

---

## 7. Limits of this index

- Roles and catalog names are read from **export lines, README text and conformance
  metadata** — what a module names, not what it computes. Nothing here says an
  implementation is correct. The census's cross-check (BLAKE3 and SHA-256 agreeing on
  4+4 inputs) is the only execution evidence carried in the estate, and it is not
  repeated here.
- Family C's vendored npm tree and family B's `node_modules/`-equivalent payloads were
  copied, not audited.
- `LINEAGE.json` (52,891 B) and `vectors.json` contents were read only at the level of
  key names and counts (145 vectors, 36 families, 96 derived / 49 KAT, 36 family labels).
- Byte totals are `stat -c %s` sums of adopted files; they exclude directory overhead and
  match `du -sb` on each family directory exactly.
- Not run, by instruction: `2026-11-18_seal.py`, `2026-11-18_audit.py`, any signing.
  `repo/SEAL.json` and `repo/SEAL.sig.json` are untouched and remain stale with respect
  to this directory.
