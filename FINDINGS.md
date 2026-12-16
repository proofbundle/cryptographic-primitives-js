# findings — measured, reproducible

every entry: what fails, the command, the output. nothing here is an estimate.

## 1. chacha20-poly1305: correct ciphertext, wrong tag

class: self-consistent wrong-domain. the implementation encrypts per
rfc 7539 and computes a poly1305 tag that does not match the published
construction. it roundtrips against itself, passes its own tests, and fails
every conformant peer.

measured against wycheproof `chacha20_poly1305_test.json` /
`xchacha20_poly1305_test.json` (valid vectors, seal == published ct||tag):

| implementation | pass |
|---|---|
| chacha20poly1305__cdc0e4d6 | 2/256 |
| chacha20poly1305__85681a44 | 0/256 |
| chacha20poly1305__099b04a0 | 0/256 |
| chacha20poly1305__4f334cd8 | 2/256 |
| xchacha20poly1305__1402f76d | 0/246 |
| xchacha20poly1305__7adf8297 | 0/246 |
| xchacha20poly1305__46144759 | does not parse |
| chacha20poly1305__000ca57a | 256/256 |
| this repo, adopted/A/chacha20-poly1305.mjs | 256/256 |

hand check (rfc 7539 §2.8.2 vector): true tag
`1ae10b594f09e26a7e902ecbd0600691`; failing modules end
`...475887f27a7510db0fef8d49da7` — ciphertext identical, tag wrong.

## 2. lean sha-224 proofs tree fails its own known-answer test

repo: algo-sha-224 (lean 4 proofs tree, pinned toolchain).
its own KAT does not reduce: kernel evaluation of the sha-224 initial
state chain yields
`4d87efbb 2163479c 20e170bd eb8946da 11c7f47f a5b35ff0 5ae9405e`
where fips 180-4 requires `d14a028c 2a3a2bc9 476102bb 288234c4 15a2b01f 828ea62a`.
the `rfl` proof of the KAT cannot close; the tree's default build target
does not even build the library (`lake build` builds «test-all» only).

## 3. lean mlkem keccak: not the keccak permutation

file: algo-ml-kem-768 `mlkem768/MLKEM768/Keccak.lean`.
theta implemented as `A ⊕ Cx ⊕ Dx` where fips 202 specifies `A ⊕ Dx`.
the zero-state differential differs on all 25 lanes; the file additionally
never compiled (import placed after the module docstring). a sponge built on
this permutation passes self-consistent tests and matches no published
sha3/shake output — the same class as finding 1.

## 4. what does pass

- this repo: 2,112 files sealed, ed25519 + ecdsa p-256 signatures,
  612/612 vectors (`node verify/verify.mjs`, exit 0).
- algo-ml-kem-768 candidate tree (2026-10-11) keccak: 20 kernel-checked
  theorems over sha3-256/512, shake128/256, including rate boundaries.
- algo-sha-256, algo-sha-512 lean trees: full kernel differentials against
  published vectors, all match.

## reproduce

```
git clone https://github.com/proofbundle/cryptographic-primitives
cd cryptographic-primitives
node verify/verify.mjs
```

the failing modules and conformance tables are preserved with per-file
hashes and opentimestamps proofs; available on request.
