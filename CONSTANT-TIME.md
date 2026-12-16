# Constant-time status

## The claim this repository makes

**Constant-time disciplined, not constant-time guaranteed.** Every number below
was measured against vectors; none of it was measured against a stopwatch.

JavaScript cannot supply a timing guarantee. V8 compiles hot code with its own
scheduling, `BigInt` allocates variable-length heap objects, and GC pauses are
observable by anything sharing the process. A C or Rust implementation can be
checked with ctgrind/valgrind and a JS one cannot. Anyone telling you a JS
crypto library is constant-time is describing intent, not a property.

## What has actually been done

| area | change | why it matters |
|---|---|---|
| `src/core/ct.mjs` | mask-based select, swap, byte equality | primitives for branch-free code |
| X25519 | ladder uses `ctSelectBig` instead of `if (swap) [x2,x3]=[x3,x2]` | the swap bit is secret |
| edwards25519 `mul` | fixed 256 iterations, add-then-select | loop count and branch pattern no longer depend on the scalar |
| RSA `modexp` | square-and-multiply-always with masked select | the private exponent was driving a branch |
| `src/core/aesct.mjs` | table-free S-box: a^254 via `gmul`, then affine | removes the classic secret-indexed S-box lookup |
| RSA verify paths | `diff |=` accumulation, no early exit | a compare that stops on first difference leaks position |

## What is still not constant-time

- **AES via `aes.mjs`** (used by GCM/CMAC) still reads the S-box table. `aesct.mjs`
  is correct and tested but not yet wired into the mode code.
- **Poly1305** uses `BigInt` with value-dependent branches in the reduction.
- **P-256 / secp256k1 / P-384 / P-521** use affine BigInt arithmetic with
  `inv()` (extended Euclid) — variable time in the scalar.
- **PBKDF2 / scrypt** are fine in the branch sense; their cost is data-independent.
- Everything else was written for vector correctness first.

## What a real constant-time claim would require

1. A runtime with a timing model, or hand-reviewed assembly.
2. ctgrind/valgrind (C) or `dudect` style statistical tests with enough samples
   to bound the leak, run on the target hardware.
3. Constant-time primitives at the lowest level: 32/64-bit words, no allocation,
   no data-dependent memory access — which a garbage-collected language cannot promise.

Until then, every module in this repo should be read as *correct* and, where
listed above, *disciplined* — not as *safe against a timing attacker*.
