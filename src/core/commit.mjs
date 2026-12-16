// SPDX-License-Identifier: AGPL-3.0-or-later
// Hash-based commitment (hiding + binding) and Shamir secret sharing over GF(2^8).
import { sha256 } from './sha2.mjs';
import { gmul } from './aesct.mjs';

const cat = (...ps) => { const n = ps.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let i = 0; for (const p of ps) { o.set(p, i); i += p.length; } return o; };

/** commit = H(nonce || message). Binding rests on preimage resistance of H,
 *  hiding on the nonce being uniform and secret until reveal. */
export function commit(message, nonce) {
  if (nonce.length !== 32) throw new Error('commitment: nonce must be 32 bytes (this is what makes it hiding)');
  return sha256(cat(nonce, message));
}

export function verifyCommitment(message, nonce, commitment) {
  const got = commit(message, nonce);
  let d = 0;
  for (let i = 0; i < got.length; i++) d |= got[i] ^ commitment[i];
  return d === 0;
}

// ---- Shamir over GF(2^8): shares are (x, y) byte pairs, x in 1..255 ----
export function shamirSplit(secret, k, n, rand) {
  if (k < 1 || n < 1 || k > n || n > 255) throw new Error('Shamir: need 1 <= k <= n <= 255');
  if (!rand || rand.length < k - 1) throw new Error('Shamir: need k-1 random coefficient bytes');
  return [...secret].map((byte, idx) => {
    const coeffs = [byte];
    for (let i = 0; i < k - 1; i++) coeffs.push(rand[(idx * (k - 1) + i) % rand.length]);
    const shares = [];
    for (let x = 1; x <= n; x++) {
      let y = 0, xp = 1;
      for (const c of coeffs) { y ^= gmul(c, xp); xp = gmul(xp, x); }
      shares.push([x, y]);
    }
    return shares;
  });
}

export function shamirCombine(shares) {
  // Lagrange interpolation at x = 0 over GF(2^8).
  if (shares.length < 1) throw new Error('Shamir: no shares');
  const xs = shares.map((s) => s[0]);
  if (new Set(xs).size !== xs.length) throw new Error('Shamir: duplicate x coordinates');
  let acc = 0;
  for (let i = 0; i < shares.length; i++) {
    let num = 1, den = 1;
    for (let j = 0; j < shares.length; j++) {
      if (i === j) continue;
      num = gmul(num, shares[j][0]);
      den = gmul(den, shares[i][0] ^ shares[j][0]);
    }
    acc ^= gmul(shares[i][1], gmul(num, ginv8(den)));
  }
  return acc;
}

/** inverse in GF(2^8) via a^254, table-free */
function ginv8(a) {
  if (a === 0) throw new Error('GF(2^8): inverse of zero');
  let r = 1, b = a;
  for (let i = 0; i < 8; i++) {
    if ((254 >> i) & 1) r = gmul(r, b);
    b = gmul(b, b);
  }
  return r;
}
