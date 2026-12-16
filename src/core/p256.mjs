// SPDX-License-Identifier: AGPL-3.0-or-later
// NIST P-256 with ECDSA and RFC 6979 deterministic nonces, from scratch.
// Affine point arithmetic with BigInt: one modular inverse per addition, slower
// than Jacobian but each step is one line of SEC 1 / FIPS 186-4.
import { sha256 } from './sha2.mjs';
import { hmac } from './hmac.mjs';

const P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const A = P - 3n;
const B = BigInt('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b');
const GX = BigInt('0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296');
const GY = BigInt('0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');
const G = { x: GX, y: GY };

const mod = (a, m = P) => { const r = a % m; return r >= 0n ? r : r + m; };
function pow(b, e, m = P) { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = mod(r * b, m); b = mod(b * b, m); e >>= 1n; } return r; }
const inv = (a, m = P) => pow(a, m - 2n, m);

const INF = null;
function add(p, q) {
  if (!p) return q;
  if (!q) return p;
  if (p.x === q.x) {
    if (mod(p.y + q.y) === 0n) return INF;         // point at infinity
    const l = mod((3n * p.x * p.x + A) * inv(2n * p.y));
    const x = mod(l * l - 2n * p.x);
    return { x, y: mod(l * (p.x - x) - p.y) };
  }
  const l = mod((q.y - p.y) * inv(q.x - p.x));
  const x = mod(l * l - p.x - q.x);
  return { x, y: mod(l * (p.x - x) - p.y) };
}

function mul(k, p) {
  let r = INF, q = p;
  let e = k;
  while (e > 0n) { if (e & 1n) r = add(r, q); q = add(q, q); e >>= 1n; }
  return r;
}

const bytesToBig = (b) => BigInt('0x' + (Buffer.from(b).toString('hex') || '0'));
function bigToBytes(x, n = 32) {
  let h = x.toString(16).padStart(2 * n, '0');
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = parseInt(h.substr(2 * i, 2), 16);
  return out;
}
function cat(...parts) {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const o = new Uint8Array(n); let i = 0;
  for (const p of parts) { o.set(p, i); i += p.length; }
  return o;
}

/** RFC 6979 §3.2 nonce generation for ECDSA over P-256 with SHA-256. */
export function rfc6979Nonce(privScalar, digest) {
  const x = bigToBytes(privScalar, 32);
  const h1 = bigToBytes(bytesToBig(digest) % N, 32);
  let V = new Uint8Array(32).fill(1), K = new Uint8Array(32);
  const hmac256 = (k, m) => hmac(sha256, 64, k, m);
  K = hmac256(K, cat(V, new Uint8Array([0]), x, h1));
  V = hmac256(K, V);
  K = hmac256(K, cat(V, new Uint8Array([1]), x, h1));
  V = hmac256(K, V);
  for (;;) {
    V = hmac256(K, V);
    const k = bytesToBig(V);
    if (k >= 1n && k < N) return k;
    K = hmac256(K, cat(V, new Uint8Array([0])));
    V = hmac256(K, V);
  }
}

export function publicKey(privScalar) {
  const Q = mul(privScalar, G);
  return { x: Q.x, y: Q.y };
}

/** ECDSA sign (FIPS 186-4 §6.4) with deterministic k. Returns {r, s}. */
export function sign(privScalar, message) {
  if (privScalar <= 0n || privScalar >= N) throw new Error('ECDSA: private scalar out of range');
  const digest = sha256(message);
  const e = bytesToBig(digest);
  const k = rfc6979Nonce(privScalar, digest);
  const R = mul(k, G);
  const r = mod(R.x, N);
  if (r === 0n) throw new Error('ECDSA: r == 0');
  const s = mod(inv(k, N) * (e + r * privScalar), N);
  if (s === 0n) throw new Error('ECDSA: s == 0');
  return { r, s, e, k };
}

export function verify(Q, message, r, s) {
  if (r <= 0n || r >= N || s <= 0n || s >= N) return false;
  const e = bytesToBig(sha256(message));
  const w = inv(s, N);
  const u1 = mod(e * w, N), u2 = mod(r * w, N);
  const X = add(mul(u1, G), mul(u2, Q));
  if (!X) return false;
  return mod(X.x, N) === r;
}

export const params = { P, N, A, B, G };
export { bigToBytes, bytesToBig };
