// SPDX-License-Identifier: AGPL-3.0-or-later
// Curve25519 (X25519, RFC 7748) and edwards25519 (Ed25519, RFC 8032), from
// scratch over BigInt field arithmetic. Clarity over speed: every operation maps
// to one line of the RFC.
import { sha512 } from './sha2.mjs';
import { ctSelectBig, ctSelectPoint, ctMask } from './ct.mjs';

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = mod(-121665n * inv(121666n));
const D2 = mod(2n * D);
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

function mod(a) { const r = a % P; return r >= 0n ? r : r + P; }
function pow(b, e) { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n; } return r; }
function inv(a) { return pow(a, P - 2n); }

function leToBig(bytes) { let x = 0n; for (let i = bytes.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(bytes[i]); return x; }
function bigToLe(x, n = 32) { const o = new Uint8Array(n); for (let i = 0; i < n; i++) { o[i] = Number(x & 0xffn); x >>= 8n; } return o; }

// ---------- X25519 (Montgomery ladder, RFC 7748 §5) ----------
export function x25519(scalar, uBytes) {
  if (scalar.length !== 32) throw new Error('X25519: scalar must be 32 bytes');
  if (uBytes.length !== 32) throw new Error('X25519: u-coordinate must be 32 bytes');
  const k = Uint8Array.from(scalar);
  k[0] &= 248; k[31] &= 127; k[31] |= 64;
  const kn = leToBig(k);
  const u = Uint8Array.from(uBytes); u[31] &= 127;
  const x1 = mod(leToBig(u));
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
  const A24 = 121665n;
  for (let t = 254; t >= 0; t--) {
    const kt = (kn >> BigInt(t)) & 1n;
    swap ^= kt;
    {
      const m = ctMask(swap);
      const nx2 = ctSelectBig(m, x3, x2, 255), nx3 = ctSelectBig(m, x2, x3, 255);
      const nz2 = ctSelectBig(m, z3, z2, 255), nz3 = ctSelectBig(m, z2, z3, 255);
      x2 = nx2; x3 = nx3; z2 = nz2; z3 = nz3;
    }
    swap = kt;
    const A = mod(x2 + z2), AA = mod(A * A);
    const B = mod(x2 - z2), BB = mod(B * B);
    const E = mod(AA - BB);
    const C = mod(x3 + z3), Dd = mod(x3 - z3);
    const DA = mod(Dd * A), CB = mod(C * B);
    x3 = mod((DA + CB) * (DA + CB));
    z3 = mod(x1 * mod((DA - CB) * (DA - CB)));
    x2 = mod(AA * BB);
    z2 = mod(E * mod(AA + A24 * E));
  }
  {
    const m = ctMask(swap);
    const nx2 = ctSelectBig(m, x3, x2, 255), nz2 = ctSelectBig(m, z3, z2, 255);
    x2 = nx2; z2 = nz2;
  }
  return bigToLe(mod(x2 * inv(z2)));
}

export const x25519Base = (scalar) => x25519(scalar, (() => { const b = new Uint8Array(32); b[0] = 9; return b; })());

// ---------- edwards25519 group (RFC 8032 §5.1) ----------
// Extended coordinates (X:Y:Z:T) with x = X/Z, y = Y/Z, x*y = T/Z.
const IDENTITY = { X: 0n, Y: 1n, Z: 1n, T: 0n };

function add(p, q) {
  const a = mod((p.Y - p.X) * (q.Y - q.X));
  const b = mod((p.Y + p.X) * (q.Y + q.X));
  const c = mod(p.T * D2 * q.T);
  const d = mod(2n * p.Z * q.Z);
  const e = mod(b - a), f = mod(d - c), g = mod(d + c), hh = mod(b + a);
  return { X: mod(e * f), Y: mod(g * hh), T: mod(e * hh), Z: mod(f * g) };
}

function mul(scalar, point) {
  // Fixed 256 iterations, add then select: no branch on any scalar bit and no
  // early exit, so the iteration count does not depend on the secret.
  let q = IDENTITY, p = point;
  for (let i = 0n; i < 256n; i++) {
    const bit = (scalar >> i) & 1n;
    q = ctSelectPoint(ctMask(bit), add(q, p), q);
    p = add(p, p);           // p doubles, so ascending bits attach the right weight
  }
  return q;
}

function recoverX(y, sign) {
  const yy = mod(y * y);
  const u = mod(yy - 1n), v = mod(D * yy + 1n);
  let x = mod(mod(u * pow(v, 3n)) * pow(mod(u * pow(v, 7n)), (P - 5n) / 8n));
  const vx2 = mod(v * x * x);
  if (vx2 !== u) {
    if (vx2 === mod(-u)) x = mod(x * SQRT_M1);
    else return null;
  }
  if (Number(x & 1n) !== sign) x = P - x;
  return x;
}

function encodePoint(p) {
  const zinv = inv(p.Z);
  const x = mod(p.X * zinv), y = mod(p.Y * zinv);
  const out = bigToLe(y, 32);
  if (Number(x & 1n)) out[31] |= 0x80;
  return out;
}

function decodePoint(bytes) {
  if (bytes.length !== 32) return null;
  const b = Uint8Array.from(bytes);
  const sign = b[31] >> 7; b[31] &= 0x7f;
  const y = leToBig(b);
  if (y >= P) return null;
  const x = recoverX(y, sign);
  if (x === null) return null;
  return { X: x, Y: y, Z: 1n, T: mod(x * y) };
}

const BY = mod(4n * inv(5n));
const BX = recoverX(BY, 0);
const BASE = { X: BX, Y: BY, Z: 1n, T: mod(BX * BY) };

export function ed25519PublicKey(seed) {
  if (seed.length !== 32) throw new Error('Ed25519: seed must be 32 bytes');
  const hh = sha512(seed);
  const a = clampScalar(hh.subarray(0, 32));
  return encodePoint(mul(a, BASE));
}

function clampScalar(b) {
  const a = Uint8Array.from(b);
  a[0] &= 248; a[31] &= 127; a[31] |= 64;
  return leToBig(a);
}

function expand(seed) {
  const hh = sha512(seed);
  return { a: clampScalar(hh.subarray(0, 32)), prefix: hh.subarray(32, 64) };
}

function sha512Int(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const buf = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return leToBig(sha512(buf)) % L;
}

export function ed25519Sign(seed, message) {
  const { a, prefix } = expand(seed);
  const A = encodePoint(mul(a, BASE));
  const r = sha512Int(prefix, message);
  const R = encodePoint(mul(r, BASE));
  const k = sha512Int(R, A, message);
  const S = (r + k * a) % L;
  const sig = new Uint8Array(64);
  sig.set(R, 0); sig.set(bigToLe(S, 32), 32);
  return sig;
}

export function ed25519Verify(publicKey, message, sig) {
  if (sig.length !== 64) return false;
  const A = decodePoint(publicKey);
  if (!A) return false;
  const R = decodePoint(sig.subarray(0, 32));
  if (!R) return false;
  const S = leToBig(sig.subarray(32, 64));
  if (S >= L) return false;
  const k = sha512Int(sig.subarray(0, 32), publicKey, message);
  const lhs = mul(S, BASE);
  const rhs = add(R, mul(k, A));
  const a = encodePoint(lhs), b = encodePoint(rhs);
  return a.every((v, i) => v === b[i]);
}
