// SPDX-License-Identifier: AGPL-3.0-or-later
// Generic short-Weierstrass ECDSA + ECDH with RFC 6979 deterministic nonces, for
// secp256k1, P-384 and P-521. Same code path as p256.mjs, parameters swapped.
import { sha256, sha384, sha512 } from './sha2.mjs';
import { hmac } from './hmac.mjs';

const hex = (h) => BigInt('0x' + h);

export const CURVES = {
  secp256k1: {
    qlen: 256, hash: sha256, hLen: 32, hashName: 'sha256',
    p: (1n << 256n) - (1n << 32n) - 977n, a: 0n, b: 7n,
    n: hex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141'),
    Gx: hex('79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798'),
    Gy: hex('483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8'),
  },
  p384: {
    qlen: 384, hash: sha384, hLen: 48, hashName: 'sha384',
    p: hex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF'),
    a: hex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC'),
    b: hex('B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF'),
    n: hex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973'),
    Gx: hex('AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7'),
    Gy: hex('3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F'),
  },
  p521: {
    qlen: 521, hash: sha512, hLen: 64, hashName: 'sha512',
    p: (1n << 521n) - 1n, a: (1n << 521n) - 4n,
    b: hex('0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00'),
    n: hex('01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409'),
    Gx: hex('00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66'),
    Gy: hex('011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650'),
  },
};

const mod = (a, m) => { const r = a % m; return r >= 0n ? r : r + m; };
const inv = (a, m) => { let [old_r, r] = [mod(a, m), m]; let [old_s, s] = [1n, 0n]; while (r !== 0n) { const q = old_r / r; [old_r, r] = [r, old_r - q * r]; [old_s, s] = [s, old_s - q * s]; } return mod(old_s, m); };

function makeOps(c) {
  const add = (P, Q) => {
    if (!P) return Q; if (!Q) return P;
    if (P.x === Q.x) {
      if (mod(P.y + Q.y, c.p) === 0n) return null;
      const l = mod((3n * P.x * P.x + c.a) * inv(2n * P.y, c.p), c.p);
      const x = mod(l * l - 2n * P.x, c.p);
      return { x, y: mod(l * (P.x - x) - P.y, c.p) };
    }
    const l = mod((Q.y - P.y) * inv(Q.x - P.x, c.p), c.p);
    const x = mod(l * l - P.x - Q.x, c.p);
    return { x, y: mod(l * (P.x - x) - P.y, c.p) };
  };
  const mul = (k, P) => { let R = null, Q = P, e = k; while (e > 0n) { if (e & 1n) R = add(R, Q); Q = add(Q, Q); e >>= 1n; } return R; };
  return { add, mul };
}

function bytesToBig(b) { return BigInt('0x' + (Buffer.from(b).toString('hex') || '0')); }
function bigToBytes(x, n) { const h = x.toString(16).padStart(2 * n, '0'); const o = new Uint8Array(n); for (let i = 0; i < n; i++) o[i] = parseInt(h.substr(2 * i, 2), 16); return o; }

function bits2int(bytes, qlen) {
  const blen = bytes.length * 8;
  let v = bytesToBig(bytes);
  if (blen > qlen) v >>= BigInt(blen - qlen);
  return v;
}

function int2octets(x, rlen) { return bigToBytes(x, rlen); }
function bits2octets(bytes, c, rlen) { const z1 = bits2int(bytes, c.qlen); const z2 = z1 >= c.n ? z1 - c.n : z1; return int2octets(z2, rlen); }

function nonce(c, d, digest) {
  const rlen = Math.ceil(c.qlen / 8);
  const x = int2octets(d, rlen), h1 = bits2octets(digest, c, rlen);
  const prf = (k, m) => hmac(c.hash, c.hLen === 32 ? 64 : 128, k, m);
  let V = new Uint8Array(c.hLen).fill(1), K = new Uint8Array(c.hLen);
  const cat = (...ps) => { const n = ps.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let i = 0; for (const p of ps) { o.set(p, i); i += p.length; } return o; };
  K = prf(K, cat(V, new Uint8Array([0]), x, h1)); V = prf(K, V);
  K = prf(K, cat(V, new Uint8Array([1]), x, h1)); V = prf(K, V);
  for (;;) {
    V = prf(K, V);
    const k = bits2int(V, c.qlen);
    if (k >= 1n && k < c.n) return k;
    K = prf(K, cat(V, new Uint8Array([0]))); V = prf(K, V);
  }
}

export function publicKey(name, d) {
  const c = CURVES[name];
  const { mul } = makeOps(c);
  const Q = mul(d, { x: c.Gx, y: c.Gy });
  return { x: Q.x, y: Q.y };
}

export function sign(name, d, message, hashFn) {
  const c = CURVES[name];
  const H = hashFn || c.hash;
  if (d <= 0n || d >= c.n) throw new Error('ECDSA: private scalar out of range');
  const { mul, add } = makeOps(c);
  const digest = H(message);
  const e = bits2int(digest, c.qlen);
  const k = nonce(c, d, digest);
  const R = mul(k, { x: c.Gx, y: c.Gy });
  const r = mod(R.x, c.n);
  if (r === 0n) throw new Error('ECDSA: r == 0');
  const s = mod(inv(k, c.n) * (e + r * d), c.n);
  if (s === 0n) throw new Error('ECDSA: s == 0');
  return { r, s, k, R };
}

export function verify(name, Q, message, r, s, hashFn) {
  const c = CURVES[name];
  const H = hashFn || c.hash;
  if (r <= 0n || r >= c.n || s <= 0n || s >= c.n) return false;
  const { mul, add } = makeOps(c);
  const e = mod(bits2int(H(message), c.qlen), c.n);
  const w = inv(s, c.n);
  const X = add(mul(mod(e * w, c.n), { x: c.Gx, y: c.Gy }), mul(mod(r * w, c.n), Q));
  return !!X && mod(X.x, c.n) === r;
}

export function ecdh(name, d, Q) {
  const c = CURVES[name];
  const { mul } = makeOps(c);
  const S = mul(d, Q);
  return bigToBytes(S.x, Math.ceil(c.qlen / 8));
}
