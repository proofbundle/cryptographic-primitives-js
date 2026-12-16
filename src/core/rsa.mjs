// SPDX-License-Identifier: AGPL-3.0-or-later
// RSA: modular exponentiation, PKCS#1 v1.5 signatures, PSS, OAEP, PKCS#1 v1.5
// encryption (RFC 8017). BigInt only; the padding is where the security lives.
import { sha256, sha384, sha512 } from './sha2.mjs';

const HASHES = { sha256: { fn: sha256, hLen: 32 }, sha384: { fn: sha384, hLen: 48 }, sha512: { fn: sha512, hLen: 64 } };

// DigestInfo prefixes, RFC 8017 §9.2 note 1
const DI = {
  sha256: '3031300d060960864801650304020105000420',
  sha384: '3041300d060960864801650304020205000430',
  sha512: '3051300d060960864801650304020305000440',
};

export const os2ip = (b) => BigInt('0x' + (Buffer.from(b).toString('hex') || '0'));
export function i2osp(x, len) {
  if (x >= 1n << BigInt(8 * len)) throw new Error('RSA: integer too large');
  const h = x.toString(16).padStart(2 * len, '0');
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = parseInt(h.substr(2 * i, 2), 16);
  return out;
}
export function modexp(base, exp, mod) {
  // Left-to-right square-and-multiply-always. Each iteration squares the
  // accumulator, then conditionally multiplies by the fixed base under a mask.
  // The earlier version squared the base instead of the accumulator, which is
  // the right-to-left recurrence applied in the wrong direction: public values
  // sometimes still came out right, private ones did not.
  if (mod === 1n) return 0n;
  const b = base % mod;
  let r = 1n;
  const bits = exp.toString(2).length;
  for (let i = bits - 1; i >= 0; i--) {
    const sq = (r * r) % mod;
    const m = -((exp >> BigInt(i)) & 1n);
    const mul = (sq * b) % mod;
    r = (mul & m) | (sq & ~m);
  }
  return r;
}

const cat = (...ps) => { const n = ps.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let i = 0; for (const p of ps) { o.set(p, i); i += p.length; } return o; };

export function mgf1(hashName, seed, len) {
  const { fn, hLen } = HASHES[hashName];
  const out = new Uint8Array(len);
  let counter = 0, off = 0;
  while (off < len) {
    const c = new Uint8Array([(counter >>> 24) & 0xff, (counter >>> 16) & 0xff, (counter >>> 8) & 0xff, counter & 0xff]);
    const h = fn(cat(seed, c));
    out.set(h.subarray(0, Math.min(hLen, len - off)), off);
    off += hLen; counter++;
  }
  return out;
}

/** EMSA-PKCS1-v1_5 (RFC 8017 §9.2). Deterministic. */
export function emsaPkcs1v15(msg, k, hashName) {
  const { fn } = HASHES[hashName];
  const t = cat(Buffer.from(DI[hashName], 'hex'), fn(msg));
  if (k < t.length + 11) throw new Error('RSA: modulus too short');
  const em = new Uint8Array(k);
  em[0] = 0x00; em[1] = 0x01;
  em.fill(0xff, 2, k - t.length - 1);
  em[k - t.length - 1] = 0x00;
  em.set(t, k - t.length);
  return em;
}

export function rsasp1(k, m) { return modexp(m, k.d, k.n); }
export function rsavp1(k, s) { return modexp(s, k.e, k.n); }

export function signPkcs1v15(key, msg, hashName = 'sha256') {
  const k = Math.ceil(key.n.toString(16).length / 2);
  return i2osp(rsasp1(key, os2ip(emsaPkcs1v15(msg, k, hashName))), k);
}

export function verifyPkcs1v15(key, msg, sig, hashName = 'sha256') {
  const k = Math.ceil(key.n.toString(16).length / 2);
  if (sig.length !== k) return false;
  const s = os2ip(sig);
  if (s >= key.n) return false;
  let em;
  try { em = i2osp(rsavp1(key, s), k); } catch { return false; }
  let want;
  try { want = emsaPkcs1v15(msg, k, hashName); } catch { return false; }
  let diff = 0;
  for (let i = 0; i < k; i++) diff |= em[i] ^ want[i];   // no early exit
  return diff === 0;
}

/** EMSA-PSS-ENCODE (RFC 8017 §9.1.1). Randomized unless salt is supplied. */
export function emsaPssEncode(msg, emBits, hashName, saltLen, salt) {
  const { fn, hLen } = HASHES[hashName];
  const mHash = fn(msg);
  const emLen = Math.ceil(emBits / 8);
  if (emLen < hLen + saltLen + 2) throw new Error('RSA-PSS: encoding error');
  const s = salt || crypto.getRandomValues(new Uint8Array(saltLen));
  const H = fn(cat(new Uint8Array(8), mHash, s));
  const db = new Uint8Array(emLen - hLen - 1);
  db.set(s, db.length - saltLen);
  db[db.length - saltLen - 1] = 0x01;
  const dbMask = mgf1(hashName, H, db.length);
  const maskedDB = db.map((b, i) => b ^ dbMask[i]);
  const topBits = 8 * emLen - emBits;
  maskedDB[0] &= 0xff >>> topBits;
  return cat(maskedDB, H, new Uint8Array([0xbc]));
}

export function signPss(key, msg, hashName = 'sha256', saltLen = 32) {
  const k = Math.ceil(key.n.toString(16).length / 2);
  return i2osp(rsasp1(key, os2ip(emsaPssEncode(msg, 8 * k - 1, hashName, saltLen))), k);
}

export function verifyPss(key, msg, sig, hashName = 'sha256', saltLen = 32) {
  const { fn, hLen } = HASHES[hashName];
  const k = Math.ceil(key.n.toString(16).length / 2);
  if (sig.length !== k) return false;
  const s = os2ip(sig);
  if (s >= key.n) return false;
  let em;
  try { em = i2osp(rsavp1(key, s), k); } catch { return false; }
  const emBits = 8 * k - 1, emLen = Math.ceil(emBits / 8);
  if (em.length !== emLen || em[emLen - 1] !== 0xbc) return false;
  const maskedDB = em.subarray(0, emLen - hLen - 1);
  const H = em.subarray(emLen - hLen - 1, emLen - 1);
  const topBits = 8 * emLen - emBits;
  if (maskedDB[0] & (0xff << (8 - topBits)) & 0xff) return false;
  const dbMask = mgf1(hashName, H, maskedDB.length);
  const db = maskedDB.map((b, i) => b ^ dbMask[i]);
  db[0] &= 0xff >>> topBits;
  // PS must be zero, then 0x01
  let i = 0;
  while (i < db.length && db[i] === 0x00) i++;
  if (db[i] !== 0x01) return false;
  const salt = db.subarray(i + 1);
  if (salt.length !== saltLen) return false;
  const Hp = fn(cat(new Uint8Array(8), fn(msg), salt));
  let diff = 0;
  for (let j = 0; j < hLen; j++) diff |= Hp[j] ^ H[j];
  return diff === 0;
}

/** RSAES-OAEP-ENCRYPT (RFC 8017 §7.1.1), empty label. */
export function oaepEncrypt(key, msg, hashName = 'sha256') {
  const { fn, hLen } = HASHES[hashName];
  const k = Math.ceil(key.n.toString(16).length / 2);
  if (msg.length > k - 2 * hLen - 2) throw new Error('RSA-OAEP: message too long');
  const lHash = fn(new Uint8Array(0));
  const ps = new Uint8Array(k - msg.length - 2 * hLen - 2);
  const db = cat(lHash, ps, new Uint8Array([0x01]), msg);
  const seed = crypto.getRandomValues(new Uint8Array(hLen));
  const dbMask = mgf1(hashName, seed, db.length);
  const maskedDB = db.map((b, i) => b ^ dbMask[i]);
  const seedMask = mgf1(hashName, maskedDB, hLen);
  const maskedSeed = seed.map((b, i) => b ^ seedMask[i]);
  const em = cat(new Uint8Array([0]), maskedSeed, maskedDB);
  return i2osp(modexp(os2ip(em), key.e, key.n), k);
}

export function oaepDecrypt(key, ct, hashName = 'sha256') {
  const { fn, hLen } = HASHES[hashName];
  const k = Math.ceil(key.n.toString(16).length / 2);
  if (ct.length !== k) throw new Error('RSA-OAEP: decryption error');
  const em = i2osp(modexp(os2ip(ct), key.d, key.n), k);
  if (em[0] !== 0) throw new Error('RSA-OAEP: decryption error');
  const maskedSeed = em.subarray(1, 1 + hLen);
  const maskedDB = em.subarray(1 + hLen);
  const seedMask = mgf1(hashName, maskedDB, hLen);
  const seed = maskedSeed.map((b, i) => b ^ seedMask[i]);
  const dbMask = mgf1(hashName, seed, maskedDB.length);
  const db = maskedDB.map((b, i) => b ^ dbMask[i]);
  const lHash = fn(new Uint8Array(0));
  let bad = 0;
  for (let i = 0; i < hLen; i++) bad |= db[i] ^ lHash[i];
  let i = hLen;
  while (i < db.length && db[i] === 0) i++;
  if (bad !== 0 || db[i] !== 0x01) throw new Error('RSA-OAEP: decryption error');
  return db.subarray(i + 1);
}

/** RSAES-PKCS1-v1_5-ENCRYPT (RFC 8017 §7.2.1). Randomised: EM = 00 02 PS 00 M. */
export function pkcs1v15Encrypt(key, msg) {
  const k = Math.ceil(key.n.toString(16).length / 2);
  if (msg.length > k - 11) throw new Error('RSA: message too long');
  const ps = new Uint8Array(k - msg.length - 3);
  // PS must be non-zero; retry until it is (probability of a zero byte is tiny).
  do { crypto.getRandomValues(ps); } while (ps.includes(0));
  const em = cat(new Uint8Array([0x00, 0x02]), ps, new Uint8Array([0x00]), msg);
  return i2osp(modexp(os2ip(em), key.e, key.n), k);
}

export function pkcs1v15Decrypt(key, ct) {
  const k = Math.ceil(key.n.toString(16).length / 2);
  if (ct.length !== k) throw new Error('RSA: decryption error');
  const em = i2osp(modexp(os2ip(ct), key.d, key.n), k);
  if (em[0] !== 0x00 || em[1] !== 0x02) throw new Error('RSA: decryption error');
  let i = 2;
  while (i < em.length && em[i] !== 0x00) i++;
  if (i === em.length || i < 10) throw new Error('RSA: decryption error');
  return em.subarray(i + 1);
}
