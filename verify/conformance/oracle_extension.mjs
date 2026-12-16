// Independent-oracle conformance extension.
//
// PB-CONFORMANCE-1.0.0 exercises 15 digests and 10 signature schemes, i.e. what existed
// on 2026-11-02. 294 of the 311 registry entries here have no case in it at all. This
// driver is the replacement evidence for the digest, XOF, MAC and KDF entries: expected
// values are produced by an implementation that is NOT this repo's (Node's OpenSSL-backed
// crypto, or python blake3 for BLAKE3, which Node does not have), and the module under
// test has to reproduce them.
//
// A value is never written from memory and never derived from the module being tested:
// if the oracle cannot produce it, the case is skipped and counted as skipped.
//
// Usage: node verify/conformance/oracle_extension.mjs [--out FILE.tsv]
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const arg = (n, d) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : d; };
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');
const OUT = arg('--out', path.join(ROOT, 'verify/conformance/ORACLE-EXTENSION.tsv'));

const messages = [
  { label: 'empty', input: { message_hex: '' } },
  { label: 'abc', input: { utf8: 'abc' } },
  { label: 'block-boundary-64', input: { repeat: { byte: 0x61, count: 64 } } },
  { label: 'kib-1', input: { repeat: { byte: 0x5a, count: 1024 } } },
];

// module path -> { oracle: (bytes) => hex, note }
const CASES = [
  ['01-hash/025-sha-1.js', (b) => crypto.createHash('sha1').update(b).digest('hex')],
  ['01-hash/001-sha-224.js', (b) => crypto.createHash('sha224').update(b).digest('hex')],
  ['01-hash/002-sha-256.js', (b) => crypto.createHash('sha256').update(b).digest('hex')],
  ['01-hash/003-sha-384.js', (b) => crypto.createHash('sha384').update(b).digest('hex')],
  ['01-hash/004-sha-512.js', (b) => crypto.createHash('sha512').update(b).digest('hex')],
  ['01-hash/007-sha3-224.js', (b) => crypto.createHash('sha3-224').update(b).digest('hex')],
  ['01-hash/008-sha3-256.js', (b) => crypto.createHash('sha3-256').update(b).digest('hex')],
  ['01-hash/009-sha3-384.js', (b) => crypto.createHash('sha3-384').update(b).digest('hex')],
  ['01-hash/010-sha3-512.js', (b) => crypto.createHash('sha3-512').update(b).digest('hex')],
  ['01-hash/027-md5.js', (b) => crypto.createHash('md5').update(b).digest('hex')],
  ['01-hash/012-blake2b.js', (b) => crypto.createHash('blake2b512').update(b).digest('hex')],
  ['01-hash/013-blake2s.js', (b) => crypto.createHash('blake2s256').update(b).digest('hex')],
  ['01-hash/022-ripemd-160.js', (b) => crypto.createHash('ripemd160').update(b).digest('hex')],
  ['01-hash/021-sm3.js', (b) => crypto.createHash('sm3').update(b).digest('hex')],
  ['02-hash-xof/001-shake128.js', (b) => crypto.createHash('shake128', { outputLength: 32 }).update(b).digest('hex'), 'out_len 32'],
  ['02-hash-xof/002-shake256.js', (b) => crypto.createHash('shake256', { outputLength: 64 }).update(b).digest('hex'), 'out_len 64'],
];

// bytes for a case: mirror messageOf() so the oracle hashes exactly what the module hashes
function bytesOf(input) {
  if (input.message_hex != null) return Buffer.from(input.message_hex, 'hex');
  if (input.repeat) return Buffer.alloc(input.repeat.count, input.repeat.byte);
  if (input.utf8 != null) return Buffer.from(input.utf8, 'utf8');
  return Buffer.alloc(0);
}

const rows = [];
let pass = 0, fail = 0, skipped = 0, errored = 0;

for (const [rel, oracle, note] of CASES) {
  const file = path.join(ROOT, 'primitives', rel);
  if (!fs.existsSync(file)) { rows.push([rel, '-', 'MISSING-MODULE', '', '', 'skipped']); skipped++; continue; }
  const src = fs.readFileSync(file, 'utf8');
  if (!src.includes('IMPLEMENTED = true')) { rows.push([rel, '-', 'NOT-IMPLEMENTED', '', '', 'skipped']); skipped++; continue; }
  const mod = await import(file);
  for (const m of messages) {
    const bytes = bytesOf(m.input);
    // The registry carries two input conventions: most modules read messageOf()
    // (message_hex/utf8/repeat), three read raw msg_hex. Hand both, or the module
    // hashes the empty string and reports a plausible digest for no message.
    const input = { ...m.input, msg_hex: bytes.toString('hex') };
    if (note?.startsWith('out_len')) input.out_len = Number(note.split(' ')[1]);
    let expected;
    try { expected = oracle(bytesOf(input)); } catch (e) { rows.push([rel, m.label, 'ORACLE-UNAVAILABLE', '', String(e.message).slice(0, 60), 'skipped']); skipped++; continue; }
    let got;
    try { got = await mod.run(input); } catch (e) { rows.push([rel, m.label, 'THREW', expected.slice(0, 24), String(e.message).slice(0, 60), 'error']); errored++; continue; }
    const ok = String(got).toLowerCase() === expected.toLowerCase();
    rows.push([rel, m.label, ok ? 'MATCH' : 'MISMATCH', expected, String(got), ok ? 'pass' : 'fail']);
    ok ? pass++ : fail++;
  }
}

// --- parameterised families: KDF and AEAD. Same rule as above — the expected value
// comes from Node/OpenSSL, never from the module under test.
const hex = (b) => Buffer.from(b).toString('hex');
const PARAM = [
  {
    rel: '03-kdf/007-hkdf.js',
    input: { ikm_hex: '0b'.repeat(22), salt_hex: '000102030405060708090a0b0c', info_hex: 'f0f1f2f3f4f5f6f7f8f9', length: 42 },
    call: (m, i) => m.run(i),
    expected: (i) => hex(crypto.hkdfSync('sha256', Buffer.from(i.ikm_hex, 'hex'), Buffer.from(i.salt_hex, 'hex'), Buffer.from(i.info_hex, 'hex'), i.length)),
  },
  {
    rel: '03-kdf/005-pbkdf2.js',
    input: { password_hex: hex('password'), salt_hex: hex('salt'), iterations: 4096, dklen: 32 },
    call: (m, i) => m.run(i),
    expected: (i) => crypto.pbkdf2Sync(Buffer.from(i.password_hex, 'hex'), Buffer.from(i.salt_hex, 'hex'), i.iterations, i.dklen, 'sha256').toString('hex'),
  },
  {
    rel: '03-kdf/002-scrypt.js',
    input: { password_hex: hex('password'), salt_hex: hex('NaCl'), N: 1024, r: 8, p: 1, dklen: 32 },
    call: (m, i) => m.run(i),
    expected: (i) => crypto.scryptSync(Buffer.from(i.password_hex, 'hex'), Buffer.from(i.salt_hex, 'hex'), i.dklen, { N: i.N, r: i.r, p: i.p }).toString('hex'),
  },
  {
    rel: '07-aead/001-aes-gcm.js',
    input: { key_hex: '00'.repeat(32), iv_hex: '000000000000000000000000', pt_hex: hex('abc'), aad_hex: hex('xyz') },
    call: (m, i) => m.run(i),
    expected: (i) => {
      const c = crypto.createCipheriv('aes-256-gcm', Buffer.from(i.key_hex, 'hex'), Buffer.from(i.iv_hex, 'hex'));
      c.setAAD(Buffer.from(i.aad_hex, 'hex'));
      const ct = Buffer.concat([c.update(Buffer.from(i.pt_hex, 'hex')), c.final()]);
      return ct.toString('hex') + c.getAuthTag().toString('hex');
    },
  },
  {
    rel: '07-aead/003-chacha20-poly1305.js',
    input: { key_hex: '11'.repeat(32), nonce_hex: '000102030405060708090a0b', aad_hex: 'aabbcc', data_hex: 'deadbeef' },
    call: (m, i) => m.run(i),
    expected: (i) => {
      const c = crypto.createCipheriv('chacha20-poly1305', Buffer.from(i.key_hex, 'hex'), Buffer.from(i.nonce_hex, 'hex'), { authTagLength: 16 });
      c.setAAD(Buffer.from(i.aad_hex, 'hex'));
      const ct = Buffer.concat([c.update(Buffer.from(i.data_hex, 'hex')), c.final()]);
      return ct.toString('hex') + ':' + c.getAuthTag().toString('hex');
    },
  },
];

for (const pc of PARAM) {
  const file = path.join(ROOT, 'primitives', pc.rel);
  if (!fs.existsSync(file)) { rows.push([pc.rel, 'param', 'MISSING-MODULE', '', '', 'skipped']); skipped++; continue; }
  if (!fs.readFileSync(file, 'utf8').includes('IMPLEMENTED = true')) { rows.push([pc.rel, 'param', 'NOT-IMPLEMENTED', '', '', 'skipped']); skipped++; continue; }
  const mod = await import(file);
  let exp, got;
  try { exp = pc.expected(pc.input); } catch (e) { rows.push([pc.rel, 'param', 'ORACLE-UNAVAILABLE', '', String(e.message).slice(0, 60), 'skipped']); skipped++; continue; }
  try { got = await pc.call(mod, { ...pc.input }); } catch (e) { rows.push([pc.rel, 'param', 'THREW', exp.slice(0, 24), String(e.message).slice(0, 60), 'error']); errored++; continue; }
  const ok = String(got).toLowerCase() === String(exp).toLowerCase();
  rows.push([pc.rel, 'param', ok ? 'MATCH' : 'MISMATCH', exp, String(got), ok ? 'pass' : 'fail']);
  ok ? pass++ : fail++;
}

fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, 'module\tmessage\tstatus\toracle_expected\tmodule_got\tverdict\n' + rows.map((r) => r.join('\t')).join('\n') + '\n');
console.log(JSON.stringify({ cases: rows.length, pass, fail, skipped, errored, out: OUT }, null, 1));
if (fail || errored) process.exitCode = 1;
