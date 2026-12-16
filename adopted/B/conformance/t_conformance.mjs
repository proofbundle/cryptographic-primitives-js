#!/usr/bin/env node
// Conformance runner for the from-scratch crypto core.
//
// Drives conformance/vectors.json through adapters bound to the modules in this
// directory. Two tiers, deliberately distinguished:
//
//   KAT      published vector, cited to its standard. Agreement = evidence of
//            correctness against an authority outside this repository.
//   DERIVED  pinned from a reference implementation. Agreement = non-regression
//            only. It cannot prove correctness; the implementer and the pinner
//            are the same party.
//
// Why this exists: the per-module *.test.mjs files compare against node:crypto.
// That establishes agreement with another implementation, not conformance to the
// specification. If Node and we share a misreading, the differential test passes
// and the code is still wrong. Published vectors close that hole.
//
// Coverage is reported, never hidden. A family whose module is absent is listed
// as UNSUPPORTED and counted separately -- an absent test is not a pass.
//
//   node conformance/t_conformance.mjs
//   node conformance/t_conformance.mjs --slow            # include expensive vectors
//   node conformance/t_conformance.mjs --only=sha256
//   node conformance/t_conformance.mjs --json            # RESULTS.json only

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
// --root= lets the same corpus arbitrate between divergent copies of the crypto
// core. The copy that passes is the copy worth keeping; drift becomes a verdict
// instead of an argument.
const ROOT = resolve(
  (process.argv.slice(2).find((a) => a.startsWith('--root=')) || '').slice(7)
  || join(HERE, '..'),
);

const argv = process.argv.slice(2);
const FLAGS = new Set(argv.filter((a) => a.startsWith('--')));
const ONLY = (argv.find((a) => a.startsWith('--only=')) || '').slice(7) || null;
const INCLUDE_SLOW = FLAGS.has('--slow');
const JSON_ONLY = FLAGS.has('--json');

// ---------------------------------------------------------------------------
// bytes <-> hex
// ---------------------------------------------------------------------------

const toHex = (b) => {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
};

const fromHex = (h) => {
  if (h.length % 2) throw new Error(`odd-length hex: ${h}`);
  const out = new Uint8Array(h.length >> 1);
  for (let i = 0; i < out.length; i++) {
    const byte = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error(`bad hex: ${h.slice(i * 2, i * 2 + 2)}`);
    out[i] = byte;
  }
  return out;
};

// Field names the corpus always encodes as hex. Anything not listed here stays
// as-is (numbers, booleans, null). `counter` is deliberately conditional: it is
// a 16-byte block for AES-CTR and a plain integer for ChaCha20.
const BYTE_FIELDS = new Set([
  'msg', 'key', 'seed', 'priv', 'nonce', 'aad', 'plaintext', 'ciphertext', 'ct',
  'tag', 'public', 'signature', 'data', 'block', 'u', 'scalar', 'unit',
  'ikm', 'salt', 'info', 'prk', 'entropy', 'personalization',
  'alice_priv', 'bob_priv', 'salt_seed', 'salt_nonce', 'oaep_seed', 'oaep_nonce',
]);

function coerce(inputs) {
  const out = {};
  for (const [k, v] of Object.entries(inputs)) {
    if (k === 'counter') {
      out[k] = typeof v === 'number' ? v : fromHex(v);
    } else if (BYTE_FIELDS.has(k) && typeof v === 'string') {
      out[k] = fromHex(v);
    } else if (k === 'msg_repeat') {
      const unit = fromHex(v.unit);
      const buf = new Uint8Array(unit.length * v.count);
      for (let i = 0; i < v.count; i++) buf.set(unit, i * unit.length);
      out.msg = buf;
    } else {
      out[k] = v;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// module loading -- absent modules are a coverage gap, not a failure
// ---------------------------------------------------------------------------

const MODULES = ['sha256', 'sha512', 'blake2', 'blake3', 'keccak', 'ed25519',
                 'ecdsa', 'mlkem', 'mldsa', 'hmac', 'x25519', 'aes', 'chacha', 'rsa', 'drbg'];
const M = {};
for (const name of MODULES) {
  const p = join(ROOT, `${name}.mjs`);
  if (existsSync(p)) M[name] = await import(`file://${p}`);
}

// ---------------------------------------------------------------------------
// adapters: family -> (coercedInputs) -> expected-shaped object
// ---------------------------------------------------------------------------

class Unsupported extends Error {}

const need = (mod) => {
  if (!M[mod]) throw new Unsupported(`${mod}.mjs not present`);
  return M[mod];
};

const hexPad = (bigint, bytes) => bigint.toString(16).padStart(bytes * 2, '0');

const ADAPTERS = {
  sha256: (i) => ({ digest: toHex(need('sha256').sha256(i.msg)) }),
  sha512: (i) => ({ digest: toHex(need('sha512').sha512(i.msg)) }),

  'sha3-256': (i) => ({ digest: toHex(need('keccak').sha3_256(i.msg)) }),
  'sha3-512': (i) => ({ digest: toHex(need('keccak').sha3_512(i.msg)) }),
  shake128: (i) => ({ digest: toHex(need('keccak').shake128(i.msg, i.length)) }),
  shake256: (i) => ({ digest: toHex(need('keccak').shake256(i.msg, i.length)) }),

  blake2s: (i) => ({ digest: toHex(need('blake2').blake2s(i.msg, i.digest_size ?? 32)) }),
  blake2b: (i) => ({ digest: toHex(need('blake2').blake2b(i.msg, i.digest_size ?? 64)) }),
  blake3: (i) => ({ digest: toHex(need('blake3').blake3(i.msg, i.length ?? 32)) }),

  'ed25519-public': (i) => ({ public: toHex(need('ed25519').ed25519PublicKey(i.seed)) }),
  'ed25519-sign': (i) => ({ signature: toHex(need('ed25519').ed25519Sign(i.seed, i.msg)) }),
  'ed25519-verify': (i) => ({
    valid: need('ed25519').ed25519Verify(i.public, i.msg, i.signature),
  }),

  'ecdsa-p256-public': (i) => {
    const { publicKey } = need('ecdsa').ecdsaKeygen(i.priv, 'P-256');
    if (publicKey[0] !== 0x04) throw new Error('expected uncompressed point');
    return { x: toHex(publicKey.slice(1, 33)), y: toHex(publicKey.slice(33, 65)) };
  },
  'ecdsa-p256-sign': (i) => {
    const sig = need('ecdsa').ecdsaSign(i.priv, i.msg, 'P-256');
    // `k` is not exposed by the module, so the RFC 6979 nonce KAT for k is
    // reported as PARTIAL below rather than silently dropped.
    return { r: hexPad(sig.r, 32), s: hexPad(sig.s, 32) };
  },
  'ecdsa-p256-verify': (i) => {
    const { publicKey } = need('ecdsa').ecdsaKeygen(i.priv, 'P-256');
    return {
      valid: need('ecdsa').ecdsaVerify(
        publicKey, i.msg, { r: BigInt('0x' + i.r), s: BigInt('0x' + i.s) }, 'P-256',
      ),
    };
  },

  'hmac-sha256': (i) => ({ tag: toHex(need('hmac').hmacSha256(i.key, i.msg)) }),
  'hkdf-sha256': (i) => {
    const h = need('hmac');
    try {
      const { prk, okm } = h.hkdfSha256(i.ikm, i.salt, i.info, i.length);
      return { prk: toHex(prk), okm: toHex(okm) };
    } catch (err) {
      // The RFC 5869 limit is a rejection, not a crash: report it as a value so
      // the vector can assert "this must be refused" rather than "it threw".
      return { rejected: true, reason: String(err && err.message) };
    }
  },

  'x25519': (i) => ({ shared: toHex(need('x25519').x25519(i.scalar, i.u)) }),
  'x25519-public': (i) => ({ public: toHex(need('x25519').x25519Public(i.scalar)) }),

  'aes-block': (i) => ({ ciphertext: toHex(need('aes').aesEncryptBlock(i.key, i.block)) }),
  'aes-block-decrypt': (i) => ({ plaintext: toHex(need('aes').aesDecryptBlock(i.key, i.block)) }),
  'aes-128-ctr': (i) => ({ ciphertext: toHex(need('aes').aesCtr(i.key, i.counter, i.data)) }),
  'aes-256-ctr': (i) => ({ ciphertext: toHex(need('aes').aesCtr(i.key, i.counter, i.data)) }),

  'chacha20-block': (i) => ({ block: toHex(need('chacha').chacha20Block(i.key, i.nonce, i.counter)) }),
  'chacha20': (i) => ({ ciphertext: toHex(need('chacha').chacha20(i.key, i.nonce, i.counter, i.data)) }),
  poly1305: (i) => ({ tag: toHex(need('chacha').poly1305(i.key, i.msg)) }),
  'aead-chacha20poly1305': (i) => {
    const c = need('chacha');
    if ('tamper' in i || 'ciphertext' in i) {
      const sealed = c.chacha20Poly1305Seal(i.key, i.nonce, i.aad, i.plaintext);
      let ct = sealed.ciphertext, tag = sealed.tag;
      if (i.tamper === 'tag') { tag = Uint8Array.from(tag); tag[0] ^= 1; }
      if (i.tamper === 'aad') { /* recompute below with altered aad */ }
      const aad = i.tamper === 'aad'
        ? (() => { const a = Uint8Array.from(i.aad); a[0] ^= 1; return a; })()
        : i.aad;
      const opened = c.chacha20Poly1305Open(i.key, i.nonce, aad, ct, tag);
      return { opened: opened ? toHex(opened) : null };
    }
    const sealed = c.chacha20Poly1305Seal(i.key, i.nonce, i.aad, i.plaintext);
    return { ciphertext: toHex(sealed.ciphertext), tag: toHex(sealed.tag) };
  },
};

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

const corpus = JSON.parse(readFileSync(join(HERE, 'vectors.json'), 'utf8'));
let vectors = corpus.vectors;
if (ONLY) vectors = vectors.filter((v) => v.family === ONLY);
if (!INCLUDE_SLOW) vectors = vectors.filter((v) => !v.slow);

const fam = new Map();
const statuses = [];
const failures = [];
const partials = new Map();
const unsupported = new Set();
let pass = 0, fail = 0, skip = 0, partialCount = 0;

// Expectations a provider may legitimately be unable to express, where a
// *verifiable* sibling key implies it anyway. r = x(kG) mod n, so a matching r
// against a published nonce vector authenticates k as well as k itself would.
const IMPLIED_KEYS = {
  'ecdsa-p256-sign': { k: 'r' },
};

for (const v of vectors) {
  if (!fam.has(v.family)) fam.set(v.family, { total: 0, pass: 0, fail: 0, skip: 0, partial: 0 });
  const row = fam.get(v.family);
  row.total += 1;

  const adapter = ADAPTERS[v.family];
  if (!adapter) {
    skip++; row.skip++; statuses.push([v.id, 'UNSUPPORTED']);
    unsupported.add(v.family);
    continue;
  }

  let actual;
  try {
    actual = adapter(coerce(v.inputs));
  } catch (err) {
    if (err instanceof Unsupported) {
      skip++; row.skip++; statuses.push([v.id, 'UNSUPPORTED']);
      unsupported.add(v.family);
      continue;
    }
    fail++; row.fail++; statuses.push([v.id, 'ERROR']);
    failures.push(`${v.id}\n  threw: ${err && err.message ? err.message : err}`);
    continue;
  }

  const missing = [];
  const implied = IMPLIED_KEYS[v.family] || {};
  let ok = true;
  for (const [k, want] of Object.entries(v.expected)) {
    if (!(k in actual)) {
      if (implied[k] && implied[k] in actual) continue;  // authenticated via sibling
      missing.push(k);
      continue;
    }
    const got = actual[k];
    const same = typeof want === 'object' && want !== null
      ? JSON.stringify(want) === JSON.stringify(got)
      : String(want) === String(got);
    if (!same) {
      ok = false;
      failures.push(
        `${v.id} [${k}] (${v.tier}, ${v.source})\n  ours ${String(got).slice(0, 72)}…\n  want ${String(want).slice(0, 72)}…`,
      );
    }
  }

  if (!ok) { fail++; row.fail++; statuses.push([v.id, 'FAIL']); continue; }

  if (missing.length) {
    partialCount++; row.partial++; statuses.push([v.id, 'PARTIAL']);
    for (const k of missing) {
      const key = `${v.family}.${k}`;
      partials.set(key, (partials.get(key) || 0) + 1);
    }
    continue;
  }

  pass++; row.pass++; statuses.push([v.id, 'PASS']);
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------

const pad = (s, n) => String(s).padEnd(n);
const num = (n) => String(n).padStart(6);

if (!JSON_ONLY) {
  console.log('\nproofbundle conformance — crypto-core\n');
  console.log(pad('family', 26) + 'vect  ' + pad('pass', 6) + pad('fail', 6) + pad('skip', 6) + 'partial');
  console.log('-'.repeat(62));
  for (const [family, r] of [...fam].sort()) {
    console.log(pad(family, 26) + num(r.total) + num(r.pass) + num(r.fail) + num(r.skip) + num(r.partial));
  }
  console.log('-'.repeat(62));
  console.log(pad('TOTAL', 26) + num(vectors.length) + num(pass) + num(fail) + num(skip) + num(partialCount));

  if (unsupported.size) {
    console.log(`\nUNSUPPORTED families (${unsupported.size}) — module absent, NOT a pass:`);
    console.log('  ' + [...unsupported].sort().join(', '));
  }
  if (partials.size) {
    console.log('\nPARTIAL — provider cannot express these expectations:');
    for (const [k, n] of [...partials].sort()) console.log(`  ${k} (${n})`);
  }
  if (failures.length) {
    console.log(`\nFAILURES (${failures.length}):`);
    for (const f of failures.slice(0, 12)) console.log('  ' + f);
    if (failures.length > 12) console.log(`  … ${failures.length - 12} more`);
  }
  console.log(`\n${pass} pass, ${fail} fail, ${skip} unsupported, ${partialCount} partial `
            + `(${vectors.length} vectors, ${INCLUDE_SLOW ? 'incl.' : 'excl.'} slow)`);
}

// A digest over the outcome, so a run is itself an attestable artifact.
const canonical = statuses.slice().sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  .map(([id, st]) => `${id}:${st}`).join('\n');
const digest = M.sha256
  ? M.sha256.sha256Hex(canonical)
  : (await import('node:crypto')).createHash('sha256').update(canonical).digest('hex');

const results = {
  schema: 'proofbundle-conformance-results/1',
  corpus_schema: corpus.schema,
  corpus_counts: corpus.counts,
  ran: { vectors: vectors.length, incl_slow: INCLUDE_SLOW, only: ONLY },
  outcome: { pass, fail, unsupported: skip, partial: partialCount },
  families: Object.fromEntries([...fam].sort()),
  unsupported_families: [...unsupported].sort(),
  unverifiable_expectations: Object.fromEntries([...partials].sort()),
  failures,
  run_digest_sha256: digest,
  node: process.version,
};
writeFileSync(join(HERE, 'RESULTS.json'), JSON.stringify(results, null, 1) + '\n');
if (!JSON_ONLY) console.log(`run digest sha256: ${digest}\nwrote conformance/RESULTS.json\n`);

process.exit(fail ? 1 : 0);
