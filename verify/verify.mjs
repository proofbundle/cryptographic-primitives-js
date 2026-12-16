// SPDX-License-Identifier: AGPL-3.0-or-later
// Verifier: refuse unsealed code, then run every vector.
// The seal is checked first: if any file differs from SEAL.json the verifier
// exits before running a vector, because a result produced by modified code is
// not evidence about the sealed code.
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { blake3 } from '../src/core/blake3.mjs';
import { join } from 'node:path';

const REPO = new URL('..', import.meta.url).pathname;
const SEAL = join(REPO, 'SEAL.json');
const sha = (alg, buf) => createHash(alg).update(buf).digest('hex');
const SKIP_FILES = new Set(['SEAL.json', 'SEAL.sig.json', 'receipt-last.json']);

function walk(dir, out = []) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name === 'keys' || name === '.git') continue;
      walk(p, out);
    } else if (!SKIP_FILES.has(name) && !name.endsWith('.ots')) out.push(p);
  }
  return out;
}

function checkSeal() {
  const seal = JSON.parse(readFileSync(SEAL, 'utf8'));
  const problems = [];
  for (const row of seal.files) {
    const buf = readFileSync(join(REPO, row.path));
    if (sha('sha256', buf) !== row.sha256) problems.push(row.path + ': sha256 mismatch');
    if (sha('sha384', buf) !== row.sha384) problems.push(row.path + ': sha384 mismatch');
    if (sha('sha3-384', buf) !== row['sha3-384']) problems.push(row.path + ': sha3-384 mismatch');
    if (Buffer.from(blake3(buf)).toString('hex') !== row.blake3) problems.push(row.path + ': blake3 mismatch');
  }
  for (const p of walk(REPO)) {
    const rel = p.slice(REPO.length);
    if (!seal.files.some((r) => r.path === rel)) problems.push(rel + ': present but not in seal');
  }
  return { seal, problems };
}

async function runVectors() {
  const vdir = join(REPO, 'vectors');
  const out = [];
  for (const cat of readdirSync(vdir).sort()) {
    for (const f of readdirSync(join(vdir, cat)).sort()) {
      if (!f.endsWith('.vectors.json')) continue;
      const spec = JSON.parse(readFileSync(join(vdir, cat, f), 'utf8'));
      const mod = await import(join(REPO, spec.module.replace(/^repo\//, '')));
      if (!mod.IMPLEMENTED) continue;
      for (const v of spec.vectors) {
        let passed = false, detail = '';
        const t0 = Date.now();
        try {
          if (v.check.type === 'throws') {
            try { mod.run(v.input); detail = 'did not throw'; }
            catch { passed = true; }
          } else if (v.check.type === 'verify') {
            if (typeof mod.verify !== 'function') throw new Error('module has no verify()');
            passed = mod.verify(v.input) === v.check.expected;
          } else if (v.check.type === 'distinct') {
            passed = mod.run(v.input) !== mod.run(v.input2);
          } else if (v.check.type === 'time_bounded') {
            mod.run(v.input);
            const ms = Date.now() - t0;
            passed = ms <= v.check.max_ms;
            detail = ms + 'ms';
          } else {
            const got = mod.run(v.input);
            passed = got === v.check.hex;
            if (!passed) detail = 'got ' + got.slice(0, 24) + ' want ' + v.check.hex.slice(0, 24);
          }
        } catch (e) { detail = 'threw: ' + e.message; }
        out.push({ primitive: spec.primitive, id: v.id, class: v.class, passed, detail, ms: Date.now() - t0 });
      }
    }
  }
  return out;
}

const { seal, problems } = checkSeal();
if (problems.length) {
  console.error('SEAL BROKEN -- refusing to run vectors:');
  for (const p of problems.slice(0, 20)) console.error('  ' + p);
  process.exit(2);
}
import { doVerify } from './sign.mjs';
let sig = null;
try {
  sig = doVerify();
} catch (e) {
  sig = { okEd: false, okEc: false, okHash: false, error: e.message };
}
if (!(sig.okEd && sig.okEc && sig.okHash)) {
  console.error('SIGNATURE CHECK FAILED -- refusing to run vectors: ' + JSON.stringify(sig));
  process.exit(3);
}
console.log('signatures: Ed25519 ok, ECDSA-P256 ok (over SEAL.json)');
const results = await runVectors();
const byClass = {};
for (const r of results) {
  const k = r.class || 'n/a';
  (byClass[k] = byClass[k] || { pass: 0, fail: 0 })[r.passed ? 'pass' : 'fail']++;
}
const fails = results.filter((r) => !r.passed);
console.log('seal: ' + seal.files.length + ' files, four legs (sha256/sha384/sha3-384/blake3) verified against SEAL.json (root ' + seal.merkle_roots.sha256.slice(0, 16) + '...)');
console.log('vectors: ' + results.length + ' run, ' + (results.length - fails.length) + ' pass, ' + fails.length + ' fail');
for (const [k, v] of Object.entries(byClass)) console.log('  ' + k.padEnd(12) + ' ' + v.pass + ' pass / ' + v.fail + ' fail');
for (const f of fails.slice(0, 10)) console.log('  FAIL ' + f.primitive + ' ' + f.id + ': ' + f.detail);
writeFileSync(join(REPO, 'verify', 'receipt-last.json'), JSON.stringify({
  spec: 'PB-VERIFY-RECEIPT-1.0', when: new Date().toISOString(),
  seal_files: seal.files.length, merkle_roots: seal.merkle_roots, results }, null, 1));
process.exit(fails.length ? 1 : 0);
