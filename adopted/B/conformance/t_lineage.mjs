#!/usr/bin/env node
// Lineage: hash every artifact across the accumulation directories, group them
// by logical name, and report where the copies diverge.
//
// The problem this addresses: the same logical file exists in three crypto trees
// and as ~80 near-identical single-file app revisions, distinguished only by
// hand-applied prefixes (`9756BC5358DC__006295__...`), suffixes (`_1_`, ` (1)`,
// `.bak`, `.pre_*`) and words (`hardened_working_r2`, `r3`, `r4`, `public_safe`).
// Nothing in the tree says which copy is authoritative. That is the exact
// question ProofBundle exists to answer for other people's work, so it should
// answer it for its own.
//
// Hashing uses the from-scratch sha256/blake3 in the parent directory, falling
// back to node:crypto only if those modules are absent. A manifest that reports
// digests is worth nothing unless the digests are computed by something you can
// inspect.
//
//   node conformance/t_lineage.mjs <dir> [dir ...] [--json] [--quiet]
//
// Exit code is 1 if any logical group has more than one distinct content hash,
// i.e. drift exists. Identical duplicates exit 0 -- duplication alone is not a
// defect, unlabelled divergence is.

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, extname, join, relative, resolve } from 'node:path';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');

const args = process.argv.slice(2);
const FLAGS = new Set(args.filter((a) => a.startsWith('--')));
const JSON_ONLY = FLAGS.has('--json');
const QUIET = FLAGS.has('--quiet');
const DIRS = args.filter((a) => !a.startsWith('--'));
if (!DIRS.length) {
  console.error('usage: node conformance/t_lineage.mjs <dir> [dir ...]');
  process.exit(2);
}

const sha256Mod = existsSync(join(ROOT, 'sha256.mjs')) ? await import(`file://${join(ROOT, 'sha256.mjs')}`) : null;
const blake3Mod = existsSync(join(ROOT, 'blake3.mjs')) ? await import(`file://${join(ROOT, 'blake3.mjs')}`) : null;
const nodeCrypto = await import('node:crypto');

const hex = (b) => Buffer.from(b).toString('hex');
const sha256 = (buf) => (sha256Mod ? hex(sha256Mod.sha256(new Uint8Array(buf))) : nodeCrypto.createHash('sha256').update(buf).digest('hex'));
const sha512 = (buf) => nodeCrypto.createHash('sha512').update(buf).digest('hex');
const blake3 = (buf) => (blake3Mod ? hex(blake3Mod.blake3(new Uint8Array(buf))) : null);

const EXTS = new Set(['.mjs', '.js', '.json', '.html', '.htm', '.v', '.md', '.txt', '.css']);
const MAX_BYTES = 32 * 1024 * 1024;
// Vendored dependencies are not "copies of our work": including them manufactures
// drift between unrelated packages that happen to share a basename.
const SKIP_DIRS = new Set(['node_modules', '.git', '.cache', 'dist', 'build', '__pycache__']);

function walk(dir, out = []) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(p, out); }
    else if (e.isFile()) out.push(p);
  }
  return out;
}

// Collapse hand-made versioning noise down to the logical identity of the file.
function logicalName(file) {
  let n = basename(file);
  n = n.replace(/^[0-9A-Fa-f]{12}__(\d{6}__[0-9A-Fa-f]{12}__)?/, ''); // dedup prefixes
  n = n.replace(/__sha256_[0-9A-Fa-f]{12}/g, '');
  n = n.replace(/\.(pre_[0-9]{8}(_[0-9]{6})?|bak)(\.[a-z]+)?$/i, ''); // .bak, .pre_*
  n = n.replace(/\.worker[0-9]+_pre_[0-9A-Za-z_]+$/i, '');
  n = n.replace(/\s*\(\d+\)$/, '');
  n = n.replace(/_[0-9]+_$/, '');
  n = n.replace(/[-\s]+copy$/i, '');
  n = n.replace(/_r[0-9]+$/i, '');                                     // r2, r3, r4
  return n;
}

const rows = [];
const emptyRoots = [];
for (const d of DIRS) {
  const root = resolve(d);
  const before = rows.length;
  for (const f of walk(root)) {
    if (!EXTS.has(extname(f).toLowerCase())) continue;
    let st;
    try { st = statSync(f); } catch { continue; }
    if (st.size > MAX_BYTES) continue;
    const buf = readFileSync(f);
    rows.push({
      path: relative(root, f),
      dir: root,
      bytes: st.size,
      mtime: st.mtime.toISOString(),
      sha256: sha256(buf),
      sha512: sha512(buf),
      blake3: blake3(buf),
      logical: logicalName(f),
    });
  }
  // A root that yielded nothing is a broken invocation or a moved directory, not
  // a clean result. Reporting it as "0 files, no drift" is how coverage lies.
  if (rows.length === before) emptyRoots.push(root);
}
if (emptyRoots.length) {
  console.error('\nEMPTY ROOTS — nothing scanned here, so nothing verified:');
  for (const r of emptyRoots) console.error(`  ${r}`);
  console.error('fix the path or the extension filter; this is not a pass.\n');
}

const groups = new Map();
for (const r of rows) {
  const key = r.logical.toLowerCase();
  if (!groups.has(key)) groups.set(key, []);
  groups.get(key).push(r);
}

const pad = (s, n) => String(s).padEnd(n);
const summary = { identical: [], drift: [], singleton: [] };
for (const [key, members] of [...groups].sort()) {
  const distinct = new Set(members.map((m) => m.sha256));
  const entry = { logical: members[0].logical, count: members.length, distinct_hashes: distinct.size, members };
  if (members.length === 1) summary.singleton.push(entry);
  else if (distinct.size === 1) summary.identical.push(entry);
  else summary.drift.push(entry);
}

if (!QUIET && !JSON_ONLY) {
  console.log(`\nlineage — ${rows.length} files across ${DIRS.length} roots\n`);
  for (const d of DIRS) {
    const n = rows.filter((r) => r.dir === resolve(d)).length;
    console.log(`  ${pad(d, 58)} ${String(n).padStart(4)} files`);
  }

  console.log(`\nDRIFT — same logical name, different content (${summary.drift.length}):`);
  if (!summary.drift.length) console.log('  none');
  for (const g of summary.drift) {
    console.log(`\n  ${g.logical}  (${g.count} copies, ${g.distinct_hashes} distinct)`);
    const byHash = new Map();
    for (const m of g.members) {
      if (!byHash.has(m.sha256)) byHash.set(m.sha256, []);
      byHash.get(m.sha256).push(m);
    }
    for (const [h, ms] of byHash) {
      console.log(`    ${h.slice(0, 16)}…  ${String(ms[0].bytes).padStart(7)}B  ${ms[0].mtime.slice(0, 10)}  x${ms.length}`);
      for (const m of ms.slice(0, 3)) console.log(`        ${m.dir.replace(/^.*\/unique_apps$/, '<unique_apps>')}/${m.path}`);
      if (ms.length > 3) console.log(`        … ${ms.length - 3} more identical to this`);
    }
  }

  console.log(`\nIDENTICAL duplicates (${summary.identical.length} logical names, no drift):`);
  for (const g of summary.identical.slice(0, 10)) {
    console.log(`  ${pad(g.logical, 56)} x${g.count}`);
  }
  if (summary.identical.length > 10) console.log(`  … ${summary.identical.length - 10} more`);
}

const out = {
  schema: 'proofbundle-lineage/1',
  generated_utc: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
  roots: DIRS.map((d) => resolve(d)),
  algorithm: {
    sha256: sha256Mod ? 'from-scratch sha256.mjs' : 'node:crypto',
    blake3: blake3Mod ? 'from-scratch blake3.mjs' : null,
    sha512: 'node:crypto',
  },
  counts: {
    files: rows.length,
    logical_names: groups.size,
    singleton: summary.singleton.length,
    identical_duplicate_groups: summary.identical.length,
    drift_groups: summary.drift.length,
  },
  files: Object.fromEntries(rows.map((r) => [`${r.dir}/${r.path}`, {
    bytes: r.bytes, mtime: r.mtime, sha256: r.sha256, sha512: r.sha512, blake3: r.blake3, logical: r.logical,
  }])),
  drift: summary.drift.map((g) => ({
    logical: g.logical,
    distinct_hashes: g.distinct_hashes,
    copies: g.members.map((m) => ({ path: `${m.dir}/${m.path}`, sha256: m.sha256, bytes: m.bytes, mtime: m.mtime })),
  })),
  identical_duplicates: summary.identical.map((g) => ({
    logical: g.logical, count: g.count, sha256: g.members[0].sha256,
    copies: g.members.map((m) => `${m.dir}/${m.path}`),
  })),
};
writeFileSync(join(HERE, 'LINEAGE.json'), JSON.stringify(out, null, 1) + '\n');

if (!QUIET) {
  console.log(`\nfiles ${out.counts.files} | logical ${out.counts.logical_names} | `
            + `drift ${out.counts.drift_groups} | identical-dup groups ${out.counts.identical_duplicate_groups}`);
  console.log('wrote conformance/LINEAGE.json');
}
process.exit(out.counts.drift_groups ? 1 : 0);
