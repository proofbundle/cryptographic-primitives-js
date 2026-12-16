#!<host path>
"""2026-11-18 cline. One-command audit of the primitives deposit.

Checks, in order: seal digests vs files, every implemented module imports, the
per-implementation and global merkle roots re-derive from the artifacts, every
OTS stamp matches its target, and vectors map one-to-one onto implementations.
Exit code 0 only if all pass.
"""
import glob, hashlib, json, os, re, subprocess, sys
import blake3

ROOT = '<host path>'
R = os.path.join(ROOT, 'repo')
fails = []


def dg(p):
    b = open(p, 'rb').read()
    return len(b), hashlib.sha256(b).hexdigest(), hashlib.sha384(b).hexdigest(), hashlib.sha3_384(b).hexdigest(), blake3.blake3(b).hexdigest()


def H(fam, d):
    return blake3.blake3(d).digest() if fam == 'blake3' else hashlib.new(fam.replace('_', '-'), d).digest()


def root(leaves, fam):
    lvl = [H(fam, b'\x00' + l) for l in leaves]
    def rec(x):
        if len(x) == 1: return x[0]
        k = 1
        while k * 2 < len(x): k *= 2
        return H(fam, b'\x01' + rec(x[:k]) + rec(x[k:]))
    return rec(lvl).hex()


# 1. seal
seal = json.load(open(f'{R}/SEAL.json'))
bad = 0
for r in seal['files']:
    n, a, b, c, d = dg(os.path.join(R, r['path']))
    if (n, a, b, c, d) != (r['size'], r['sha256'], r['sha384'], r['sha3-384'], r['blake3']):
        bad += 1
print(f'seal: {len(seal["files"])} files, {bad} mismatching')
if bad: fails.append('seal')

# 2. modules import
js = '''const {readdirSync,readFileSync}=require('fs');const {join}=require('path');
(async()=>{let ok=0,bad=[];for(const d of readdirSync('primitives')){for(const f of readdirSync(join('primitives',d))){if(!f.endsWith('.js'))continue;
const p=join('primitives',d,f);const s=readFileSync(p,'utf8');if(!s.includes('IMPLEMENTED = true'))continue;
try{const m=await import('./'+p);if(typeof m.run!=='function')bad.push([p,'no run']);else ok++;}catch(e){bad.push([p,e.message.slice(0,60)]);}}}
console.log(JSON.stringify({ok,bad}));})()'''
res = json.loads(subprocess.run(['node', '-e', js], cwd=R, capture_output=True, text=True, check=True).stdout)
print(f'modules: {res["ok"]} import cleanly, {len(res["bad"])} failures')
if res['bad']: fails.append('imports')

# 3. merkle re-derivation
m = json.load(open(f'{ROOT}/custody/MANIFEST.json'))
checked = 0; rbad = 0; per = []
for impl in m['implementations']:
    src = open(os.path.join(R, impl['module']), encoding='utf-8').read()
    cores = sorted(set(re.findall(r"from '\.\./\.\./src/core/([^']+)'", src)))
    arts = [('module', impl['module'])] + [('core', 'src/core/' + c) for c in cores]
    if impl['vectors_file']: arts.append(('vectors', impl['vectors_file']))
    leaves = []
    for k, p in arts:
        s, a, b, c, d = dg(os.path.join(R, p))
        leaves.append(f"{k}\t{p}\t{s}\t{a}\t{b}\t{c}\t{d}".encode())
    for fam in ('sha256', 'sha384', 'sha3_384', 'blake3'):
        checked += 1
        if root(leaves, fam) != impl['merkle_roots'][fam]: rbad += 1
    per.append(f"{impl['primitive']}\t{json.dumps(impl['merkle_roots'], sort_keys=True)}".encode())
for fam in ('sha256', 'sha384', 'sha3_384', 'blake3'):
    checked += 1
    if root(per, fam) != m['global_merkle_roots'][fam]: rbad += 1
print(f'merkle: {checked} roots re-derived, {rbad} mismatching')
if rbad: fails.append('merkle')

# 4. OTS
for f in ['custody/MANIFEST.json', 'custody/MANIFEST.tsv', 'custody/ALL-VECTORS.jsonl', 'repo/ERROR-LEDGER.md']:
    p = os.path.join(ROOT, f)
    if not os.path.exists(p + '.ots'):
        fails.append('ots-missing:' + f); print('ots: MISSING', f); continue
    out = subprocess.run(['<host path>', 'info', p + '.ots'], capture_output=True, text=True).stdout
    rec = [l.split(': ', 1)[1] for l in out.splitlines() if l.startswith('File sha256 hash:')]
    act = hashlib.sha256(open(p, 'rb').read()).hexdigest()
    if not rec or rec[0] != act:
        fails.append('ots-stale:' + f); print('ots: STALE', f)
print('ots: stamps checked')

# 5. vectors <-> implementations
slugs = {}
for f in glob.glob(f'{R}/primitives/*/*.js'):
    s = open(f, encoding='utf-8').read()
    if 'IMPLEMENTED = true' in s:
        slugs[re.search(r"slug: '([^']*)'", s).group(1)] = os.path.relpath(f, R)
seen = set(); mism = 0
for vf in glob.glob(f'{R}/vectors/*/*.vectors.json'):
    spec = json.load(open(vf))
    mod = spec['module'].replace('repo/', '')
    if slugs.get(spec['primitive']) != mod: mism += 1
    seen.add(spec['primitive'])
missing = [s for s in slugs if s not in seen]
print(f'mapping: {len(slugs)} implementations, {len(seen)} with vectors, {mism} disagreements, {len(missing)} unverified')
if mism or missing: fails.append('mapping')

print('AUDIT:', 'PASS' if not fails else 'FAIL ' + ','.join(fails))
sys.exit(0 if not fails else 2)
