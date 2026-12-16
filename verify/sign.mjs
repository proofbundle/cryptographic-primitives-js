// SPDX-License-Identifier: AGPL-3.0-or-later
// Dual-signature sealing of SEAL.json.
//
// Two independent signature families over the same bytes: Ed25519 (EdDSA) and
// ECDSA P-256. A break in one family does not carry the other.
//
// KEY PROVENANCE: these keys are generated locally and are a *seal* key, not
// the ProofBundle client's AI-BOM identity. Binding to the client identity
// requires exporting the AI-BOM record's public key from the client and
// re-signing; until then SEAL.sig.json says exactly that, in `identity_binding`.
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const REPO = new URL('..', import.meta.url).pathname;
const KEYDIR = join(REPO, 'keys');
const KEYFILE = join(KEYDIR, 'identity.json');
const SEAL = join(REPO, 'SEAL.json');
const SIG = join(REPO, 'SEAL.sig.json');

function keygen() {
  mkdirSync(KEYDIR, { recursive: true });
  const ed = generateKeyPairSync('ed25519');
  const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const out = {
    note: 'local seal key pair; NOT the ProofBundle client AI-BOM identity',
    ed25519: {
      private_pem: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      public_pem: ed.publicKey.export({ type: 'spki', format: 'pem' }),
    },
    'ecdsa-p256': {
      private_pem: ec.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      public_pem: ec.publicKey.export({ type: 'spki', format: 'pem' }),
    },
  };
  writeFileSync(KEYFILE, JSON.stringify(out, null, 1), { mode: 0o600 });
  console.log('wrote ' + KEYFILE);
}

function fingerprint(pubPem) {
  return createHash('sha256').update(createPublicKey(pubPem).export({ type: 'spki', format: 'der' })).digest('hex');
}

function doSign() {
  if (!existsSync(KEYFILE)) throw new Error('no key file; run: node verify/sign.mjs keygen');
  const keys = JSON.parse(readFileSync(KEYFILE, 'utf8'));
  const bytes = readFileSync(SEAL);
  const edKey = createPrivateKey(keys.ed25519.private_pem);
  const ecKey = createPrivateKey(keys['ecdsa-p256'].private_pem);
  const out = {
    spec: 'PB-SEAL-SIG-1.0.0',
    signed_file: 'SEAL.json',
    signed_sha256: createHash('sha256').update(bytes).digest('hex'),
    signed_bytes: bytes.length,
    identity_binding: 'local seal key -- AI-BOM identity binding pending export from the client',
    signatures: {
      Ed25519: {
        public_key_fingerprint_sha256: fingerprint(keys.ed25519.public_pem),
        signature_b64: sign(null, bytes, edKey).toString('base64'),
      },
      'ECDSA-P256-SHA256': {
        public_key_fingerprint_sha256: fingerprint(keys['ecdsa-p256'].public_pem),
        signature_b64: sign('sha256', bytes, ecKey).toString('base64'),
      },
    },
  };
  writeFileSync(SIG, JSON.stringify(out, null, 1));
  console.log('signed SEAL.json sha256 ' + out.signed_sha256.slice(0, 16) + '... with Ed25519 + ECDSA-P256');
}

function doVerify() {
  const keys = JSON.parse(readFileSync(KEYFILE, 'utf8'));
  const sig = JSON.parse(readFileSync(SIG, 'utf8'));
  const bytes = readFileSync(SEAL);
  const okEd = verify(null, bytes, createPublicKey(keys.ed25519.public_pem), Buffer.from(sig.signatures.Ed25519.signature_b64, 'base64'));
  const okEc = verify('sha256', bytes, createPublicKey(keys['ecdsa-p256'].public_pem), Buffer.from(sig.signatures['ECDSA-P256-SHA256'].signature_b64, 'base64'));
  const okHash = createHash('sha256').update(bytes).digest('hex') === sig.signed_sha256;
  return { okEd, okEc, okHash };
}

export { doVerify };

const cmd = process.argv[2];
if (cmd === 'keygen') keygen();
else if (cmd === 'sign') doSign();
else if (cmd === 'verify') {
  const r = doVerify();
  console.log(JSON.stringify(r));
  process.exit(r.okEd && r.okEc && r.okHash ? 0 : 1);
} else console.log('usage: node verify/sign.mjs keygen|sign|verify');
