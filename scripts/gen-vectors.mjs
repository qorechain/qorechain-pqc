// Generates canonical cross-language test vectors for qorechain-pqc.
//
// Source of truth: @noble/post-quantum (audited FIPS-204 / FIPS-203 / FIPS-202).
// Every language binding in this repo MUST reproduce these byte-for-byte:
//   - ML-DSA: keygen(seed) deterministic -> pk; sign is made deterministic with
//     {extraEntropy:false} (FIPS-204 non-hedged) so vectors are reproducible;
//     verify(pk,msg,sig)==true in every binding.
//   - ML-KEM: keygen(seed) deterministic -> (pk,sk); encapsulate(pk, m) with a
//     fixed 32-byte coin m is deterministic -> (ct,ss); decapsulate(ct,sk)==ss.
//   - SHAKE-256: shake256(msg, dkLen) must match.
//
// Outputs (a single run keeps JSON + flat.txt in lockstep):
//   vectors/<alg>.json   — structured, read by the JS/Rust/Go/Python tests
//   vectors/flat.txt     — line-based, read by the C/Java tests
//   vectors/ml-dsa-degenerate.json + ml-dsa-degenerate.flat.txt: ML-DSA public
//     keys that every binding must refuse (see degenerate() below)
//
// Run: node scripts/gen-vectors.mjs
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem512, ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, '..', 'vectors');
const hex = (b) => Buffer.from(b).toString('hex');
const seedN = (n, len) => { const s = new Uint8Array(len); for (let i = 0; i < len; i++) s[i] = (n * 131 + i * 17 + 7) & 0xff; return s; };
const msgN = (n) => new TextEncoder().encode(`qorechain-pqc/vector/${n}`);
const flat = [];

function mldsa(name, scheme) {
  const cases = [];
  for (let i = 0; i < 5; i++) {
    const seed = seedN(i + 1, 32);
    const { publicKey, secretKey } = scheme.keygen(seed); // deterministic from 32-byte seed
    const msg = msgN(i);
    const sig = scheme.sign(msg, secretKey, { extraEntropy: false }); // deterministic (non-hedged)
    if (scheme.verify(sig, msg, publicKey) !== true) throw new Error(`${name} self-verify failed`);
    // secretKey (FIPS-204 expanded sk encoding) lets bindings without seeded
    // keygen (the liboqs-backed C and Python) still vector-test deterministic sign().
    cases.push({ seed: hex(seed), publicKey: hex(publicKey), secretKey: hex(secretKey), message: hex(msg), signature: hex(sig) });
    // Trailing fields are ignored by parsers that don't need them: ... <sig> <secretKey> <seed>
    flat.push(`mldsa ${name} ${hex(publicKey)} ${hex(msg)} ${hex(sig)} ${hex(secretKey)} ${hex(seed)}`);
  }
  return { algorithm: name, fips: 'FIPS-204', sizes: { publicKey: cases[0].publicKey.length / 2, signature: cases[0].signature.length / 2 }, deterministicKeygen: true, cases };
}

function mlkem(name, scheme) {
  const cases = [];
  for (let i = 0; i < 5; i++) {
    const seed = seedN(i + 1, 64); // ML-KEM keygen seed is 64 bytes (d||z)
    const { publicKey, secretKey } = scheme.keygen(seed);
    const coin = seedN(100 + i, 32); // fixed encapsulation coin -> deterministic (ct,ss)
    const { cipherText, sharedSecret } = scheme.encapsulate(publicKey, coin);
    const ss2 = scheme.decapsulate(cipherText, secretKey);
    if (hex(ss2) !== hex(sharedSecret)) throw new Error(`${name} encaps/decaps mismatch`);
    cases.push({ seed: hex(seed), publicKey: hex(publicKey), secretKey: hex(secretKey), cipherText: hex(cipherText), sharedSecret: hex(sharedSecret) });
    flat.push(`mlkem ${name} ${hex(secretKey)} ${hex(cipherText)} ${hex(sharedSecret)}`);
  }
  return { algorithm: name, fips: 'FIPS-203', sizes: { publicKey: cases[0].publicKey.length / 2, cipherText: cases[0].cipherText.length / 2, sharedSecret: cases[0].sharedSecret.length / 2 }, deterministicKeygen: true, cases };
}

function shake() {
  const cases = [];
  for (let i = 0; i < 6; i++) {
    const msg = i === 0 ? new Uint8Array(0) : msgN(i);
    const out32 = hex(shake256(msg, { dkLen: 32 }));
    const out64 = hex(shake256(msg, { dkLen: 64 }));
    cases.push({ message: hex(msg), out32, out64 });
    flat.push(`shake ${msg.length === 0 ? '-' : hex(msg)} ${out32} ${out64}`);
  }
  return { algorithm: 'shake256', fips: 'FIPS-202', cases };
}

// Degenerate ML-DSA public keys: every byte after rho (the first 32 bytes) is
// zero, so t1 = 0. With t1 = 0 and z = 0 the verifier's w1 is 0 whatever the
// challenge, so c~ = SHAKE256(mu || w1Encode(0)) satisfies the FIPS-204
// equation for any message without a secret key. Two keys per level: all zero,
// and t1 = 0 under a non-zero rho. Every binding must return false from verify
// for each case (and IsDegeneratePublicKey must flag the key), while a raw
// FIPS-204 verifier accepts it (checked below).
const DEGENERATE_PARAMS = {
  //            c~ bytes, k, l, gamma1,  z bits, omega, w1 bits
  'ml-dsa-44': [32, 4, 4, 1 << 17, 18, 80, 6],
  'ml-dsa-65': [48, 6, 5, 1 << 19, 20, 55, 4],
  'ml-dsa-87': [64, 8, 7, 1 << 19, 20, 75, 4],
};
const DEGENERATE_MESSAGE = new TextEncoder().encode('any message at all');

function zeroT1Signature(name, publicKey, msg) {
  const [ctLen, k, l, gamma1, zBits, omega, w1Bits] = DEGENERATE_PARAMS[name];
  const tr = shake256(publicKey, { dkLen: 64 });
  const mu = shake256(new Uint8Array([...tr, 0, 0, ...msg]), { dkLen: 64 }); // pure ML-DSA, empty context
  const ct = shake256(new Uint8Array([...mu, ...new Uint8Array((k * 256 * w1Bits) / 8)]), { dkLen: ctLen });
  const z = new Uint8Array((l * 256 * zBits) / 8); // z = 0, packed as gamma1 - z
  let bit = 0;
  for (let i = 0; i < l * 256; i++) {
    for (let j = 0; j < zBits; j++, bit++) if ((gamma1 >> j) & 1) z[bit >> 3] |= 1 << (bit & 7);
  }
  return new Uint8Array([...ct, ...z, ...new Uint8Array(omega + k)]); // no hints
}

function degenerate(schemes) {
  const cases = [];
  for (const [name, scheme] of schemes) {
    const size = vectors[name].sizes.publicKey;
    const zeroT1 = new Uint8Array(size);
    for (let i = 0; i < 32; i++) zeroT1[i] = i + 1; // non-zero rho
    for (const [kind, publicKey] of [['all-zero', new Uint8Array(size)], ['zero-t1', zeroT1]]) {
      const signature = zeroT1Signature(name, publicKey, DEGENERATE_MESSAGE);
      if (signature.length !== vectors[name].sizes.signature) throw new Error(`${name} ${kind}: bad signature size`);
      if (scheme.verify(signature, DEGENERATE_MESSAGE, publicKey) !== true) {
        throw new Error(`${name} ${kind}: the raw verifier does not accept the case; it tests nothing`);
      }
      cases.push({ algorithm: name, kind, publicKey: hex(publicKey), message: hex(DEGENERATE_MESSAGE), signature: hex(signature) });
    }
  }
  return {
    description: 'ML-DSA public keys whose t1 part (every byte after the 32-byte rho) is all zero. ' +
      'Every binding must refuse each case: verify returns false and IsDegeneratePublicKey reports true.',
    fips: 'FIPS-204',
    cases,
  };
}

const vectors = {
  'ml-dsa-44': mldsa('ml-dsa-44', ml_dsa44),
  'ml-dsa-65': mldsa('ml-dsa-65', ml_dsa65),
  'ml-dsa-87': mldsa('ml-dsa-87', ml_dsa87),
  'ml-kem-512': mlkem('ml-kem-512', ml_kem512),
  'ml-kem-768': mlkem('ml-kem-768', ml_kem768),
  'ml-kem-1024': mlkem('ml-kem-1024', ml_kem1024),
  'shake-256': shake(),
};
for (const [k, v] of Object.entries(vectors)) {
  writeFileSync(join(out, `${k}.json`), JSON.stringify(v, null, 2) + '\n');
  console.log(`wrote vectors/${k}.json (${v.cases.length} cases)`);
}
writeFileSync(join(out, 'flat.txt'), flat.join('\n') + '\n');
console.log(`wrote vectors/flat.txt (${flat.length} records)`);

const deg = degenerate([['ml-dsa-44', ml_dsa44], ['ml-dsa-65', ml_dsa65], ['ml-dsa-87', ml_dsa87]]);
writeFileSync(join(out, 'ml-dsa-degenerate.json'), JSON.stringify(deg, null, 2) + '\n');
// Line format: mldsa_degenerate <alg> <kind> <publicKey> <message> <signature>
const degFlat = ['# derived with ml-dsa-degenerate.json by scripts/gen-vectors.mjs',
  ...deg.cases.map((c) => `mldsa_degenerate ${c.algorithm} ${c.kind} ${c.publicKey} ${c.message} ${c.signature}`)];
writeFileSync(join(out, 'ml-dsa-degenerate.flat.txt'), degFlat.join('\n') + '\n');
console.log(`wrote vectors/ml-dsa-degenerate.json + .flat.txt (${deg.cases.length} cases)`);
