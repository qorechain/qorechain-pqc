// Key structure rule (version 2, as the chain applies it).
//
// Every byte string of the right length decodes as an ML-DSA public key or an
// ML-KEM encapsulation key, including vectors no honest key generation
// produces. The chain refuses such keys; isWeakPublicKey applies the same rule.
// Only ML-DSA-65, ML-DSA-87 and ML-KEM-1024 are judged, as the chain does.
//
// Version 1, for every polynomial of the public vector:
//   - ML-DSA t1 (10-bit coefficients): at least 64 of 256 in [64, 959];
//   - ML-KEM t_hat (12-bit coefficients): at least 64 of 256 in [208, 3120].
// Version 2 adds:
//   - ML-DSA t1: at least 64 of 256 in [64, 447] or [576, 959];
//   - ML-DSA-87: the key structure probe (PROBE_MESSAGE) does not verify;
//   - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64
//     of 256 coefficients whose centred value (in (-q/2, q/2]) is larger than
//     208 in absolute value.
// An honest key fails any of these with probability below 1e-62.
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { shake256 } from '@noble/hashes/sha3.js';

export const PROBE_MESSAGE = new TextEncoder().encode('qorechain pqc key structure probe v2');

const MIN = 64;
const N = 256;
const RHO = 32;
const T1_POLY = (N * 10) / 8; // 320
const THAT_POLY = (N * 12) / 8; // 384
const Q = 3329;
const SIZES = { 'ml-dsa-65': 1952, 'ml-dsa-87': 2592, 'ml-kem-1024': 1568 };

const ZETAS = (() => {
  const z = new Uint32Array(128);
  for (let i = 0; i < 128; i++) {
    let r = 0;
    for (let b = 0; b < 7; b++) if (i & (1 << b)) r |= 1 << (6 - b);
    let v = 1;
    for (let e = 0; e < r; e++) v = (v * 17) % Q;
    z[i] = v;
  }
  return z;
})();

function weakT1(t1, k) {
  for (let p = 0; p < k; p++) {
    const o = p * T1_POLY;
    let mid = 0;
    let band = 0;
    for (let i = o; i < o + T1_POLY; i += 5) {
      const c = [
        t1[i] | ((t1[i + 1] & 0x03) << 8),
        (t1[i + 1] >> 2) | ((t1[i + 2] & 0x0f) << 6),
        (t1[i + 2] >> 4) | ((t1[i + 3] & 0x3f) << 4),
        (t1[i + 3] >> 6) | (t1[i + 4] << 2),
      ];
      for (const v of c) {
        if (v >= 64 && v <= 959) {
          mid++;
          if (v <= 447 || v >= 576) band++;
        }
      }
    }
    if (mid < MIN || band < MIN) return true;
  }
  return false;
}

function invNTT(f) {
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = f[j];
        f[j] = (t + f[j + len]) % Q;
        f[j + len] = (zeta * ((f[j + len] + Q - t) % Q)) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) f[j] = (f[j] * 3303) % Q;
}

function weakTHat(t, k) {
  for (let p = 0; p < k; p++) {
    const o = p * THAT_POLY;
    const f = new Array(N);
    let mid = 0;
    for (let i = o, j = 0; i < o + THAT_POLY; i += 3, j += 2) {
      const c0 = t[i] | ((t[i + 1] & 0x0f) << 8);
      const c1 = (t[i + 1] >> 4) | (t[i + 2] << 4);
      if (c0 >= 208 && c0 <= 3120) mid++;
      if (c1 >= 208 && c1 <= 3120) mid++;
      f[j] = c0 % Q;
      f[j + 1] = c1 % Q;
    }
    if (mid < MIN) return true;
    invNTT(f);
    let n = 0;
    for (const v of f) {
      const c = v > Q / 2 ? v - Q : v;
      if (c > 208 || c < -208) n++;
    }
    if (n < MIN) return true;
  }
  return false;
}

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

// keyStructureProbeMlDsa87(publicKey, message): the key structure probe for an
// ML-DSA-87 key (pure ML-DSA, empty context): c~ = H(mu || w1Encode(0)),
// z = 0, h = 0.
export function keyStructureProbeMlDsa87(publicKey, message) {
  const tr = shake256(publicKey, { dkLen: 64 });
  const mu = shake256(concat(tr, new Uint8Array([0, 0]), message), { dkLen: 64 });
  const cTilde = shake256(concat(mu, new Uint8Array(8 * 128)), { dkLen: 64 });
  const sig = new Uint8Array(64 + 7 * 640 + 83);
  sig.set(cTilde);
  // z = 0 is stored as gamma1 = 2^19 in 20 bits: 00 00 08 00 80 per two
  // coefficients. h = 0 leaves the hint bytes zero.
  for (let i = 64; i < 64 + 7 * 640; i += 5) { sig[i + 2] = 0x08; sig[i + 4] = 0x80; }
  return sig;
}

// Whether the key structure probe verifies under publicKey (noble's FIPS 204
// verifier, empty context).
export function keyStructureProbeVerifiesMlDsa87(publicKey) {
  try {
    return ml_dsa87.verify(keyStructureProbeMlDsa87(publicKey, PROBE_MESSAGE), PROBE_MESSAGE, publicKey) === true;
  } catch {
    return false;
  }
}

// isWeakPublicKey(algorithm, publicKey): whether publicKey, a key of algorithm
// ('ml-dsa-65', 'ml-dsa-87' or 'ml-kem-1024'), fails the chain's key structure
// rule (version 2, which includes version 1). Never throws: any other
// algorithm, a non-Uint8Array and a key that is not exactly the algorithm's
// size return false (not judged here).
export function isWeakPublicKey(algorithm, publicKey) {
  const size = Object.hasOwn(SIZES, algorithm) ? SIZES[algorithm] : undefined;
  if (size === undefined || !(publicKey instanceof Uint8Array) || publicKey.length !== size) return false;
  switch (algorithm) {
    case 'ml-dsa-65': return weakT1(publicKey.subarray(RHO), 6);
    case 'ml-dsa-87': return weakT1(publicKey.subarray(RHO), 8) || keyStructureProbeVerifiesMlDsa87(publicKey);
    default: return weakTHat(publicKey, 4);
  }
}
