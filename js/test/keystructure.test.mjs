// Key structure rule (version 2): isWeakPublicKey against the shared vectors
// (verdicts computed by the chain), the key structure probe, and encapsulate
// refusing what the rule refuses (ML-KEM-1024).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as pqc from '../src/index.js';
import { PROBE_MESSAGE, keyStructureProbeMlDsa87, keyStructureProbeVerifiesMlDsa87 } from '../src/keystructure.js';

const here = dirname(fileURLToPath(import.meta.url));
const data = JSON.parse(readFileSync(join(here, '..', '..', 'vectors', 'key-structure-v2.json'), 'utf8'));
const hb = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const schemes = { 'ml-dsa-65': pqc.mldsa65, 'ml-dsa-87': pqc.mldsa87, 'ml-kem-1024': pqc.mlkem1024 };

test('probe message matches the vectors', () => {
  assert.equal(Buffer.from(PROBE_MESSAGE).toString(), data.probeMessage);
  assert.ok(data.vectors.length > 0);
});

for (const v of data.vectors) {
  test(`key structure vector: ${v.Name}`, () => {
    const pk = hb(v.PublicKey);
    const alg = v.Algorithm.toLowerCase();
    assert.equal(pqc.isWeakPublicKey(alg, pk), v.WeakV2);
    assert.equal(schemes[alg].isWeakPublicKey(pk), v.WeakV2);
    if (alg === 'ml-kem-1024') {
      if (v.WeakV2) assert.throws(() => pqc.mlkem1024.encapsulate(pk));
      else assert.equal(pqc.mlkem1024.encapsulate(pk).sharedSecret.length, 32);
    }
    if (alg === 'ml-dsa-87') {
      const probeSig = keyStructureProbeMlDsa87(pk, PROBE_MESSAGE);
      assert.equal(createHash('sha256').update(probeSig).digest('hex'), v.ProbeSignatureSha256);
      assert.equal(keyStructureProbeVerifiesMlDsa87(pk), v.ProbeSignatureVerifies);
    }
  });
}

const t1All512 = (len) => {
  const pk = new Uint8Array(len);
  for (let i = 32; i < len; i += 5) pk.set([0x00, 0x02, 0x08, 0x20, 0x80], i);
  return pk;
};

test('only ML-DSA-65, ML-DSA-87 and ML-KEM-1024 keys of the exact size are judged', () => {
  assert.equal(pqc.isWeakPublicKey('ml-dsa-87', t1All512(2592)), true);
  assert.equal(pqc.isWeakPublicKey('ml-dsa-65', t1All512(1952)), true);
  assert.equal(pqc.isWeakPublicKey('ml-dsa-44', t1All512(1312)), false);
  assert.equal(pqc.mldsa44.isWeakPublicKey(t1All512(1312)), false);
  assert.equal(pqc.isWeakPublicKey('ml-dsa-87', t1All512(2592).subarray(1)), false);
  assert.equal(pqc.isWeakPublicKey('ML-DSA-99', t1All512(2592)), false);
  assert.equal(pqc.isWeakPublicKey('toString', t1All512(2592)), false);
  assert.equal(pqc.isWeakPublicKey('ml-dsa-87', null), false);
  const ek = new Uint8Array(800);
  ek[0] = 1;
  assert.equal(pqc.mlkem512.isWeakPublicKey(ek), false);
});

test('honest keys are not weak', () => {
  for (const s of [pqc.mldsa44, pqc.mldsa65, pqc.mldsa87, pqc.mlkem512, pqc.mlkem768, pqc.mlkem1024]) {
    assert.equal(s.isWeakPublicKey(s.keygen().publicKey), false, s.name);
  }
});
