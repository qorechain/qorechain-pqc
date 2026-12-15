// ML-DSA public keys whose t1 part (every byte after the 32-byte rho) is all
// zero: verify refuses them and isDegeneratePublicKey flags them, using the
// shared cases in vectors/ml-dsa-degenerate.json. Valid keys are unaffected.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as pqc from '../src/index.js';

const vdir = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'vectors');
const load = (n) => JSON.parse(readFileSync(join(vdir, n), 'utf8'));
const hb = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const schemes = { 'ml-dsa-44': pqc.mldsa44, 'ml-dsa-65': pqc.mldsa65, 'ml-dsa-87': pqc.mldsa87 };

const cases = load('ml-dsa-degenerate.json').cases;

test('degenerate vectors cover every level and both key kinds', () => {
  assert.equal(cases.length, 6);
  for (const name of Object.keys(schemes)) {
    assert.deepEqual(cases.filter((c) => c.algorithm === name).map((c) => c.kind).sort(), ['all-zero', 'zero-t1']);
  }
});

for (const c of cases) {
  const scheme = schemes[c.algorithm];
  test(`${c.algorithm} ${c.kind}: verify returns false`, () => {
    assert.equal(scheme.verify(hb(c.publicKey), hb(c.message), hb(c.signature)), false);
    assert.equal(pqc.batchVerify(scheme, [{ publicKey: hb(c.publicKey), message: hb(c.message), signature: hb(c.signature) }]), 0);
  });
  test(`${c.algorithm} ${c.kind}: isDegeneratePublicKey is true`, () => {
    assert.equal(scheme.isDegeneratePublicKey(hb(c.publicKey)), true);
  });
}

for (const [name, scheme] of Object.entries(schemes)) {
  test(`${name}: isDegeneratePublicKey is false for valid, short and one-bit keys`, () => {
    for (const v of load(`${name}.json`).cases) {
      assert.equal(scheme.isDegeneratePublicKey(hb(v.publicKey)), false);
      assert.equal(scheme.verify(hb(v.publicKey), hb(v.message), hb(v.signature)), true);
    }
    const { publicKey } = scheme.keygen();
    assert.equal(scheme.isDegeneratePublicKey(publicKey), false);
    const zero = hb(cases.find((c) => c.algorithm === name && c.kind === 'zero-t1').publicKey);
    assert.equal(scheme.isDegeneratePublicKey(zero.subarray(0, zero.length - 1)), false); // wrong length: not judged here
    const one = Uint8Array.from(zero);
    one[one.length - 1] = 1;
    assert.equal(scheme.isDegeneratePublicKey(one), false);
    assert.equal(scheme.isDegeneratePublicKey('not bytes'), false);
  });
}
