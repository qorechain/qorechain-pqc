// ML-KEM encapsulation keys: ByteEncode12(t_hat) || rho. encapsulate refuses a
// key whose t_hat part is all zero; the FIPS 203 modulus check still applies.
// At ML-KEM-512 / 768 a key with any non-zero t_hat byte is accepted; at
// ML-KEM-1024 the key structure rule applies (keystructure.test.mjs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as pqc from '../src/index.js';

function zeroTHatKey(len) {
  const ek = new Uint8Array(len);
  for (let i = len - 32; i < len; i++) ek[i] = i & 0xff; // arbitrary rho
  return ek;
}

for (const [name, k, len] of [
  ['ml-kem-512', pqc.mlkem512, 800],
  ['ml-kem-768', pqc.mlkem768, 1184],
  ['ml-kem-1024', pqc.mlkem1024, 1568],
]) {
  test(`${name}: encapsulate refuses a key whose t_hat is all zero`, () => {
    assert.throws(() => k.encapsulate(zeroTHatKey(len)), /t_hat/);
    assert.throws(() => k.encapsulate(new Uint8Array(len)), /t_hat/);
  });
  test(`${name}: encapsulate and a key with one non-zero coefficient`, () => {
    const ek = zeroTHatKey(len);
    ek[0] = 1;
    if (name === 'ml-kem-1024') {
      assert.throws(() => k.encapsulate(ek), /honest key generation/);
      return;
    }
    const { cipherText, sharedSecret } = k.encapsulate(ek);
    assert.equal(sharedSecret.length, 32);
    assert.ok(cipherText.length > 0);
  });
  test(`${name}: encapsulate keeps the modulus check`, () => {
    // An honest key with its first coefficient set to 4095 >= q: the key
    // structure rule passes it, the FIPS 203 modulus check does not.
    const ek = k.keygen().publicKey;
    ek[0] = 0xff; ek[1] |= 0x0f;
    assert.equal(k.isWeakPublicKey(ek), false);
    assert.throws(() => k.encapsulate(ek));
  });
  test(`${name}: round trip still works`, () => {
    const { publicKey, secretKey } = k.keygen();
    const { cipherText, sharedSecret } = k.encapsulate(publicKey);
    assert.deepEqual(k.decapsulate(secretKey, cipherText), sharedSecret);
  });
}
