package pqc

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/sha3"
)

// forgeZeroT1MLDSA87 builds, without any secret key, a signature that the
// FIPS-204 verification equation accepts for an ML-DSA-87 public key whose t1
// part is all zero: with t1 = 0 and z = 0 the verifier's w1 is 0 whatever the
// challenge, so c~ = H(mu || w1Encode(0)) closes the equation.
func forgeZeroT1MLDSA87(pub, msg []byte) []byte {
	const (
		lambdaBytes = 64 // c~ length for ML-DSA-87
		k, l        = 8, 7
		gamma1      = 1 << 19
		zBits       = 20
		omega       = 75
	)
	tr := make([]byte, 64)
	h := sha3.NewShake256()
	h.Write(pub)
	h.Read(tr)
	mu := make([]byte, 64)
	h = sha3.NewShake256()
	h.Write(tr)
	h.Write([]byte{0, 0}) // pure ML-DSA, empty context
	h.Write(msg)
	h.Read(mu)
	ct := make([]byte, lambdaBytes)
	h = sha3.NewShake256()
	h.Write(mu)
	h.Write(make([]byte, k*256*4/8)) // w1Encode of the zero vector
	h.Read(ct)

	// z = 0, packed as gamma1 - z in 20-bit little-endian fields.
	z := make([]byte, l*256*zBits/8)
	bit := 0
	for i := 0; i < l*256; i++ {
		v := uint32(gamma1)
		for j := 0; j < zBits; j++ {
			if v>>j&1 == 1 {
				z[bit/8] |= 1 << (bit % 8)
			}
			bit++
		}
	}
	hint := make([]byte, omega+k) // no hints
	sig := append(append(append([]byte{}, ct...), z...), hint...)
	return sig
}

func zeroT1Key(size int) []byte {
	pub := make([]byte, size)
	for i := 0; i < 32; i++ { // arbitrary rho
		pub[i] = byte(i + 1)
	}
	return pub
}

func TestVerifyRefusesZeroT1Key(t *testing.T) {
	pub := zeroT1Key(MLDSA87.s.PublicKeySize())
	msg := []byte("any message at all")
	sig := forgeZeroT1MLDSA87(pub, msg)
	if len(sig) != MLDSA87.s.SignatureSize() {
		t.Fatalf("forged signature is %d bytes", len(sig))
	}
	// The raw FIPS-204 equation accepts it: the key protects nothing.
	pk, err := MLDSA87.s.UnmarshalBinaryPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !MLDSA87.s.Verify(pk, msg, sig, nil) {
		t.Fatal("test forgery does not satisfy the raw verifier; fix the test")
	}
	if MLDSA87.Verify(pub, msg, sig) {
		t.Fatal("Verify accepted a signature under a key whose t1 is all zero")
	}
}

func TestIsDegeneratePublicKey(t *testing.T) {
	for _, sc := range []SigScheme{MLDSA44, MLDSA65, MLDSA87} {
		pub := zeroT1Key(sc.s.PublicKeySize())
		if !sc.IsDegeneratePublicKey(pub) {
			t.Errorf("%s: zero-t1 key not flagged", sc.Name)
		}
		real, _, err := sc.Keygen()
		if err != nil {
			t.Fatal(err)
		}
		if sc.IsDegeneratePublicKey(real) {
			t.Errorf("%s: generated key flagged", sc.Name)
		}
		// Wrong length is not judged here: Verify refuses it on length.
		if sc.IsDegeneratePublicKey(pub[:len(pub)-1]) {
			t.Errorf("%s: short key flagged", sc.Name)
		}
		one := bytes.Clone(pub)
		one[len(one)-1] = 1
		if sc.IsDegeneratePublicKey(one) {
			t.Errorf("%s: key with a non-zero t1 byte flagged", sc.Name)
		}
	}
}
