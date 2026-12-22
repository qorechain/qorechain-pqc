package pqc

import (
	"bytes"
	"testing"
)

// An ML-KEM encapsulation key is ByteEncode12(t_hat) || rho. A key whose
// t_hat part is all zero passes the FIPS 203 modulus check but carries no
// secret: Encapsulate must refuse it.
func zeroTHatKey(size int) []byte {
	ek := make([]byte, size)
	for i := size - 32; i < size; i++ { // arbitrary rho
		ek[i] = byte(i)
	}
	return ek
}

func TestEncapsulateRefusesZeroTHatKey(t *testing.T) {
	for _, kc := range []KemScheme{MLKEM512, MLKEM768, MLKEM1024} {
		ek := zeroTHatKey(kc.s.PublicKeySize())
		// The underlying library accepts it (modulus check passes).
		if _, err := kc.s.UnmarshalBinaryPublicKey(ek); err != nil {
			t.Fatalf("%s: test key does not decode: %v", kc.Name, err)
		}
		if _, _, err := kc.Encapsulate(ek); err == nil {
			t.Errorf("%s: Encapsulate accepted a key whose t_hat is all zero", kc.Name)
		}
		// Rho all zero as well.
		if _, _, err := kc.Encapsulate(make([]byte, kc.s.PublicKeySize())); err == nil {
			t.Errorf("%s: Encapsulate accepted an all-zero key", kc.Name)
		}
	}
}

func TestEncapsulateKeepsModulusCheck(t *testing.T) {
	// An honest key with its first coefficient set to 4095 >= q: the key
	// structure rule passes it, the FIPS 203 modulus check does not.
	ek, _, err := MLKEM1024.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	ek[0], ek[1] = 0xff, ek[1]|0x0f
	if MLKEM1024.IsWeakPublicKey(ek) {
		t.Fatal("test key fails the key structure rule; it would not reach the modulus check")
	}
	if _, _, err := MLKEM1024.Encapsulate(ek); err == nil {
		t.Error("Encapsulate accepted a key with a coefficient not reduced modulo q")
	}
}

// ML-KEM-512 and ML-KEM-768 keys are judged only by the all-zero check: one
// non-zero t_hat coefficient is enough. ML-KEM-1024 applies the key structure
// rule, which refuses such a key (TestKeyStructureScope).
func TestEncapsulateAcceptsOneNonZeroCoefficient(t *testing.T) {
	for _, kc := range []KemScheme{MLKEM512, MLKEM768} {
		ek := zeroTHatKey(kc.s.PublicKeySize())
		ek[0] = 1
		if _, _, err := kc.Encapsulate(ek); err != nil {
			t.Errorf("%s: Encapsulate refused a key with a non-zero t_hat: %v", kc.Name, err)
		}
	}
}

func TestEncapsulateRoundTripStillWorks(t *testing.T) {
	pub, sec, err := MLKEM1024.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	ct, ss, err := MLKEM1024.Encapsulate(pub)
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := MLKEM1024.Decapsulate(sec, ct)
	if err != nil || !bytes.Equal(ss, ss2) {
		t.Fatal("round trip failed")
	}
}
