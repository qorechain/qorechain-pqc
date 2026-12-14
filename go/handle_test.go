package pqc

import "testing"

// A SigScheme or KemScheme built by the caller without a scheme inside (the
// zero value) must not panic: Verify returns false and every other method
// returns an error.

func TestZeroValueSigScheme(t *testing.T) {
	var sc SigScheme
	if _, _, err := sc.Keygen(); err == nil {
		t.Error("Keygen: expected an error")
	}
	if _, _, err := sc.KeygenFromSeed(make([]byte, 32)); err == nil {
		t.Error("KeygenFromSeed: expected an error")
	}
	if _, err := sc.Sign(make([]byte, 32), []byte("m")); err == nil {
		t.Error("Sign: expected an error")
	}
	if _, err := sc.SignHedged(make([]byte, 32), []byte("m")); err == nil {
		t.Error("SignHedged: expected an error")
	}
	if sc.Verify(make([]byte, 32), []byte("m"), make([]byte, 32)) {
		t.Error("Verify: expected false")
	}
	if sc.IsDegeneratePublicKey(make([]byte, 64)) {
		t.Error("IsDegeneratePublicKey: expected false")
	}
}

func TestZeroValueSigSchemeWithName(t *testing.T) {
	sc := SigScheme{Name: "ml-dsa-87"}
	if _, err := sc.SignHedged(make([]byte, 32), []byte("m")); err == nil {
		t.Error("SignHedged: expected an error")
	}
	if sc.Verify(make([]byte, 2592), []byte("m"), make([]byte, 4627)) {
		t.Error("Verify: expected false")
	}
}

func TestZeroValueKemScheme(t *testing.T) {
	var kc KemScheme
	if _, _, err := kc.Keygen(); err == nil {
		t.Error("Keygen: expected an error")
	}
	if _, _, err := kc.Encapsulate(make([]byte, 1568)); err == nil {
		t.Error("Encapsulate: expected an error")
	}
	if _, err := kc.Decapsulate(make([]byte, 3168), make([]byte, 1568)); err == nil {
		t.Error("Decapsulate: expected an error")
	}
}
