package pqc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type sigVec struct {
	Cases []struct {
		PublicKey string `json:"publicKey"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
	} `json:"cases"`
}
type kemVec struct {
	Cases []struct {
		SecretKey    string `json:"secretKey"`
		CipherText   string `json:"cipherText"`
		SharedSecret string `json:"sharedSecret"`
	} `json:"cases"`
}
type shakeVec struct {
	Cases []struct {
		Message string `json:"message"`
		Out32   string `json:"out32"`
		Out64   string `json:"out64"`
	} `json:"cases"`
}

func load(t *testing.T, name string, v any) {
	p := filepath.Join("..", "vectors", name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
func dh(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMLDSAVectors(t *testing.T) {
	for _, tc := range []struct {
		file string
		sc   SigScheme
	}{{"ml-dsa-44.json", MLDSA44}, {"ml-dsa-65.json", MLDSA65}, {"ml-dsa-87.json", MLDSA87}} {
		var v sigVec
		load(t, tc.file, &v)
		for i, c := range v.Cases {
			if !tc.sc.Verify(dh(t, c.PublicKey), dh(t, c.Message), dh(t, c.Signature)) {
				t.Fatalf("%s case %d failed to verify", tc.file, i)
			}
		}
	}
}

func TestMLKEMVectors(t *testing.T) {
	for _, tc := range []struct {
		file string
		kc   KemScheme
	}{{"ml-kem-512.json", MLKEM512}, {"ml-kem-768.json", MLKEM768}, {"ml-kem-1024.json", MLKEM1024}} {
		var v kemVec
		load(t, tc.file, &v)
		for i, c := range v.Cases {
			ss, err := tc.kc.Decapsulate(dh(t, c.SecretKey), dh(t, c.CipherText))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(ss, dh(t, c.SharedSecret)) {
				t.Fatalf("%s case %d shared-secret mismatch", tc.file, i)
			}
		}
	}
}

func TestShake256Vectors(t *testing.T) {
	var v shakeVec
	load(t, "shake-256.json", &v)
	for i, c := range v.Cases {
		msg := dh(t, c.Message)
		if !bytes.Equal(Shake256(msg, 32), dh(t, c.Out32)) {
			t.Fatalf("shake case %d out32 mismatch", i)
		}
		if !bytes.Equal(Shake256(msg, 64), dh(t, c.Out64)) {
			t.Fatalf("shake case %d out64 mismatch", i)
		}
	}
}

func TestRoundtripAndHelpers(t *testing.T) {
	pk, sk, err := MLDSA.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	// v2: domain ‖ BE64(len chainID) ‖ chainID ‖ BE32(len b0) ‖ b0 ‖ BE32(len auth) ‖ auth
	sb := HybridSignBytesV2("qorechain-test", []byte{1, 2, 3}, []byte{9, 9})
	want := append([]byte(HybridSignBytesDomain), 0, 0, 0, 0, 0, 0, 0, 14)
	want = append(want, []byte("qorechain-test")...)
	want = append(want, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 2, 9, 9)
	if !bytes.Equal(sb, want) {
		t.Fatalf("hybrid framing wrong\n got  %x\n want %x", sb, want)
	}
	// The chain-id is bound: another network must give different bytes.
	if bytes.Equal(sb, HybridSignBytesV2("other-chain", []byte{1, 2, 3}, []byte{9, 9})) {
		t.Fatal("chain-id is not bound into the sign-bytes")
	}
	sig, err := MLDSA.Sign(sk, sb)
	if err != nil {
		t.Fatal(err)
	}
	if !MLDSA.Verify(pk, sb, sig) {
		t.Fatal("roundtrip verify failed")
	}
	if len(PubkeyHash(pk, 20)) != 20 {
		t.Fatal("pubkeyHash len")
	}
	ek, dk, _ := MLKEM.Keygen()
	ct, ss1, _ := MLKEM.Encapsulate(ek)
	ss2, _ := MLKEM.Decapsulate(dk, ct)
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("kem roundtrip mismatch")
	}
}

type sigVecFull struct {
	Cases []struct {
		Seed      string `json:"seed"`
		PublicKey string `json:"publicKey"`
		SecretKey string `json:"secretKey"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
	} `json:"cases"`
}

// Sign is DETERMINISTIC (FIPS-204 section 3.4): it must reproduce the shared
// vectors byte-for-byte. (The chain accepts hedged signatures too.)
func TestMLDSASignDeterministicVectors(t *testing.T) {
	for _, tc := range []struct {
		file string
		sc   SigScheme
	}{{"ml-dsa-44.json", MLDSA44}, {"ml-dsa-65.json", MLDSA65}, {"ml-dsa-87.json", MLDSA87}} {
		var v sigVecFull
		load(t, tc.file, &v)
		for i, c := range v.Cases {
			sig, err := tc.sc.Sign(dh(t, c.SecretKey), dh(t, c.Message))
			if err != nil {
				t.Fatalf("%s case %d sign: %v", tc.file, i, err)
			}
			if !bytes.Equal(sig, dh(t, c.Signature)) {
				t.Fatalf("%s case %d: Sign not deterministic-vector-equal", tc.file, i)
			}
		}
	}
}

// KeygenFromSeed must reproduce the vector publicKey from the 32-byte seed.
func TestMLDSAKeygenFromSeedVectors(t *testing.T) {
	for _, tc := range []struct {
		file string
		sc   SigScheme
	}{{"ml-dsa-44.json", MLDSA44}, {"ml-dsa-65.json", MLDSA65}, {"ml-dsa-87.json", MLDSA87}} {
		var v sigVecFull
		load(t, tc.file, &v)
		for i, c := range v.Cases {
			pub, sec, err := tc.sc.KeygenFromSeed(dh(t, c.Seed))
			if err != nil {
				t.Fatalf("%s case %d keygen: %v", tc.file, i, err)
			}
			if !bytes.Equal(pub, dh(t, c.PublicKey)) || !bytes.Equal(sec, dh(t, c.SecretKey)) {
				t.Fatalf("%s case %d: KeygenFromSeed mismatch", tc.file, i)
			}
		}
	}
}

// QSR-2026-0202: CIRCL ignores bytes after the signature; the chain does not.
func TestVerifyRejectsTrailingBytes(t *testing.T) {
	pub, sec, err := MLDSA.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("trailing bytes must not verify")
	sig, err := MLDSA.Sign(sec, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !MLDSA.Verify(pub, msg, sig) {
		t.Fatal("a well-formed signature must verify")
	}
	if MLDSA.Verify(pub, msg, append(append([]byte{}, sig...), 0x00)) {
		t.Fatal("a signature with a trailing byte verified; the chain rejects it")
	}
	if MLDSA.Verify(pub, msg, sig[:len(sig)-1]) {
		t.Fatal("a truncated signature verified")
	}
}

// Hedged signing: a fresh signature each call, every one valid, none equal
// to the deterministic signature.
func TestSignHedged(t *testing.T) {
	for _, sc := range []SigScheme{MLDSA44, MLDSA65, MLDSA87} {
		pub, sec, err := sc.KeygenFromSeed(make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("qorechain hedged")
		a, err := sc.SignHedged(sec, msg)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := sc.SignHedged(sec, msg)
		det, _ := sc.Sign(sec, msg)
		if string(a) == string(b) || string(a) == string(det) {
			t.Fatalf("%s: hedged signatures must differ from each other and from the deterministic one", sc.Name)
		}
		if !sc.Verify(pub, msg, a) || !sc.Verify(pub, msg, b) {
			t.Fatalf("%s: hedged signature does not verify", sc.Name)
		}
		if _, err := sc.SignHedged([]byte{1, 2, 3}, msg); err == nil {
			t.Fatalf("%s: a malformed secret key must be refused", sc.Name)
		}
	}
}

// A negative output length returns nil instead of panicking.
func TestShake256NegativeLength(t *testing.T) {
	if out := Shake256([]byte("x"), -1); out != nil {
		t.Fatalf("Shake256(-1) = %x, want nil", out)
	}
	if out := PubkeyHash([]byte("x"), -20); out != nil {
		t.Fatalf("PubkeyHash(-20) = %x, want nil", out)
	}
	if out := Shake256([]byte("x"), 0); len(out) != 0 {
		t.Fatalf("Shake256(0) = %x", out)
	}
}
