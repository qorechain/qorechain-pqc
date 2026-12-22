package pqc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type keyStructureVector struct {
	Name                 string
	Algorithm            string
	PublicKey            string
	WeakV2               bool
	ProbeSignatureVerifies *bool
	ProbeSignatureSha256   string
}

func loadKeyStructureVectors(t *testing.T) (string, []keyStructureVector) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "key-structure-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		ProbeMessage string `json:"probeMessage"`
		Vectors      []keyStructureVector
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no key structure vectors")
	}
	return f.ProbeMessage, f.Vectors
}

func TestKeyStructureVectors(t *testing.T) {
	probe, vs := loadKeyStructureVectors(t)
	if probe != string(keyStructureProbeMessage) {
		t.Fatalf("probe message %q, vectors use %q", keyStructureProbeMessage, probe)
	}
	for _, v := range vs {
		pk, err := hex.DecodeString(v.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		alg := strings.ToLower(v.Algorithm)
		if got := IsWeakPublicKey(alg, pk); got != v.WeakV2 {
			t.Errorf("%s: IsWeakPublicKey = %v, want %v", v.Name, got, v.WeakV2)
		}
		switch alg {
		case "ml-dsa-87", "ml-dsa-65":
			sc := MLDSA87
			if alg == "ml-dsa-65" {
				sc = MLDSA65
			}
			if got := sc.IsWeakPublicKey(pk); got != v.WeakV2 {
				t.Errorf("%s: SigScheme.IsWeakPublicKey = %v, want %v", v.Name, got, v.WeakV2)
			}
		case "ml-kem-1024":
			if got := MLKEM1024.IsWeakPublicKey(pk); got != v.WeakV2 {
				t.Errorf("%s: KemScheme.IsWeakPublicKey = %v, want %v", v.Name, got, v.WeakV2)
			}
			_, _, err := MLKEM1024.Encapsulate(pk)
			if (err != nil) != v.WeakV2 {
				t.Errorf("%s: Encapsulate err = %v, weak = %v", v.Name, err, v.WeakV2)
			}
		default:
			t.Fatalf("%s: unexpected algorithm %s", v.Name, v.Algorithm)
		}
		if alg != "ml-dsa-87" {
			continue
		}
		if v.ProbeSignatureVerifies == nil {
			t.Fatalf("%s: no probe verdict", v.Name)
		}
		probeSig := keyStructureProbeMLDSA87(pk, keyStructureProbeMessage)
		if sum := sha256.Sum256(probeSig); hex.EncodeToString(sum[:]) != v.ProbeSignatureSha256 {
			t.Errorf("%s: key structure probe bytes differ from the chain's", v.Name)
		}
		if got := keyStructureProbeVerifiesMLDSA87(pk); got != *v.ProbeSignatureVerifies {
			t.Errorf("%s: key structure probe = %v, want %v", v.Name, got, *v.ProbeSignatureVerifies)
		}
		// Verify refuses every weak key, so the probe never verifies through it.
		if MLDSA87.Verify(pk, keyStructureProbeMessage, probeSig) {
			t.Errorf("%s: Verify accepted the key structure probe", v.Name)
		}
		if !v.WeakV2 && MLDSA87.IsDegeneratePublicKey(pk) {
			t.Errorf("%s: a key that passes the rule is all zero", v.Name)
		}
	}
}

func TestKeyStructureVerifyRefusesWeakKey(t *testing.T) {
	_, vs := loadKeyStructureVectors(t)
	for _, v := range vs {
		if v.Name != "mldsa87 all 512" {
			continue
		}
		pk, _ := hex.DecodeString(v.PublicKey)
		// The bare FIPS 204 verifier accepts the probe under this key for any
		// message; Verify does not.
		msg := []byte("any message")
		sig := keyStructureProbeMLDSA87(pk, msg)
		key, err := MLDSA87.s.UnmarshalBinaryPublicKey(pk)
		if err != nil {
			t.Fatal(err)
		}
		if !MLDSA87.s.Verify(key, msg, sig, nil) {
			t.Fatal("the bare verifier refused the probe: the vector no longer shows the shape")
		}
		if MLDSA87.Verify(pk, msg, sig) {
			t.Error("Verify accepted a signature under a key the rule refuses")
		}
		return
	}
	t.Fatal("vector not found")
}

func TestKeyStructureHonestKeys(t *testing.T) {
	for _, sc := range []SigScheme{MLDSA44, MLDSA65, MLDSA87} {
		for i := 0; i < 3; i++ {
			pub, sec, err := sc.Keygen()
			if err != nil {
				t.Fatal(err)
			}
			if sc.IsWeakPublicKey(pub) || IsWeakPublicKey(sc.Name, pub) {
				t.Errorf("%s: honest key judged weak", sc.Name)
			}
			msg := []byte("honest")
			sig, err := sc.Sign(sec, msg)
			if err != nil || !sc.Verify(pub, msg, sig) {
				t.Errorf("%s: honest signature refused", sc.Name)
			}
		}
	}
	for _, kc := range []KemScheme{MLKEM512, MLKEM768, MLKEM1024} {
		for i := 0; i < 3; i++ {
			pub, _, err := kc.Keygen()
			if err != nil {
				t.Fatal(err)
			}
			if kc.IsWeakPublicKey(pub) || IsWeakPublicKey(kc.Name, pub) {
				t.Errorf("%s: honest key judged weak", kc.Name)
			}
		}
	}
}

// Only ML-DSA-65, ML-DSA-87 and ML-KEM-1024 are judged, as the chain does;
// other levels, other lengths and unknown names are not weak here.
func TestKeyStructureScope(t *testing.T) {
	// ML-DSA-44 with every t1 coefficient 512: weak in shape, not judged.
	pk44 := make([]byte, MLDSA44.s.PublicKeySize())
	t1 := pk44[mldsaRhoSize:]
	for i := 0; i < len(t1); i += 5 {
		copy(t1[i:], []byte{0x00, 0x02, 0x08, 0x20, 0x80}) // four coefficients of 512
	}
	if MLDSA44.IsWeakPublicKey(pk44) || IsWeakPublicKey("ml-dsa-44", pk44) {
		t.Error("ML-DSA-44 judged")
	}
	// The same t1 pattern at ML-DSA-87 is judged.
	pk87 := make([]byte, MLDSA87.s.PublicKeySize())
	for i := mldsaRhoSize; i < len(pk87); i += 5 {
		copy(pk87[i:], []byte{0x00, 0x02, 0x08, 0x20, 0x80})
	}
	if !MLDSA87.IsWeakPublicKey(pk87) {
		t.Error("ML-DSA-87 with t1 all 512 not judged weak")
	}
	if MLDSA87.IsWeakPublicKey(pk87[:len(pk87)-1]) || IsWeakPublicKey("ml-dsa-87", append(bytes.Clone(pk87), 0)) {
		t.Error("a key of another length was judged")
	}
	if IsWeakPublicKey("ml-dsa-99", pk87) || IsWeakPublicKey("", pk87) {
		t.Error("an unknown algorithm was judged")
	}
	// ML-KEM-512 / 768: one monomial per polynomial passes (only the all-zero
	// check applies), at 1024 it is refused.
	for _, kc := range []KemScheme{MLKEM512, MLKEM768, MLKEM1024} {
		ek := zeroTHatKey(kc.s.PublicKeySize())
		ek[0] = 1 // t_hat[0] = 1 in the first polynomial, all others zero
		weak := kc.IsWeakPublicKey(ek)
		_, _, err := kc.Encapsulate(ek)
		if kc.Name == "ml-kem-1024" {
			if !weak || err == nil {
				t.Errorf("%s: sparse key accepted (weak=%v err=%v)", kc.Name, weak, err)
			}
		} else if weak || err != nil {
			t.Errorf("%s: judged (weak=%v err=%v)", kc.Name, weak, err)
		}
	}
	var zero SigScheme
	if zero.IsWeakPublicKey(pk87) {
		t.Error("zero-value SigScheme judged a key")
	}
	var zk KemScheme
	if zk.IsWeakPublicKey(pk87) {
		t.Error("zero-value KemScheme judged a key")
	}
}
