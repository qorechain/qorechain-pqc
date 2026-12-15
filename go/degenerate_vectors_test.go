package pqc

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestDegenerateVectors runs the shared cases in vectors/ml-dsa-degenerate.json
// that every binding checks: ML-DSA keys whose t1 part is all zero are refused
// by Verify and flagged by IsDegeneratePublicKey.
func TestDegenerateVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "vectors", "ml-dsa-degenerate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Algorithm, Kind, PublicKey, Message, Signature string
		}
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) != 6 {
		t.Fatalf("expected 6 cases, got %d", len(file.Cases))
	}
	schemes := map[string]SigScheme{"ml-dsa-44": MLDSA44, "ml-dsa-65": MLDSA65, "ml-dsa-87": MLDSA87}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range file.Cases {
		sc, ok := schemes[c.Algorithm]
		if !ok {
			t.Fatalf("unknown algorithm %q", c.Algorithm)
		}
		pub, msg, sig := unhex(c.PublicKey), unhex(c.Message), unhex(c.Signature)
		if sc.Verify(pub, msg, sig) {
			t.Errorf("%s %s: Verify accepted", c.Algorithm, c.Kind)
		}
		if !sc.IsDegeneratePublicKey(pub) {
			t.Errorf("%s %s: not flagged", c.Algorithm, c.Kind)
		}
		// The raw FIPS-204 verifier accepts each case, so the vector tests something.
		pk, err := sc.s.UnmarshalBinaryPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if !sc.s.Verify(pk, msg, sig, nil) {
			t.Errorf("%s %s: raw verifier refuses the case; the vector tests nothing", c.Algorithm, c.Kind)
		}
	}
}
