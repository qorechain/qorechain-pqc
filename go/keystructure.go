package pqc

import (
	mldsa87 "github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/sha3"
)

// Key structure rule (version 2, as the chain applies it).
//
// Every byte string of the right length decodes as an ML-DSA public key or an
// ML-KEM encapsulation key, including vectors no honest key generation
// produces. The chain refuses such keys; IsWeakPublicKey applies the same rule
// here, and Verify and Encapsulate refuse what it refuses. Only ML-DSA-65,
// ML-DSA-87 and ML-KEM-1024 are judged, as the chain does; every other level
// is not weak here (Verify still refuses an all-zero ML-DSA t1 and Encapsulate
// an all-zero ML-KEM t_hat at every level).
//
// Version 1, for every polynomial of the public vector:
//   - ML-DSA t1 (10-bit coefficients): at least 64 of 256 in [64, 959];
//   - ML-KEM t_hat (12-bit coefficients): at least 64 of 256 in [208, 3120].
//
// Version 2 adds:
//   - ML-DSA t1: at least 64 of 256 in [64, 447] or [576, 959];
//   - ML-DSA-87: the key structure probe (keyStructureProbeMessage) does not
//     verify under the key;
//   - ML-KEM-1024: t = NTT^-1(t_hat) (FIPS 203 Algorithm 10) has at least 64
//     of 256 coefficients whose centred value (in (-q/2, q/2]) is larger than
//     208 in absolute value.
//
// An honest key fails any of these with probability below 1e-62. All-zero
// keys fail version 1.

const (
	ksMinCoeffs = 64
	ksPolyLen   = 256

	mldsaT1PolyBytes   = ksPolyLen * 10 / 8 // 320
	mlkemTHatPolyBytes = ksPolyLen * 12 / 8 // 384
	mlkemQ             = 3329
	mlkem1024K         = 4
)

// keyStructureProbeMessage is the fixed message the key structure probe is
// tried on (pure ML-DSA, empty context).
var keyStructureProbeMessage = []byte("qorechain pqc key structure probe v2")

// IsWeakPublicKey reports whether publicKey, a key of the named algorithm
// ("ml-dsa-65", "ml-dsa-87" or "ml-kem-1024"), fails the chain's key
// structure rule (version 2, which includes version 1). Any other algorithm
// name, and a key that is not exactly the algorithm's size, returns false: it
// is not judged here (wrong sizes are refused elsewhere).
func IsWeakPublicKey(algorithm string, publicKey []byte) bool {
	switch algorithm {
	case MLDSA65.Name:
		return MLDSA65.IsWeakPublicKey(publicKey)
	case MLDSA87.Name:
		return MLDSA87.IsWeakPublicKey(publicKey)
	case MLKEM1024.Name:
		return MLKEM1024.IsWeakPublicKey(publicKey)
	}
	return false
}

// IsWeakPublicKey reports whether publicKey fails the chain's key structure
// rule (see the package function IsWeakPublicKey). Only ML-DSA-65 and
// ML-DSA-87 keys of the exact size are judged; Verify refuses every key this
// returns true for.
func (sc SigScheme) IsWeakPublicKey(publicKey []byte) bool {
	if sc.s == nil || len(publicKey) != sc.s.PublicKeySize() {
		return false
	}
	switch sc.Name {
	case "ml-dsa-65":
		return weakMLDSAT1(publicKey[mldsaRhoSize:], 6)
	case "ml-dsa-87":
		return weakMLDSAT1(publicKey[mldsaRhoSize:], 8) || keyStructureProbeVerifiesMLDSA87(publicKey)
	}
	return false
}

// IsWeakPublicKey reports whether publicKey fails the chain's key structure
// rule (see the package function IsWeakPublicKey). Only ML-KEM-1024 keys of the
// exact size are judged; Encapsulate refuses every key this returns true for.
func (kc KemScheme) IsWeakPublicKey(publicKey []byte) bool {
	if kc.s == nil || kc.Name != "ml-kem-1024" || len(publicKey) != kc.s.PublicKeySize() {
		return false
	}
	return weakMLKEMTHat(publicKey[:mlkem1024K*mlkemTHatPolyBytes], mlkem1024K)
}

// weakMLDSAT1: t1 is k polynomials of 256 coefficients, 10 bits each, packed
// little-endian (FIPS 204 SimpleBitPack), 4 coefficients per 5 bytes. Weak
// when some polynomial has fewer than 64 coefficients in [64, 959] (version 1)
// or in [64, 447] or [576, 959] (version 2).
func weakMLDSAT1(t1 []byte, k int) bool {
	for p := 0; p < k; p++ {
		b := t1[p*mldsaT1PolyBytes : (p+1)*mldsaT1PolyBytes]
		mid, band := 0, 0
		for i := 0; i < mldsaT1PolyBytes; i += 5 {
			c := [4]uint16{
				uint16(b[i]) | uint16(b[i+1]&0x03)<<8,
				uint16(b[i+1]>>2) | uint16(b[i+2]&0x0f)<<6,
				uint16(b[i+2]>>4) | uint16(b[i+3]&0x3f)<<4,
				uint16(b[i+3]>>6) | uint16(b[i+4])<<2,
			}
			for _, v := range c {
				if v >= 64 && v <= 959 {
					mid++
					if v <= 447 || v >= 576 {
						band++
					}
				}
			}
		}
		if mid < ksMinCoeffs || band < ksMinCoeffs {
			return true
		}
	}
	return false
}

// weakMLKEMTHat: t_hat is k polynomials of 256 coefficients, 12 bits each
// (FIPS 203 ByteEncode12), 2 coefficients per 3 bytes. Weak when some
// polynomial has fewer than 64 coefficients in [208, 3120] (version 1; a
// coefficient not reduced mod q does not count), or when its inverse NTT has
// fewer than 64 coefficients with |centred value| > 208 (version 2; t_hat is
// reduced mod q first so the transform stays defined).
func weakMLKEMTHat(t []byte, k int) bool {
	for p := 0; p < k; p++ {
		b := t[p*mlkemTHatPolyBytes : (p+1)*mlkemTHatPolyBytes]
		var f [ksPolyLen]uint32
		mid := 0
		for i, j := 0, 0; i < mlkemTHatPolyBytes; i, j = i+3, j+2 {
			c0 := uint32(b[i]) | uint32(b[i+1]&0x0f)<<8
			c1 := uint32(b[i+1]>>4) | uint32(b[i+2])<<4
			for _, v := range [2]uint32{c0, c1} {
				if v >= mlkemQ/16 && v <= mlkemQ-1-mlkemQ/16 {
					mid++
				}
			}
			f[j], f[j+1] = c0%mlkemQ, c1%mlkemQ
		}
		if mid < ksMinCoeffs {
			return true
		}
		mlkemInvNTT(&f)
		n := 0
		for _, v := range f {
			c := int32(v)
			if c > mlkemQ/2 {
				c -= mlkemQ
			}
			if c > mlkemQ/16 || c < -mlkemQ/16 {
				n++
			}
		}
		if n < ksMinCoeffs {
			return true
		}
	}
	return false
}

// mlkemZetas[i] = 17^BitRev7(i) mod q (FIPS 203, Appendix A).
var mlkemZetas = func() [128]uint32 {
	var z [128]uint32
	for i := 0; i < 128; i++ {
		r := 0
		for b := 0; b < 7; b++ {
			if i&(1<<b) != 0 {
				r |= 1 << (6 - b)
			}
		}
		v := uint32(1)
		for e := 0; e < r; e++ {
			v = v * 17 % mlkemQ
		}
		z[i] = v
	}
	return z
}()

// mlkemInvNTT is FIPS 203 Algorithm 10 (NTT^-1) on coefficients reduced mod
// q; it ends with the multiplication by 128^-1 = 3303 mod q.
func mlkemInvNTT(f *[ksPolyLen]uint32) {
	i := 127
	for length := 2; length <= 128; length <<= 1 {
		for start := 0; start < ksPolyLen; start += 2 * length {
			zeta := mlkemZetas[i]
			i--
			for j := start; j < start+length; j++ {
				t := f[j]
				f[j] = (t + f[j+length]) % mlkemQ
				f[j+length] = zeta * ((f[j+length] + mlkemQ - t) % mlkemQ) % mlkemQ
			}
		}
	}
	for j := range f {
		f[j] = f[j] * 3303 % mlkemQ
	}
}

// ML-DSA-87 sizes (FIPS 204).
const (
	mldsa87CTilde  = 64
	mldsa87ZBytes  = 7 * 640 // l = 7 polynomials, 20 bits per coefficient
	mldsa87HBytes  = 83      // omega + k = 75 + 8
	mldsa87W1Bytes = 8 * 128 // k = 8 polynomials of w1, 4 bits per coefficient
)

// keyStructureProbeMLDSA87 builds the key structure probe for an ML-DSA-87
// public key and msg (pure ML-DSA, empty context): c~ = H(mu || w1Encode(0)),
// z = 0, h = 0. It verifies only under a key no honest key generation
// produces.
func keyStructureProbeMLDSA87(pub, msg []byte) []byte {
	tr := shake256n(64, pub)
	mu := shake256n(64, tr, []byte{0, 0}, msg) // M' = 0x00 || 0x00 (empty context) || M
	cTilde := shake256n(mldsa87CTilde, mu, make([]byte, mldsa87W1Bytes))
	sig := make([]byte, mldsa87CTilde+mldsa87ZBytes+mldsa87HBytes)
	copy(sig, cTilde)
	// z = 0 is stored as gamma1 - 0 = 2^19 in 20 bits: 00 00 08 00 80 per two
	// coefficients. h = 0 leaves the hint bytes zero.
	z := sig[mldsa87CTilde : mldsa87CTilde+mldsa87ZBytes]
	for i := 0; i < len(z); i += 5 {
		z[i+2] = 0x08
		z[i+4] = 0x80
	}
	return sig
}

// keyStructureProbeVerifiesMLDSA87 reports whether the key structure probe
// verifies under pub (the library's FIPS 204 verifier, empty context).
func keyStructureProbeVerifiesMLDSA87(pub []byte) bool {
	var pk mldsa87.PublicKey
	if pk.UnmarshalBinary(pub) != nil {
		return false
	}
	return mldsa87.Verify(&pk, keyStructureProbeMessage, nil, keyStructureProbeMLDSA87(pub, keyStructureProbeMessage))
}

func shake256n(n int, parts ...[]byte) []byte {
	h := sha3.NewShake256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	out := make([]byte, n)
	_, _ = h.Read(out)
	return out
}
