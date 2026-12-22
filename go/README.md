# qorechain-pqc (Go)

Post-quantum cryptography for [QoreChain](https://github.com/qorechain/qorechain-pqc) — standardized NIST primitives with one consistent API, proven byte-compatible against a shared cross-language test-vector suite.

| Primitive | Standard | Role |
|---|---|---|
| ML-DSA | FIPS-204 | digital signatures (44 · 65 · **87**) |
| ML-KEM | FIPS-203 | key encapsulation (512 · 768 · **1024**) |
| SHAKE-256 | FIPS-202 | extendable-output hash |

Backed by [Cloudflare CIRCL](https://github.com/cloudflare/circl).

## Get

```sh
go get github.com/qorechain/qorechain-pqc/go
```

## Use

```go
import pqc "github.com/qorechain/qorechain-pqc/go"

// ML-DSA-87 signatures
pk, sk, _ := pqc.MLDSA.Keygen()
sig, _ := pqc.MLDSA.Sign(sk, message)          // deterministic (reproducible)
hsig, _ := pqc.MLDSA.SignHedged(sk, message)   // hedged (randomized); the chain accepts both
pqc.MLDSA.Verify(pk, message, sig) // true

// ML-KEM-1024 key encapsulation
ek, dk, _ := pqc.MLKEM.Keygen()
ct, ss, _ := pqc.MLKEM.Encapsulate(ek)
ss2, _ := pqc.MLKEM.Decapsulate(dk, ct) // bytes.Equal(ss, ss2)

// SHAKE-256 + pay-to-pubkey-hash
digest := pqc.Shake256(data, 32)
h := pqc.PubkeyHash(pk, 20)
```

Level values: `MLDSA44/65/87`, `MLKEM512/768/1024` (`MLDSA`/`MLKEM` are the L5 defaults).

Use these package values; a `SigScheme{}` or `KemScheme{}` built by hand has no scheme inside,
and its methods return an error (`Verify` returns false). `Encapsulate` refuses an
encapsulation key whose t_hat part is all zero. `Verify` returns false for an ML-DSA public
key whose t1 part (every byte after the 32-byte rho) is all zero; `IsDegeneratePublicKey`
exposes that check.

`pqc.IsWeakPublicKey(name, pk)` (and `IsWeakPublicKey` on each handle) applies the chain's key
structure rule to ML-DSA-65, ML-DSA-87 and ML-KEM-1024 keys; other levels are not judged.
`Verify` refuses an ML-DSA key that fails it and `Encapsulate` an ML-KEM-1024 key that fails it.

## Interop

Every binding (JS, Rust, Go, C, Python, Java) verifies the same vectors in [`/vectors`](https://github.com/qorechain/qorechain-pqc/tree/main/vectors). See the [root README](https://github.com/qorechain/qorechain-pqc#readme).

## License

Apache-2.0
