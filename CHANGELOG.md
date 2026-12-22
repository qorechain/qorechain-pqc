# Changelog

## [0.2.6] - 2026-12-22

### Behaviour changes

- **ML-KEM-1024 encapsulation refuses public keys with an invalid structure, in every binding.**
  An encapsulation key whose public vector is not the shape an honest key generation produces
  is refused with "the key's public vector is not the shape an honest key generation produces".
  The network refuses such keys too. ML-KEM-512 / 768 keep only the all-zero t_hat check.
- **Go: `Verify` refuses ML-DSA-65 / ML-DSA-87 public keys with an invalid structure**, next to
  the all-zero t1 check. For ML-DSA-87 this costs one extra verification per call.

An honest key fails the rule with probability below 1e-62, so key generation, signatures and
`/vectors` are unchanged.

### Added

- **All bindings: the network's key structure rule (version 2) as a public helper.** Go
  `IsWeakPublicKey(name, pk)` plus `SigScheme.IsWeakPublicKey` / `KemScheme.IsWeakPublicKey`,
  C `qpqc_is_weak_public_key(alg, pk, len)`, Python `qorpqc.is_weak_public_key(level, pk)` plus
  `MlDsa` / `MlKem.is_weak_public_key`, Rust `is_weak_public_key(name, pk)` plus `mldsa::*` /
  `mlkem::*::is_weak_public_key`, JS `isWeakPublicKey(name, pk)` plus `mldsa*` /
  `mlkem*.isWeakPublicKey`, Java `Pqc.isWeakPublicKey(level, pk)`. Judged, as on the network:
  ML-DSA-65 and ML-DSA-87 (every t1 polynomial needs at least 64 of 256 coefficients in
  [64, 959] and at least 64 in [64, 447] or [576, 959]; for ML-DSA-87 a fixed key structure
  probe signature must not verify) and ML-KEM-1024 (every t_hat polynomial needs at least 64
  coefficients in [208, 3120], and its inverse NTT at least 64 coefficients whose centred
  absolute value is above 208). Other levels, other lengths and unknown names are not judged
  (C: an unsupported name is `QPQC_ERR`).
- **Shared key structure vectors.** `vectors/key-structure-v2.json` (verdicts computed by the
  network; flat copy for C and Java `vectors/key-structure-v2.flat.txt`, from
  `scripts/gen-key-structure-flat.mjs`), tested in every binding including the probe bytes.
  The encapsulation tests that used a single non-zero coefficient at ML-KEM-1024 now use
  ML-KEM-512 / 768 or an honest key.

## [0.2.5] - unreleased

### Fixed

- **Every binding now refuses degenerate ML-DSA public keys (all zero, or a zero t1
  vector) in verify, matching the Go binding.** A public key of the right size whose t1
  part (every byte after the 32-byte rho) is all zero, including the all-zero key, now
  makes ML-DSA verify return false in JS/TS, Python, Rust and Java, and 0 in C, at every
  level (44, 65 and 87). Each binding exposes the check under the Go name in its own
  idiom: `isDegeneratePublicKey` (JS), `is_degenerate_public_key` (Python, Rust),
  `mldsaIsDegeneratePublicKey` (Java) and `qpqc_mldsa_is_degenerate_public_key` (C).
  None of the bindings has a separate public key import or parse function, so verify is
  the one place the check applies. Valid keys and signatures are unaffected and still
  match `/vectors`.

### Changed

- Rust binding: ML-DSA dependency updated to fips204 0.5.1. No API change for callers;
  keys, deterministic signatures and verification results are byte-identical to 0.4.6
  and still match `/vectors`.

### Added

- **Shared degenerate-key vectors.** `vectors/ml-dsa-degenerate.json` (flat copy
  `vectors/ml-dsa-degenerate.flat.txt` for C and Java) holds, for ML-DSA-44, 65 and 87,
  an all-zero key and a zero-t1 key with a non-zero rho, each with a message and a
  signature that a plain FIPS-204 verifier accepts. `scripts/gen-vectors.mjs` generates
  them and checks that. Every binding's tests (JS, Python, Rust, Go, Java, C) refuse each
  case and still accept the existing vectors.

## [0.2.4] - unreleased

### Fixed

- **C and Python: deterministic signing no longer touches the process-wide liboqs RNG of
  other callers.** `qpqc_mldsa_sign` / `MlDsa.sign` switched liboqs's single RNG slot to a
  zero filler for the duration of the call and then forced it back to "system". Any other
  liboqs user in the process that drew randomness inside that window got zeros, and an RNG
  the application had installed was discarded after every sign. Both bindings now install
  one dispatcher in that slot, once: it returns zeros only on the thread that is inside the
  deterministic sign and real randomness everywhere else, from the RNG registered with the
  new `qpqc_set_rng` / `qorpqc.set_rng`, else OpenSSL `RAND_bytes` / `os.urandom`. If the
  slot is replaced behind the binding's back, deterministic signing refuses
  (`QPQC_ERR_RNG_REPLACED` / `qorpqc.RngReplacedError`) instead of signing with that RNG.
  Signatures are unchanged and still match `/vectors`. New multi-threaded tests
  `c/test_rng.c` and `python/tests/test_rng.py`. Python package version 0.2.4.
- **C: hybrid sign-bytes builders check their lengths.** `qpqc_hybrid_sign_bytes_v1` and
  `qpqc_hybrid_sign_bytes_v2` now refuse (QPQC_ERR, nothing allocated) a total length that
  would wrap `size_t`, a part longer than the 4-byte length prefix can hold, a NULL buffer with a
  non-zero length and NULL output pointers. Before, a caller passing such lengths got an
  undersized buffer written past its end. The Go, Rust, JS, Python and Java builders already
  refused these inputs. New regression cases in `c/test_vectors.c`.
- **C: every entry point checks its pointers.** `qpqc_mldsa_keygen`, `qpqc_mldsa_sign`,
  `qpqc_mldsa_sign_hedged`, `qpqc_mldsa_verify`, `qpqc_mlkem_encapsulate` and
  `qpqc_mlkem_decapsulate` return QPQC_ERR (verify: <0) for a NULL algorithm, key or output pointer
  and for a NULL message or signature with a non-zero length, instead of dereferencing it.
  `qpqc_shake256` / `qpqc_pubkey_hash` write nothing to a NULL output and zero the output for a
  NULL input with a non-zero length (or an OpenSSL failure). Regression cases in
  `c/test_vectors.c`.
- **Go: `Verify` refuses an ML-DSA public key whose t1 part is all zero.** Every byte string
  of the right length decodes as an ML-DSA public key, and with t1 = 0 anyone can produce a
  signature that verifies for any message. The chain refuses such keys; `Verify` now returns
  false for them too, through the new `SigScheme.IsDegeneratePublicKey`, and also refuses a
  public key of the wrong length up front. Regression tests in `go/degenerate_test.go`
  (including a key-less signature that the bare FIPS-204 equation accepts). Go module version
  0.2.4.
- **Go: `Shake256` and `PubkeyHash` return nil for a negative length** instead of panicking in
  `make`. The QoreChain callers pass a constant length.
- **Go: a zero-value `SigScheme` or `KemScheme` no longer panics.** A handle built by hand
  (`SigScheme{}`, `KemScheme{}`) has no scheme inside. Its methods now return an error and
  `Verify` returns false (`IsDegeneratePublicKey` returns false). Tests in `go/handle_test.go`.
- **C: only the supported algorithm names are accepted.** Every `alg` argument must be
  `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` or `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024` (case
  is ignored, as before). Any other name, including the other schemes liboqs ships, is refused
  with `QPQC_ERR` (verify: <0) before liboqs is called, so the ML-KEM functions never write a
  shared secret larger than the documented 32-byte `ss_out` buffer. They also check the size
  liboqs reports against the new `QPQC_MLKEM_SHARED_SECRET_LEN` (32) before writing.
  `qpqc_mlkem_encapsulate` now leaves `*ct` NULL on every error. Tests in `c/test_inputs.c`,
  run by `make test`. Python and Java already accepted only their documented levels; JS and
  Rust expose one fixed handle per level.
- **All bindings: ML-KEM encapsulation refuses an encapsulation key whose t_hat part is all
  zero.** Such a key decodes and passes the FIPS 203 modulus check, but the shared secret
  encapsulated to it can be computed from the ciphertext alone. Go `Encapsulate`, C
  `qpqc_mlkem_encapsulate`, Python `MlKem.encapsulate`, Rust `mlkem::*::encapsulate`, JS
  `mlkem*.encapsulate` and Java `Pqc.mlkemEncapsulate` refuse it through one helper per binding
  (`validateEncapsulationKey` / `validate_encapsulation_key` / `_validate_encapsulation_key`).
  The FIPS 203 modulus check is unchanged. Keys from a real key generation are unaffected. Tests
  in `go/enckey_test.go`, `c/test_inputs.c`, `python/tests/test_enckey.py`,
  `rust/tests/enckey.rs`, `js/test/enckey.test.mjs` and `java/.../EncapsulationKeyTest.java`.

### Documentation

- **Reserved QoreChain domain strings.** `DESIGN.md` lists the prefixes QoreChain
  applications put in front of what they sign (transaction hybrid signature, proof of
  possession, key derivation, login and off-chain messages), with the rule that each is
  unique and none is a prefix of another.
- **Domain string registry completed.** `DESIGN.md` now lists every domain string the chain
  uses: key rotation, key migration, PQC multisig and its proof of possession, the SVM window
  key binding, the SVM, EVM and Cosmos authenticator sign bytes, layer anchors and bridge
  attestations, plus the hash and commitment domains (rollup, bridge deposit id, SVM loader)
  that a new signed domain must not collide with.

## [0.2.3] — 2026-10-21

### Security

- **Java: Bouncy Castle 1.79 → 1.85.** Versions before 1.85 carry published
  advisories (critical and high), none in the ML-DSA / ML-KEM code this binding
  calls, but dependency scanners flag them in every project that pulls the
  binding in. 1.85 is the latest release that still ships the
  `org.bouncycastle.pqc.crypto` classes, so projects that also use Bouncy
  Castle at an earlier version (such as the QoreChain SDK for Java) keep
  working whichever version their build resolves.

### Changed

- **JavaScript: `@noble/post-quantum` ^0.6.1 → ^0.7.1.** Brings upstream fixes
  (an intermediate overflow in ML-KEM's NTT multiplication, ML-DSA signing draws
  randomness before decoding the secret key, better zeroization). Output is
  identical: every vector still reproduces byte for byte.

### Added

- **Go: `SigScheme.SignHedged`**, the hedged (randomized) signing the other five
  bindings already offered. The chain accepts hedged and deterministic
  signatures alike; `Sign` stays deterministic by default.
- **README: performance table** for the six bindings, and the result of a
  cross-language check: a hedged signature from any binding verifies in all six.

## [0.2.2] — 2026-10-20

### Fixed

- **Documentation: the chain accepts hedged ML-DSA signatures.** The docs and
  comments said the chain's verifier accepts only deterministic signatures. It
  verifies any valid FIPS-204 ML-DSA-87 signature, hedged or deterministic; the
  node signs and verifies with the `fips204` crate. Deterministic signing stays
  the default in every binding (reproducible against the vectors). No code
  change.

## [0.2.1]

### Fixed

- **Hybrid sign-bytes version: both upgrade plan names.** The chain switches to
  the v2 form under either `v3.2.0` (mainnet) or `v3.1.98` (testnet). Every
  binding now exports the list and a `signBytesVersionForApplied` that takes the
  applied height per name, so the correct form is chosen on both networks. The
  singular constant is now `v3.2.0`.
- **Java: stricter secret-key handling.** The Java binding takes a 32-byte ML-DSA
  seed, while the other bindings take the 4,896-byte expanded key. Any input that
  is not exactly a 32-byte seed is now refused.
- **Input validation across bindings.** JS `verify` returns false instead of
  throwing on malformed input; Python checks exact lengths; Java checks lengths
  and nulls and throws `IllegalArgumentException`.
- **Empty chain id** in v2 sign-bytes is refused on the checked entry points in
  every binding (Go `HybridSignBytes`, Rust `try_hybrid_sign_bytes*`).
- **Go:** CIRCL ≥ v1.6.5; Go ≥ 1.25 is required.
- CI builds liboqs 0.16.0 with liboqs-python 0.16.0.1.
