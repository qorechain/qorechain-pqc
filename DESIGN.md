# Design notes

## Why standards-only

A NIST PQC standard has **fixed** key/signature sizes and **fixed** bytes. You
cannot "optimize" ML-DSA-87 to produce smaller or different signatures and still
be ML-DSA-87 — the result is a non-standard variant that no other implementation
can verify. That non-interoperability is precisely the failure this library
exists to prevent, so `qorechain-pqc` wraps audited implementations of the final
standards and proves they agree byte-for-byte.

Tested cross-implementation results (each binding verifying signatures/secrets
produced by `@noble/post-quantum`, the FIPS reference):

| Primitive | `@noble` (JS) | Rust `fips204/203` | Go CIRCL | C liboqs | Python liboqs | Java BC |
|---|---|---|---|---|---|---|
| ML-DSA 44/65/87 | ✅ | ✅ | ✅ | ✅ | ✅ | builds in CI |
| ML-KEM 512/768/1024 | ✅ | ✅ | ✅ | ✅ | ✅ | builds in CI |
| SHAKE-256 | ✅ | ✅ | ✅ | ✅ | ✅ | builds in CI |

## Optimizing on-chain footprint (without breaking the standard)

The real levers, in order of impact:

1. **Pick the security level deliberately.** ML-DSA-65 (L3) signatures are ~28%
   smaller than ML-DSA-87 (L5) and remain very strong; ML-KEM-768 ciphertexts are
   smaller than 1024. Choose per use-case.
2. **Pay-to-pubkey-hash.** Store only `pubkeyHash(pk)` (20–32 bytes of SHAKE-256)
   in account state and require the full public key in the transaction. Account
   state stays tiny regardless of the 1–2.5 KB key.
3. **Verify-and-discard signatures.** A signature must live in the transaction
   (block data) but should never be written into the persistent state tree.
4. **Implementation speed.** Each binding uses a fast, audited backend; on-chain
   the cost is *verification*, which is the cheap direction for ML-DSA.

> If signature size is the dominant constraint, FN-DSA (Falcon) gives ~1.3 KB L5
> signatures (3.5× smaller than ML-DSA-87). It is intentionally **not** included
> here: FN-DSA is FIPS-206 *draft* (not final) and its signing path needs
> constant-time floating-point care. Revisit once FIPS-206 is finalized.

## Note for the QoreChain node

The node signs and verifies with the `fips204` crate (FIPS-204 ML-DSA-87, empty
context), so this library — and any standard wallet/tooling — interoperates with
the chain directly. The chain's verifier accepts any valid ML-DSA-87 signature,
hedged or deterministic. The earlier signer, `pqcrypto-dilithium 0.5`, was a
non-standard Dilithium variant whose signatures did not verify under standard
FIPS-204 libraries; it was replaced before mainnet launch (June 2026). The KEM
(`pqcrypto-mlkem`, FIPS-203) and the hash (SHAKE-256, FIPS-202) are standard and
interoperate.

## Domain separation strings reserved by QoreChain

This library signs and verifies raw bytes; it adds no prefix of its own. Applications
that build on it for QoreChain put a domain string in front of what they sign, so that a
signature made for one purpose can never be accepted for another. The strings below are
in use or reserved. Two rules hold for the whole list: every string is unique, and no
string is a prefix of another one.

### Signed domains

Strings that sit in front of bytes a key signs (ML-DSA, hybrid, or a lane's own key).

| String | Purpose | Used by |
|---|---|---|
| `qorechain-pqc-hybrid-v2` | transaction sign bytes for the hybrid (classical + ML-DSA-87) signature | chain (x/pqc) |
| `qorechain-pqc-pop-v1\|` | proof of possession when a key is registered (`chainid\|algo\|account\|hex(key)`); also the bridge validator PQC key registration | chain (x/pqc register-key-v2, x/bridge) |
| `qorechain-pqc-rotate-v1\|` | key rotation: the old and the new key both sign `chainid\|algo\|account\|old\|new` | chain (x/pqc MsgRotatePQCKey) |
| `qorechain-key-migration-v2` | migration of a legacy key to the canonical one | chain (x/pqc) |
| `qorechain-pqc-multisig-v1` | sign bytes of a PQC multisig account transaction | chain (x/pqc) |
| `qorechain-pqc-multisig-pop-v1\|` | proof of possession of each PQC multisig member key | chain (x/pqc) |
| `qorechain-svm-window-key-v1\|` | binding an SVM (Ed25519) key to an account for the SVM window (`chainid\|sender\|base58(key)[\|N]`) | chain (x/pqc), wallet adapter |
| `qorechain-svm-auth-v3` | SVM (Solana-compatible) authenticator sign bytes, bound to the chain id | chain (x/svm) |
| `qorechain-svm-auth-v2` | earlier SVM authenticator sign bytes (no chain id); kept for existing signers | chain (x/svm), wallet adapter |
| `qorechain-evm-auth-v1` | EVM-lane authenticator sign bytes | chain (x/abstractaccount) |
| `qorechain-evm-auth-v2` | EVM-lane authenticator sign bytes with the gas fields bound | chain (x/abstractaccount) |
| `qorechain-cosmos-auth-v1` | Cosmos-lane authenticator sign bytes | chain (x/abstractaccount) |
| `qorechain-multilayer-anchor-v2` | layer anchor attestations | chain (x/multilayer) |
| `qorechain-bridge-attestation-v2` | bridge attestor signatures | chain (x/bridge) |
| `qorechain-bridge-attestation-v3` | QoreChain Bridge attestor signatures (with the EIP-712 domain `QoreChain Bridge`, version `1`) | chain (x/bridge), bridge services |
| `qorechain-siwq-v1\|` | sign-in with QoreChain (login) | QoreSign, QoreX |
| `qorechain-msg-v1\|<chainID>\|` | general off-chain message signing (signArbitrary) | QoreX, SDK |

### Key derivation domains

| String | Purpose | Used by |
|---|---|---|
| `qorechain:pqc:v1\|` | default PQC key derivation from a wallet seed (SHAKE256 of `qorechain:pqc:v1\|address\|mnemonic`) | wallet adapter, SDK, CLI |
| `qorechain:pqc:recovery:v1` | key recovery | wallet adapter |

### Hash and commitment domains

Strings the chain puts in front of what it hashes; no user key signs them, but a new
signed domain must not collide with them either.

| String | Purpose | Used by |
|---|---|---|
| `qorechain-rdk-transition/v2` | rollup state transition commitment | chain (x/rdk) |
| `qorechain-rdk-withdrawal/v2` | rollup withdrawal leaf | chain (x/rdk) |
| `qorechain-rdk-stark/<rollup id>` | STARK proof transcript label of a rollup | chain (x/rdk) |
| `qorechain/rdk/inbox/v1`, `qorechain/rdk/inbox-range/v1` | rollup inbox accumulator and range commitments | chain (x/rdk) |
| `qcb-deposit-id-v1` | QoreChain Bridge deposit id | chain (x/bridge), bridge services |
| `qorechain-svm-loader-verified-v1:`, `-v2:`, `-v3:`, `qorechain-svm-loader-zero-payload:`, `qorechain-svm-loader-chunk-set-v1`, `qorechain-svm-chunked-fingerprint-v1` | SVM program loader fingerprints | chain (x/svm) |
| `qorechain-svm-simulation:`, `qorechain-svm-simulated-slot`, `qorechain-svm-node-identity:` | SVM RPC simulation and node identity (node-local, never on chain) | chain (x/svm RPC) |

Retired, never to be reused: `qorechain-svm-auth-v1`.

If you sign anything for QoreChain that is not on this list, pick a new string, check it
against both rules above, and ask for it to be added here before you ship.

## Vectors

`vectors/*.json` (per algorithm) and `vectors/flat.txt` (line-based, for the C
and Java tests) are generated by `scripts/gen-vectors.mjs` from
`@noble/post-quantum`. ML-DSA/ML-KEM keygen is deterministic from the recorded
seed (so `keygen(seed)` is also checked where the backend supports it); signature
and decapsulation vectors are verified by every binding. ML-DSA `sign` is
DETERMINISTIC (FIPS-204 §3.4) in every binding and must *reproduce* the vector
signatures byte-for-byte, so every binding is checked against the same bytes.
(This is a library default, not a chain rule: the chain verifier accepts hedged
signatures equally.) The liboqs-backed C and Python bindings have no seeded keygen, so
their sign tests use the recorded expanded `secretKey` field instead.
