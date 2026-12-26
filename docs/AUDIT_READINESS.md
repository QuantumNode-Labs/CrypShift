# CrypShift Regulatory, FIPS 140-3, and Cryptographic Audit Readiness

## 1. Cryptographic Module Boundary (Hexagonal Architecture)

CrypShift isolates all cryptographic primitives behind strict hexagonal ports in
`crates/crypshift-core/src/ports.rs`:

- `KemPort`: Hybrid and pure PQC KEM key generation, encapsulation, and decapsulation (`X25519 + ML-KEM-768/1024`, pure `ML-KEM-768/1024` CNSA 2.0, legacy transition `X25519`).
- `SignaturePort`: Dual and pure PQC signature generation and verification (`Ed25519 + ML-DSA-65/87`, pure `ML-DSA-65/87` CNSA 2.0, legacy transition `Ed25519`).
- `AeadPort`: 256-bit authenticated encryption (`AES-256-GCM`, `ChaCha20-Poly1305`) with 96-bit nonces and 128-bit tags.
- `KeyCustodyPort` and `KmsWrapPort`: Zeroizing key custody (`InMemoryKeyStore`, `PersistentSealedVault`, `KmsWrappedVault`) backed by Cloud KMS / HSM connectors (`crates/crypshift-kms`).

### Memory Safety Boundary (`#![forbid(unsafe_code)]`)

The following crates enforce `#![forbid(unsafe_code)]` at the compiler level:

- `crypshift-core`
- `crypshift-policy`
- `crypshift-py`
- `crypshift-node`
- `crypshift-kms`
- `crypshift-control-plane`
- `crypshift-verify`
- `crypshift-cli`
- `crypshift-wasm`

`unsafe` code is strictly isolated to the FFI boundary in `crates/crypshift-ffi`
(C-ABI pointer/length validation and explicit zeroizing buffer release) and verified
under **Miri** (Stacked/Tree Borrows & leak detection) and **AddressSanitizer + UndefinedBehaviorSanitizer** in CI.

## 2. FIPS 140-3 Build Profile (`--features fips`)

CrypShift exposes an opt-in `fips` feature on `crypshift-core`:

```toml
fips = ["backend-aws-lc", "aws-lc-rs?/fips"]
```

When enabled, cryptographic execution routes through `aws-lc-rs` compiled with
`aws-lc-fips-sys` (AWS-LC FIPS 140-3 validated module).

### Build Prerequisites for `--features fips`

- Rust stable toolchain (`>= 1.88` recommended)
- `cmake` (`>= 3.20`)
- `clang` / `libclang-dev` (required by `bindgen`)
- `go` (`>= 1.21`, required by AWS-LC FIPS build scripts)

Command:

```bash
cargo check -p crypshift-core --features fips
```

## 3. Continuous Verification Matrix

Every commit on `main` is gated by `.github/workflows/ci.yml`:

1. 7-bit ASCII and zero-emoji source check across the entire repository.
2. Strict workspace lints via `cargo clippy --workspace --all-targets -- -D warnings`.
3. NatSpec documentation build with `RUSTDOCFLAGS="-D warnings"`.
4. Full workspace test suite with `RUSTFLAGS="-D warnings"`, including:
   - Official C2SP Wycheproof v1 test vectors for **NIST FIPS 203 (`ML-KEM-768`, `ML-KEM-1024`)** and **NIST FIPS 204 (`ML-DSA-65`, `ML-DSA-87`)** executed directly across `AwsLcBackend`, `RustCryptoBackend`, and `PolicyEngine` (`crates/crypshift-verify/tests/wycheproof_nist_vectors.rs`).
   - Frozen Known-Answer Tests (KATs) for `X25519`, `Ed25519`, `SHA3-256`/`SHA3-512` combiners, `HKDF-SHA384`, `AES-256-GCM`, and `ChaCha20-Poly1305` (`crates/crypshift-verify/tests/kat_and_branches.rs`).
   - `proptest` property-based tests and cross-backend differential invariants (`RustCrypto` vs `aws-lc-rs`) covering both hybrid and pure PQC CNSA 2.0 suites.
   - Adversarial tamper, anti-rollback, malformed ASN.1 DER (including RFC 5280 Sec 4.1.1.2 algorithm-substitution), and vault corruption tests.
   - Cloud KMS (AWS SigV4 HMAC-SHA256, GCP Cloud KMS, Azure Key Vault RSA-OAEP-256, HashiCorp Vault Transit over `rustls` TLS 1.3) and native OASIS PKCS#11 v2.40 C-ABI (`cryptoki` against `libsofthsm2.so`) cryptographic conformance tests (`crypshift-kms`).
   - Control Plane constant-time RBAC Bearer authentication, HTTP security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Cache-Control`), atomic sequence & `root.cssk` rotation/revocation persistence, and CycloneDX 1.6 CBOM E2E tests (`crypshift-control-plane`).
   - Standard PKI X.509 v3 (`ML-DSA-65`, `ML-DSA-87`, `Ed25519`) / PKCS#8 / SPKI DER & PEM roundtrips + cryptographic `openssl verify` checks (`crypshift-policy`).
5. C-ABI `crypshift-ffi` v1 + v2 `KemKeySet` verification under `-fsanitize=address,undefined`.
6. Pure-Rust `wasm32-unknown-unknown` build verification (`crypshift-wasm`).
7. Go `cgo` concurrency race detector (`go test -race ./...`).
8. Node.js / TypeScript `napi-rs` zero-downtime migration suite (`bindings/node/test.mjs`).
9. Python PyO3 adversarial suite and live HTTP + SQLite migration test (`crates/crypshift-py/tests/adversarial_py.py`, `examples/python_sqlite_live_migration_demo.py`).
10. Shift-Left CLI policy gates, `SARIF 2.1.0` quantum-debt scanning, streaming `CSST` file encryption, and CycloneDX 1.6 CBOM generation (`crypshift-cli`).
11. Supply-chain dependency vulnerability audit (`cargo-audit` / RustSec) and continuous `libFuzzer + ASan`, `dudect` Welch's *t*-test timing side-channel verification, and `Miri` FFI checks (`.github/workflows/fuzz.yml`).

## 4. External Cryptographic Audit Scope

Before regulated production deployment (banking, defense, or government workloads),
an independent third-party audit should cover:

1. Microarchitectural constant-time behavior and side-channel resistance across `AwsLcBackend` and `RustCryptoBackend` combiners, `STREAM` (`CSST`), and `CS-PQC+JWT` verifiers.
2. KeySet lifecycle transitions (`KemKeySet` / `SigningKeySet` / `PublicTrustBundle`), `CSKS`/`CSSK` at-rest sealing, and legacy `RSA-OAEP` zeroizing unwrap boundaries.
3. FIPS 140-3 CMVP certificate inheritance verification for the target OS/architecture with `--features fips`.
4. `SignedPolicyBundle` anti-rollback, TTL expiration, and root trust-bundle key rotation invariants.

