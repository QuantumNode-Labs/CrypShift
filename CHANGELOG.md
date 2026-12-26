# Changelog

All notable changes to **CrypShift** are documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [0.2.0] - 2026-12-25

### Added
- **Zero-Downtime Key & Data Migration (`crypshift-policy`):** Version 2 `KeyId`-tagged envelopes (`EnvelopeHeaderV2`, 25 bytes) and signatures (`SignatureHeaderV2`, 12 bytes), `KemKeySet` & `SigningKeySet` lifecycle management (`Primary`, `DecryptOnly`/`VerifyOnly`, `Revoked`), JWKS-style `PublicTrustBundle` JSON export, idempotent `re_seal_envelope`, `inspect_envelope` / `needs_migration`, and encrypted at-rest persistence (`CSKS` / `CSSK`) with KEK rotation.
- **Streaming Hybrid PQC AEAD (`STREAM`):** Constant-memory chunked encryption and authentication (`seal_stream` / `open_stream`) for multi-GB files and backups with truncation, reordering, and extension protection.
- **Legacy RSA & ECDSA Transition Support:** Policy-gated `re_seal_from_legacy_rsa_oaep` (unwrapping RSA-2048..8192 OAEP SHA-256/SHA-1 directly into zeroized PQC v2 envelopes) and `verify_legacy_transition` (verify-only ECDSA P-256/P-384 and RSA PKCS#1/PSS).
- **Runtime Migration Telemetry (`CryptoObserver`):** Thread-safe `MigrationMetricsObserver` tracking live `pqc_ops`, `legacy_ops`, `migrated_ops`, `rejected_ops`, and `pqc_readiness_percent`.
- **Pure Post-Quantum CNSA 2.0 Suites (`crypshift-core`, `crypshift-policy`):** Added pure NIST FIPS 203 `ML-KEM-768` (`0x03`, `"mlkem768"`) and `ML-KEM-1024` (`0x04`, `"mlkem1024"`), pure NIST FIPS 204 `ML-DSA-65` (`0x23`, `"mldsa65"`) and `ML-DSA-87` (`0x24`, `"mldsa87"`), `CryptoPolicy::pure_pqc_cnsa_l5()`, and `policies/cnsa-2.0-pure-pqc-l5.yaml` across both `AwsLcBackend` and `RustCryptoBackend`, completing the 3-era `Legacy RSA/ECC -> Hybrid PQC -> Pure PQC` migration lifecycle.
- **Multi-Language Bindings Parity:** Native Node.js / TypeScript addon (`crates/crypshift-node` + `bindings/node` via `napi-rs`), upgraded C-ABI & Go `cgo` bindings, WebAssembly `wasm-bindgen` bindings, and Python `PyO3` bindings with full v2 `KemKeySet` & `SigningKeySet` (`PublicTrustBundle`) parity, `SignedPolicyBundle` hot-reload verification (`reload_signed_bundle`), multi-key PQC compact tokens (`CS-PQC+JWT` with bounded sizes and post-verification `exp`/`nbf`/`iat`/`iss`/`aud` claim enforcement), encrypted `CSKS` / `CSSK` persistence (`to_sealed_bytes`, `from_sealed_bytes`, `save_sealed`, `load_sealed`), runtime migration telemetry (`metrics_json`), legacy `re_seal_from_legacy_rsa_oaep` & `verify_legacy_transition` bridges, and 5-language polyglot wire interoperability suite (`examples/polyglot_e2e_interop.py`).
- **Standard PKIX & Continuous Assurance (`crypshift-policy`, `crypshift-verify`, `fuzz`):** Pure-Rust ASN.1 DER & PEM `SPKI`, `PKCS#8`, and `X.509 v3` certificate issuance and verification for `ML-DSA-65`, `ML-DSA-87`, and `Ed25519` (RFC 5280 Sec 4.1.1.2 + `GeneralizedTime` + OpenSSL interop), C2SP Wycheproof FIPS 203/204 vectors routed directly across `AwsLcBackend` and `RustCryptoBackend`, `dudect` Welch *t*-test constant-time verification, `Miri` FFI checks, and automated secret-leakage canary tests.
- **CLI, GitHub Action & Migration Playbook:** Added `age`-style hardened streaming file encryption & detached v2 signing (`crypshift seal|open|sign|verify` with atomic `0600` temp-file cleanup on auth failure), `crypshift keyset init|rotate|revoke|inspect|export-trust-bundle`, `crypshift scan --format sarif` (`SARIF 2.1.0` + `--fail-on-findings` + shell-injection-safe `action.yml`), `crypshift estimate`, `docs/MIGRATION_GUIDE.md`, `docs/SPEC.md`, `CODE_OF_CONDUCT.md`, strict `clippy` CI enforcement, and automated `.github/workflows/release.yml`.
- **KMS HTTPS TLS 1.3, Native PKCS#11 C-ABI & Control Plane Hardening (`crypshift-kms`, `crypshift-control-plane`):** Native `rustls` TLS 1.2/1.3 transport with Mozilla WebPKI roots and custom Root CA injection across Cloud KMS / Vault adapters, native OASIS PKCS#11 v2.40 C-ABI hardware HSM driver (`cryptoki`, `CKM_AES_GCM` & `CKM_AES_KEY_WRAP_PAD` with non-extractable HSM keys), live UTC AWS SigV4 `Host` signing, `save_kem_keyset_with_kms` / `load_kem_keyset_with_kms`, rotatable & persistent `SigningKeySet` Control Plane root custody (`GET /api/v1/trust-bundle`, `POST /api/v1/keys/rotate`, `POST /api/v1/keys/revoke`, `reload_signed_bundle_with_trust_bundle` across all 6 languages), Prometheus/OpenMetrics `/metrics` exposition with label-injection escaping, hardened non-root multi-stage `Dockerfile` + `docker-compose.yml`, constant-time RBAC Bearer auth, HTTP security headers, atomic disk sequence persistence, and bounded TCP concurrency.

## [0.1.0] - 2026-12-09

### Added
- **Core (`crypshift-core`):** Hexagonal cryptographic domain under `#![forbid(unsafe_code)]`, stack-resident `SecretBytes<N>` / `SecretVec` / `SharedSecret` with `ZeroizeOnDrop`, `subtle::ConstantTimeEq`, and redacted `Debug`.
- **Hybrid Combiners:** Full-transcript GHP SHA3-256 KEM combiner (`X25519-MLKEM768`, `X25519-MLKEM1024`), domain-separated key-bound Hybrid Signature representative (`Ed25519-MLDSA65`, `Ed25519-MLDSA87`), `validate_and_extract_mlkem_ek` FIPS 203 validator, and `HKDF-SHA384` key derivation.
- **Dual Backends:** Wire-compatible `AwsLcBackend` (`aws-lc-rs`) and pure-Rust `RustCryptoBackend` (`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`).
- **Policy Engine (`crypshift-policy`):** Shift-Left declarative YAML/JSON policy parser and validator, 4-byte `WireHeader` / 17-byte `EnvelopeHeader`, and atomic live `reload_policy()` for zero-downtime rollover.
- **Multi-Language Bindings:**
  - C-ABI (`crypshift-ffi` + `include/crypshift.h`) with `catch_unwind` and `crypshift_buffer_free_zeroize`.
  - Go (`bindings/go`) idiomatic `cgo` wrapper with `defer` scrubbing.
  - Python (`crypshift-py`) native `PyO3` extension with `pyproject.toml`, `crypshift.pyi`, and `SecretKey.zeroize()`.
  - WebAssembly (`crypshift-wasm`) pure-Rust `wasm-bindgen` bindings.
- **DevSecOps CLI (`crypshift-cli`):** `check-policy`, `cbom` (Cryptography Bill of Materials), and `self-test` with `1 MiB` bounded reads.
- **Verification (`crypshift-verify` + `fuzz/`):** Official C2SP Wycheproof FIPS 203/204 vectors, differential testing, adversarial exploit PoCs, stateful protocol invariants, zero-allocation `GlobalAlloc` audit, multi-threaded contention tests, and `libFuzzer` targets.
- **Documentation & CI:** Full NatSpec documentation, `SECURITY.md`, `examples/`, and GitHub Actions CI covering Rust, Wycheproof, CLI, ASan/UBSan C-ABI, Go `-race`, Python, and `wasm32-unknown-unknown`.

