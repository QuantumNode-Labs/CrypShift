# CrypShift

[![CI](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/ci.yml)
[![Fuzzing & Side-Channel](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/fuzz.yml/badge.svg)](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/fuzz.yml)
[![NatSpec Docs](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/docs.yml/badge.svg)](https://quantumnode-labs.github.io/CrypShift/)
[![Crates.io](https://img.shields.io/crates/v/crypshift-policy.svg)](https://crates.io/crates/crypshift-policy)
[![PyPI](https://img.shields.io/pypi/v/crypshift.svg)](https://pypi.org/project/crypshift/)
[![npm](https://img.shields.io/npm/v/@crypshift/node.svg)](https://www.npmjs.com/package/@crypshift/node)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)

**Shift-Left Post-Quantum Crypto-Agility & Zero-Downtime Migration SDK** (`MIT OR Apache-2.0`) engineered in memory-safe Rust (`#![forbid(unsafe_code)]`) with native wire-compatible SDKs for **Rust, Python, Node.js / TypeScript, Go, C/C++, and WebAssembly**.

> **Maturity Notice:** CrypShift is **Pre-1.0 (`v0.2.1`)** and has **not yet undergone an independent third-party cryptographic audit**. Review [docs/AUDIT_READINESS.md](docs/AUDIT_READINESS.md) prior to deployment in regulated workloads.

---

## Executive Overview

Migrating production infrastructure to Post-Quantum Cryptography (NIST FIPS 203 `ML-KEM` and FIPS 204 `ML-DSA`) is an operational lifecycle problem: **legacy ciphertexts, rotating key hierarchies, hybrid traffic, and pure post-quantum cutovers must coexist without service downtime**.

CrypShift decouples application code from hardcoded cryptographic algorithms through declarative Shift-Left policies and self-describing binary framing:

1. **Three-Era Migration Governance (YAML / JSON):**
   - **Phase 1 -- Legacy Transition:** Unwrap legacy `RSA-2048..8192 OAEP` (`SHA-256` / `SHA-1`) ciphertexts inside zeroized RAM directly into Version 2 PQC envelopes (`re_seal_from_legacy_rsa_oaep`), and verify historical `RSA PKCS#1/PSS` and `ECDSA P-256/P-384` signatures behind explicit policy gates.
   - **Phase 2 -- Hybrid Post-Quantum (`require_hybrid: true`):** Combine `X25519 + ML-KEM-768/1024` (full-transcript GHP SHA3-256 combiner) and `Ed25519 + ML-DSA-65/87` (non-short-circuiting dual `AND` verification).
   - **Phase 3 -- Pure Post-Quantum (NSA CNSA 2.0):** Cut over cleanly to pure `ML-KEM-768/1024` and `ML-DSA-65/87` ([policies/cnsa-2.0-pure-pqc-l5.yaml](policies/cnsa-2.0-pure-pqc-l5.yaml)).
2. **Zero-Downtime Key & Data Lifecycle (`KemKeySet`, `SigningKeySet`, `SignedPolicyBundle`):**
   - Version 2 envelopes (`25 B` header) and signatures (`12 B` header) embed an authenticated 64-bit `KeyId` for `O(1)` resolution across `Primary`, `DecryptOnly` / `VerifyOnly`, and `Revoked` keys.
   - Persist encrypted keysets at rest (`CSKS` / `CSSK` via `AES-256-GCM`), export public-only JWKS-equivalent `PublicTrustBundle` JSON, idempotently migrate stored ciphertexts (`needs_migration` + `re_seal_envelope`), and hot-reload cryptographically signed policies (`reload_signed_bundle`) with monotonic anti-rollback and TTL enforcement across all 6 languages.
3. **Application-Layer Tokens, Streaming Files & Standard PKIX:**
   - **Post-Quantum Compact Tokens (`CS-PQC+JWT`):** URL-safe JWS-style tokens with pre-verification size bounds (`64 KiB`) and strict post-verification `exp`, `nbf`, `iat`, `iss`, and `aud` claim validation.
   - **Constant-Memory Streaming AEAD (`CSST`):** Chunked `STREAM` encryption (`seal_stream` / `open_stream` and `crypshift seal` / `open`) for multi-gigabyte backups with reordering, truncation, and extension protection.
   - **RFC 5280 / RFC 9881 PKIX Interoperability:** Pure-Rust ASN.1 DER & PEM codecs for `ML-KEM`, `ML-DSA`, `X25519`, and `Ed25519` (`SPKI`, `PKCS#8`, and `X.509 v3` certificates verified against OpenSSL).
4. **Dual Cryptographic Backends & FIPS 140-3 Path:**
   - Wire-compatible `AwsLcBackend` (`aws-lc-rs`, with opt-in `--features fips` routing through `aws-lc-fips-sys`) and 100% pure-Rust `RustCryptoBackend` (`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`).

**Scope Boundary:** CrypShift secures application-layer data-at-rest, message payloads, files, detached signatures, and service tokens. For L4/L7 network transport encryption, pair CrypShift with TLS 1.3 (`rustls` or OpenSSL 3.5+).

---

## Supported Cryptographic Suites

| Suite Identifier | Wire ID | Primitive | Composition | NIST Quantum Level | Public Key (B) | Ciphertext / Sig (B) |
| :--- | :---: | :--- | :--- | :---: | ---: | ---: |
| `x25519-mlkem768` | `0x01` | KEM | Hybrid (`X25519 + ML-KEM-768`) | Category 3 | `1,216` | `1,120` |
| `x25519-mlkem1024` | `0x02` | KEM | Hybrid (`X25519 + ML-KEM-1024`) | Category 5 | `1,600` | `1,600` |
| `mlkem768` | `0x03` | KEM | Pure PQC (`FIPS 203 ML-KEM-768`) | Category 3 | `1,184` | `1,088` |
| `mlkem1024` | `0x04` | KEM | Pure PQC (`FIPS 203 ML-KEM-1024`) | Category 5 | `1,568` | `1,568` |
| `ed25519-mldsa65` | `0x21` | Signature | Hybrid (`Ed25519 + ML-DSA-65`) | Category 3 | `1,984` | `3,373` |
| `ed25519-mldsa87` | `0x22` | Signature | Hybrid (`Ed25519 + ML-DSA-87`) | Category 5 | `2,624` | `4,691` |
| `mldsa65` | `0x23` | Signature | Pure PQC (`FIPS 204 ML-DSA-65`) | Category 3 | `1,952` | `3,309` |
| `mldsa87` | `0x24` | Signature | Pure PQC (`FIPS 204 ML-DSA-87`) | Category 5 | `2,592` | `4,627` |
| `aes-256-gcm` | `0x41` | AEAD | `NIST SP 800-38D` (256-bit key, 96-bit nonce) | Symmetric 256-bit | N/A | `+16` tag |
| `chacha20-poly1305` | `0x42` | AEAD | `RFC 8439` (256-bit key, 96-bit nonce) | Symmetric 256-bit | N/A | `+16` tag |

---

## Installation & Official Package Registries

| Ecosystem | Package | Registry Link | Install Command |
| :--- | :--- | :--- | :--- |
| **Rust (Policy & Migration SDK)** | `crypshift-policy` | [crates.io/crates/crypshift-policy](https://crates.io/crates/crypshift-policy) | `cargo add crypshift-policy` |
| **Rust (Cryptographic Core)** | `crypshift-core` | [crates.io/crates/crypshift-core](https://crates.io/crates/crypshift-core) | `cargo add crypshift-core` |
| **Rust (Cloud KMS & PKCS#11 HSM)** | `crypshift-kms` | [crates.io/crates/crypshift-kms](https://crates.io/crates/crypshift-kms) | `cargo add crypshift-kms` |
| **Rust (DevSecOps CLI)** | `crypshift-cli` | [crates.io/crates/crypshift-cli](https://crates.io/crates/crypshift-cli) | `cargo install crypshift-cli` |
| **Rust (Control Plane & Dashboard)** | `crypshift-control-plane` | [crates.io/crates/crypshift-control-plane](https://crates.io/crates/crypshift-control-plane) | `cargo install crypshift-control-plane` |
| **Rust / WebAssembly** | `crypshift-wasm` | [crates.io/crates/crypshift-wasm](https://crates.io/crates/crypshift-wasm) | `cargo add crypshift-wasm` |
| **Python 3.9+** | `crypshift` | [pypi.org/project/crypshift](https://pypi.org/project/crypshift/) | `pip install crypshift` |
| **Node.js 18+ / TypeScript** | `@crypshift/node` | [npmjs.com/package/@crypshift/node](https://www.npmjs.com/package/@crypshift/node) | `npm install @crypshift/node` |
| **Go (`cgo`)** | `bindings/go` | [github.com/QuantumNode-Labs/CrypShift/bindings/go](https://github.com/QuantumNode-Labs/CrypShift/tree/v0.2.1/bindings/go) | `go get github.com/QuantumNode-Labs/CrypShift/bindings/go@v0.2.1` |
| **CLI Binaries & SLSA Attestations** | `v0.2.1` | [GitHub Releases](https://github.com/QuantumNode-Labs/CrypShift/releases/tag/v0.2.1) | Precompiled Linux, macOS & Windows archives |

```bash
# Rust SDK, KMS/HSM connectors & DevSecOps CLI (crates.io)
cargo add crypshift-policy
cargo add crypshift-kms            # Optional: Cloud KMS & OASIS PKCS#11 v2.40 HSM custody
cargo install crypshift-cli        # Installs the `crypshift` CLI binary

# Python 3.9+ Precompiled Wheels (PyPI: Linux x86_64/aarch64, macOS ARM64, Windows x86_64)
pip install crypshift

# Node.js 18+ / TypeScript Precompiled Addon (npm: Linux, macOS, Windows)
npm install @crypshift/node

# Go SDK (requires libcrypshift_ffi shared library from GitHub Releases or cargo build -p crypshift-ffi --release)
go get github.com/QuantumNode-Labs/CrypShift/bindings/go@v0.2.1
```

---

## Quickstart: Zero-Downtime PQC Migration

### Rust

```rust
use crypshift_policy::{KemKeySet, PolicyEngine, ValidatedPolicy};

// 1. Initialize default NIST Category 3 Hybrid policy (X25519-MLKEM768 + AES-256-GCM).
let engine = PolicyEngine::default_hybrid()?;
let mut keyset = KemKeySet::new();
let kid_l3 = keyset.generate_and_set_primary(&engine)?;

// 2. Seal application data into a Version 2 KeyId-tagged envelope.
let aad = b"tenant:acme|row:42";
let env_l3 = engine.seal_envelope_with_keyset(&keyset, aad, b"customer-pii")?;

// 3. Hot-reload policy to NIST Category 5 rollover (keeping L3 decryptable) and rotate primary key.
engine.reload_policy(ValidatedPolicy::from_file("policies/rollover-l3-to-l5.json")?)?;
let _kid_l5 = keyset.generate_and_set_primary(&engine)?;

// 4. Inspect header without decrypting and idempotently re-seal stored data to Category 5.
assert!(engine.needs_migration(&env_l3, Some(&keyset))?);
let (env_l5, migrated) = engine.re_seal_envelope(&keyset, aad, &env_l3)?;
assert!(migrated);

// 5. Revoke retired Category 3 key (immediately zeroizes RAM) while migrated data opens cleanly.
keyset.revoke(kid_l3)?;
let pt = engine.open_envelope_with_keyset(&keyset, aad, &env_l5)?;
assert_eq!(pt.as_slice(), b"customer-pii");
```

### Python (`PyO3`)

```python
import crypshift

engine = crypshift.PolicyEngine()
keyset = crypshift.KemKeySet()
kid_l3 = keyset.generate_and_set_primary(engine)

env_l3 = engine.seal_envelope_with_keyset(keyset, b"tenant:acme", b"customer-pii")

# Hot-reload policy (or reload_signed_bundle with PQC anti-rollback verification) and rotate key
engine.reload_yaml(rollover_yaml)
keyset.generate_and_set_primary(engine)

if engine.needs_migration(env_l3, keyset):
    env_l5, _ = engine.re_seal_envelope(keyset, b"tenant:acme", env_l3)

keyset.revoke(kid_l3)
assert engine.open_envelope_with_keyset(keyset, b"tenant:acme", env_l5) == b"customer-pii"
```

### Node.js / TypeScript (`@crypshift/node` via `napi-rs`)

```ts
import { PolicyEngine, KemKeySet } from "@crypshift/node";

const engine = new PolicyEngine();
const keyset = new KemKeySet();
const kidL3 = keyset.generateAndSetPrimary(engine);

const envL3 = engine.sealEnvelopeWithKeyset(keyset, Buffer.from("tenant:acme"), Buffer.from("pii"));
engine.reloadYaml(rolloverYaml);
keyset.generateAndSetPrimary(engine);

const { envelope: envL5, migrated } = engine.reSealEnvelope(keyset, Buffer.from("tenant:acme"), envL3);
keyset.revoke(kidL3);
```

### Go (`cgo`)

```go
eng, _ := crypshift.NewDefaultEngine()
defer eng.Close()
ks, _ := crypshift.NewKemKeySet()
defer ks.Close()

kidL3, _ := ks.GenerateAndSetPrimary(eng)
envL3, _ := eng.SealEnvelopeWithKeySet(ks, []byte("tenant:acme"), []byte("pii"))

_ = eng.ReloadYAML(rolloverYAML)
_, _ = ks.GenerateAndSetPrimary(eng)
envL5, _, _ := eng.ReSealEnvelope(ks, []byte("tenant:acme"), envL3)
_ = ks.Revoke(kidL3)
```

Runnable end-to-end examples: [crates/crypshift-policy/examples/zero_downtime_migration.rs](crates/crypshift-policy/examples/zero_downtime_migration.rs), [examples/python_sqlite_live_migration_demo.py](examples/python_sqlite_live_migration_demo.py), [examples/polyglot_e2e_interop.py](examples/polyglot_e2e_interop.py), [bindings/node/test.mjs](bindings/node/test.mjs), [bindings/go/crypshift_test.go](bindings/go/crypshift_test.go), [examples/c_hybrid_pqc.c](examples/c_hybrid_pqc.c), and [examples/js_wasm_pqc.mjs](examples/js_wasm_pqc.mjs).

---

## DevSecOps CLI & GitHub Action

The `crypshift` CLI provides Shift-Left CI policy gates, quantum-debt code scanning (`SARIF 2.1.0` + `CycloneDX 1.6 CBOM`), keyset lifecycle operations, constant-memory `CSST` file encryption, and detached PQC artifact signing:

```bash
# 1. Validate Shift-Left YAML/JSON policies and estimate DB/cookie/header wire overhead
cargo run -p crypshift-cli -- check-policy policies/default-hybrid-l3.yaml
cargo run -p crypshift-cli -- check-policy policies/cnsa-2.0-pure-pqc-l5.yaml
cargo run -p crypshift-cli -- estimate policies/default-hybrid-l3.yaml

# 2. Scan source repositories for quantum-vulnerable primitives (SARIF 2.1.0 & CycloneDX 1.6 CBOM)
cargo run -p crypshift-cli -- scan . --format sarif > crypshift-pqc.sarif
cargo run -p crypshift-cli -- scan . --format cyclonedx > crypshift-cbom.cdx.json

# 3. Manage encrypted CSKS/CSSK keysets, stream-encrypt large files, and sign release artifacts
export CRYPSHIFT_KEK_HEX="$(openssl rand -hex 32)"
cargo run -p crypshift-cli -- keyset init --kind kem --out backup.csks --policy policies/default-hybrid-l3.yaml
cargo run -p crypshift-cli -- seal --keyset backup.csks --in dump.sql --out dump.sql.csst --aad "db:prod"
cargo run -p crypshift-cli -- open --keyset backup.csks --in dump.sql.csst --out dump.restored.sql --aad "db:prod"
```

Integrate directly into GitHub Actions via [action.yml](action.yml):

```yaml
- name: CrypShift PQC Policy Gate & Quantum Debt Scan
  uses: QuantumNode-Labs/CrypShift@v0.2.1
  with:
    policy: policies/default-hybrid-l3.yaml
    scan-path: .
    sarif-output: crypshift-pqc.sarif
    cbom-output: crypshift-cbom.cdx.json
    fail-on-findings: "false"
```

---

## Workspace Architecture

| Crate / Module | Role | Description |
| :--- | :--- | :--- |
| `crypshift-core` | **Core Domain** | Hexagonal ports (`KemPort`, `SignaturePort`, `AeadPort`, `KeyCustodyPort`, `KmsWrapPort`), GHP combiners, zero-alloc hot paths, `aws-lc-rs` & `RustCrypto` backends, opt-in `fips` feature. |
| `crypshift-policy` | **Policy & Migration** | Declarative YAML/JSON policy validator, `PolicyEngine`, `EnvelopeHeaderV2` / `SignatureHeaderV2` (`KeyId`), `KemKeySet` & `SigningKeySet` (`PublicTrustBundle`), `SignedPolicyBundle`, `STREAM` (`CSST`), `CryptoObserver` telemetry, RFC 5280 / RFC 9881 PKIX (`X.509 v3`, `PKCS#8`, `SPKI`), and `CS-PQC+JWT` compact tokens. |
| `crypshift-cli` | **DevSecOps CLI** | Shift-Left CLI (`check-policy`, `cbom`, `scan --format sarif\|cyclonedx`, `estimate`, `keyset`, `seal`/`open`, `sign`/`verify`, `self-test`) + composite GitHub Action ([action.yml](action.yml)). |
| `crypshift-ffi` / `bindings/go` | **C / C++ / Go SDK** | Panic-isolated C-ABI (`include/crypshift.h`, verified under Miri & ASan/UBSan) and race-tested Go `cgo` bindings with full v2 KeySet, `SignedPolicyBundle`, `CS-PQC+JWT`, `CSKS`/`CSSK`, telemetry, and legacy RSA/ECDSA transition parity. |
| `crypshift-py` | **Python SDK** | Native Python 3.9+ `PyO3` extension (`.pyi` stubs) with `KemKeySet`, `SigningKeySet`, `SignedPolicyBundle`, `CS-PQC+JWT`, `CSKS`/`CSSK` persistence, RSA-OAEP/legacy verification bridges, runtime metrics, and explicit `SecretKey.zeroize()`. |
| `crypshift-node` / `bindings/node` | **Node.js / TS SDK** | Native Node.js / TypeScript `napi-rs` addon (`.d.ts` typings) with `KemKeySet`, `SigningKeySet`, `SignedPolicyBundle`, `CS-PQC+JWT`, `CSKS`/`CSSK` persistence, telemetry, and RSA-OAEP/legacy verification bridges. |
| `crypshift-wasm` | **WebAssembly SDK** | Pure-Rust `wasm-bindgen` bindings (`wasm32-unknown-unknown`) with `WasmKemKeySet`, `WasmSigningKeySet`, `SignedPolicyBundle`, `CS-PQC+JWT`, telemetry, and `CSKS`/`CSSK` persistence. |
| `crypshift-verify` / `fuzz` | **Assurance Suite** | Official C2SP Wycheproof FIPS 203/204 vectors across both backends, differential `proptest` & `libFuzzer + ASan` targets, `dudect` Welch *t*-test timing gates, canary secret-leakage suite, and zero-alloc hot-path verification. |
| `crypshift-kms` | **KMS / HSM Custody** | HTTPS TLS 1.2/1.3 (`rustls` + WebPKI & custom Root CA) `KmsWrapPort` connectors for Vault Transit, AWS KMS (live UTC SigV4), GCP Cloud KMS, Azure Key Vault, and native OASIS PKCS#11 v2.40 C-ABI hardware HSMs. |
| `crypshift-control-plane` | **Policy Control Plane** | Signed policy distribution & CycloneDX 1.6 CBOM fleet compliance service with CISO HTML dashboard (`/`), Prometheus/OpenMetrics telemetry (`/metrics`), persistent `SigningKeySet` root key rotation & revocation (`/api/v1/trust-bundle`, `/api/v1/keys/rotate`, `/api/v1/keys/revoke`), constant-time RBAC Bearer auth, HTTP security headers, atomic disk anti-rollback persistence, and hardened Docker Compose deployment. |

---

## Assurance, Verification & Benchmarks

### Cryptographic Provenance & Standards Conformance

CrypShift implements **zero custom lattice, elliptic-curve, or symmetric arithmetic**. All underlying cryptographic primitives delegate to established, independently maintained implementations and are continuously cross-verified in CI:

* **Production Cryptographic Backends:**
  * **AWS-LC (`aws-lc-rs`):** Amazon Web Services' `libcrypto` implementation (derived from BoringSSL), providing high-performance C/assembly `ML-KEM`, `ML-DSA`, `X25519`, `Ed25519`, `AES-256-GCM`, `ChaCha20-Poly1305`, and an opt-in **NIST FIPS 140-3** validated module path (`--features fips`).
  * **RustCrypto & dalek-cryptography:** Pure-Rust `ml-kem` (FIPS 203), `ml-dsa` (FIPS 204), `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `chacha20poly1305`, `sha3`, `sha2`, and `hkdf`, paired with `zeroize` and `subtle`.
  * **Hybrid Constructions:** Hybrid KEM key derivation implements the full-transcript **Giacon-Heuer-Poettering (GHP)** `SHA3-256` combiner (`draft-irtf-cfrg-hybrid-kems`), and hybrid signatures enforce non-short-circuiting dual `AND` verification.
* **Official NIST FIPS 203 / 204 & C2SP Wycheproof Vectors:** Both `AwsLcBackend` and `RustCryptoBackend` execute the official Google / C2SP Wycheproof test vectors for `ML-KEM-768/1024` and `ML-DSA-65/87` ([crates/crypshift-verify/tests/wycheproof_nist_vectors.rs](crates/crypshift-verify/tests/wycheproof_nist_vectors.rs)), validating non-reduced moduli, malformed public/secret keys, mutated signatures, and implicit rejection.
* **Cross-Backend Differential Testing:** Property-based (`proptest`) and coverage-guided `libFuzzer + AddressSanitizer` suites verify bidirectional equivalence -- every envelope sealed or payload signed by `AWS-LC` must decrypt and verify bit-for-bit under `RustCrypto`, and vice versa.
* **External Reference & C-ABI Conformance:** Generated `X.509 v3` chains are validated against the system `openssl verify` CLI; OASIS PKCS#11 v2.40 HSM custody (`cryptoki`) is tested live over C-ABI against `libsofthsm2.so`; `crypshift-ffi` pointer lifetimes are checked under `Miri`; and secret-handling hot paths are gated by `dudect` Welch *t*-test timing analysis.

```bash
# Full workspace verification (unit, CLI E2E, C2SP Wycheproof on both backends, KATs, adversarial, proptest)
RUSTFLAGS="-D warnings" cargo test --workspace

# Statistical constant-time verification (dudect Welch t-test) & Miri FFI formal memory check
cargo run --release -p crypshift-verify --example dudect_constant_time
cargo +nightly miri test -p crypshift-ffi --no-default-features --features pure-rust

# 5-language wire interoperability test (Rust CLI -> Python -> Node.js -> Go -> C ASan/UBSan)
python3 examples/polyglot_e2e_interop.py

# Launch Control Plane, CISO Fleet Dashboard (http://localhost:8080/) & Prometheus /metrics
CRYPSHIFT_CP_KEK_HEX="$(openssl rand -hex 32)" \
CRYPSHIFT_CP_ADMIN_TOKEN="$(openssl rand -hex 24)" \
CRYPSHIFT_CP_INGEST_TOKEN="$(openssl rand -hex 24)" \
docker compose up --build -d

# NatSpec API documentation & release latency benchmarks
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo run --release -p crypshift-verify --example pqc_bench
```

### Measured Performance (`--release`, 200 iterations/op)

| Backend | Hybrid Suite | Keygen | Encap / Sign | Decap / Verify |
| :--- | :--- | ---: | ---: | ---: |
| `aws-lc-rs` | `x25519-mlkem768` | `217.3 us` | `60.6 us` | `68.0 us` |
| `aws-lc-rs` | `x25519-mlkem1024` | `37.1 us` | `75.1 us` | `87.6 us` |
| `rustcrypto` | `x25519-mlkem768` | `94.2 us` | `167.9 us` | `181.0 us` |
| `rustcrypto` | `x25519-mlkem1024` | `137.9 us` | `198.7 us` | `248.0 us` |
| `aws-lc-rs` | `ed25519-mldsa65` | `68.1 us` | `255.8 us` | `98.4 us` |
| `aws-lc-rs` | `ed25519-mldsa87` | `90.1 us` | `320.2 us` | `127.9 us` |
| `rustcrypto` | `ed25519-mldsa65` | `448.6 us` | `749.8 us` | `415.4 us` |
| `rustcrypto` | `ed25519-mldsa87` | `743.0 us` | `6486.8 us` | `674.1 us` |

---

## Documentation & Security

* **Practical PQC Migration Playbook & Architecture Comparison:** [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md)
* **Binary Wire Format & Cryptographic Specification:** [docs/SPEC.md](docs/SPEC.md)
* **Regulatory, FIPS 140-3 & External Audit Readiness:** [docs/AUDIT_READINESS.md](docs/AUDIT_READINESS.md)
* **Threat Model & Vulnerability Disclosure:** [SECURITY.md](SECURITY.md)
* **Contributing Guidelines:** [CONTRIBUTING.md](CONTRIBUTING.md)

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option.

Copyright (c) 2026 [QuantumNode Labs](https://quantumnode.com.co) (`contact@quantumnode.com.co`).
