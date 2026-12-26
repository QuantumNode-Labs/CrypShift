# Security Policy -- CrypShift

**QuantumNode-Labs** treats cryptographic memory safety, side-channel resistance, and Shift-Left policy enforcement as critical security invariants.

## Supported Versions

| Crate / Component | Version | Security Support |
| :--- | :--- | :--- |
| `crypshift-core` | `0.2.x` | Active |
| `crypshift-policy` | `0.2.x` | Active |
| `crypshift-ffi` | `0.2.x` | Active |
| `crypshift-py` | `0.2.x` | Active |
| `crypshift-node` | `0.2.x` | Active |
| `crypshift-wasm` | `0.2.x` | Active |
| `crypshift-cli` | `0.2.x` | Active |
| `crypshift-kms` | `0.2.x` | Active |
| `crypshift-control-plane` | `0.2.x` | Active |

## Threat Model and Built-in Mitigations

1. **Memory Safety and Secret Scrubbing:**
   - `#![forbid(unsafe_code)]` is enforced on `crypshift-core`, `crypshift-policy`, `crypshift-py`, `crypshift-node`, `crypshift-wasm`, `crypshift-kms`, `crypshift-control-plane`, `crypshift-verify`, and `crypshift-cli`.
   - All private keys, ephemeral secrets, and shared secrets are wrapped in `SecretBytes<N>` or `SecretVec` implementing `ZeroizeOnDrop`, `subtle::ConstantTimeEq`, and redacted `Debug` (verified by automated canary leakage tests and `dudect` Welch *t*-test timing gates).
   - FFI buffers are scrubbed via `crypshift_buffer_free_zeroize`, wrapped in `std::panic::catch_unwind`, and verified under **Miri** and **ASan + UBSan**.
2. **Hybrid Composition Security:**
   - Hybrid KEM (`X25519-MLKEM768` / `1024`) uses a full-transcript GHP SHA3-256 combiner binding both classical and post-quantum ciphertexts and public keys.
   - Hybrid Signatures (`Ed25519-MLDSA65` / `87`) bind the full hybrid public key hash and suite wire ID into a 120-byte stack representative, enforcing strict conjunction (`ed_ok & pq_ok`) and strict Ed25519 verification (`verify_strict`).
3. **Shift-Left Policy Enforcement:**
   - Declarative YAML/JSON policies reject classical-only suites when `require_hybrid: true` and reject suites below `minimum_nist_level` prior to cryptographic execution.
   - CLI policy loading enforces a strict `1 MiB` file-size cap to prevent memory exhaustion DoS.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected cryptographic, memory-safety, or side-channel vulnerabilities.

1. Report privately via GitHub Security Advisories (`https://github.com/QuantumNode-Labs/CrypShift/security/advisories/new`) or email `contact@quantumnode.com.co`.
2. Include a minimal reproduction, affected crate/commit, and impact assessment.
3. We acknowledge reports within 48 hours and coordinate a patched release before public disclosure.
