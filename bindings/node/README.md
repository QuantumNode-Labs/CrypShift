# @crypshift/node

[![CI](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@crypshift/node.svg)](https://www.npmjs.com/package/@crypshift/node)
[![NatSpec Docs](https://github.com/QuantumNode-Labs/CrypShift/actions/workflows/docs.yml/badge.svg)](https://quantumnode-labs.github.io/CrypShift/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/QuantumNode-Labs/CrypShift/blob/main/LICENSE-APACHE)

Native **Node.js & TypeScript (`napi-rs`) Post-Quantum Crypto-Agility & Zero-Downtime Migration SDK** backed by CrypShift's memory-safe Rust cryptographic core (`#![forbid(unsafe_code)]` in core/policy crates, strict RAM zeroization, NIST FIPS 203 `ML-KEM`, and NIST FIPS 204 `ML-DSA`).

Ships **precompiled native N-API binaries** (`Zero-Cargo` install) for:
* Linux `x86_64` (`linux-x64`) & `aarch64` (`linux-arm64`)
* macOS Apple Silicon (`darwin-arm64`)
* Windows `x86_64` (`win32-x64`)

> **Maturity Notice:** CrypShift is **Pre-1.0 (`v0.2.x`)** and has **not yet undergone an independent third-party cryptographic audit**. Review [`docs/AUDIT_READINESS.md`](https://github.com/QuantumNode-Labs/CrypShift/blob/main/docs/AUDIT_READINESS.md) prior to deployment in regulated production workloads.

---

## Installation

```bash
npm install @crypshift/node
```

Full TypeScript declarations (`index.d.ts`) are bundled out of the box (`Node.js >= 18`).

---

## Quickstart: Zero-Downtime Post-Quantum Migration

`@crypshift/node` decouples application logic from hardcoded algorithms using declarative YAML/JSON policies and 25-byte Version 2 self-describing `KeyId` envelopes (wire-compatible across **Rust, Python, Node.js/TypeScript, Go, C/C++, and WebAssembly**):

```ts
import assert from "node:assert/strict";
import { PolicyEngine, KemKeySet } from "@crypshift/node";

// 1. Start with default NIST Category 3 Hybrid PQC policy (X25519 + ML-KEM-768, AES-256-GCM)
const engine = new PolicyEngine();
const keyset = new KemKeySet();
const kidL3 = keyset.generateAndSetPrimary(engine);

// 2. Seal application data into a Version 2 KeyId-tagged envelope
const aad = Buffer.from("tenant:acme|record:42");
const envL3 = engine.sealEnvelopeWithKeyset(keyset, aad, Buffer.from("sensitive-customer-pii"));

// 3. Hot-reload policy to NIST Category 5 rollover (keeping L3 decryptable) and rotate primary key
const rolloverYaml = `
version: 1
policy_id: rollover-l3-to-l5
minimum_quantum_security_level: 3
require_hybrid: true
kem:
  primary: x25519-mlkem1024
  allowed_for_decryption:
    - x25519-mlkem1024
    - x25519-mlkem768
signature:
  primary: ed25519-mldsa87
  allowed_for_verification:
    - ed25519-mldsa87
    - ed25519-mldsa65
aead:
  primary: aes-256-gcm
  allowed_for_decryption:
    - aes-256-gcm
`;
engine.reloadYaml(rolloverYaml);
const kidL5 = keyset.generateAndSetPrimary(engine);

// 4. Inspect header without decrypting and idempotently migrate ciphertext to NIST Category 5
assert.equal(engine.needsMigration(envL3, keyset), true);
const { envelope: envL5, migrated } = engine.reSealEnvelope(keyset, aad, envL3);
assert.equal(migrated, true);

// 5. Revoke retired Category 3 key (immediately zeroizes secret material in RAM)
keyset.revoke(kidL3);
const plaintext = engine.openEnvelopeWithKeyset(keyset, aad, envL5);
assert.equal(plaintext.toString("utf8"), "sensitive-customer-pii");
```

---

## PQC Signatures, Compact Tokens (`CS-PQC+JWT`) & Signed Policy Governance

```ts
import { PolicyEngine, SigningKeySet } from "@crypshift/node";

const engine = new PolicyEngine();
const signingKeys = new SigningKeySet();
signingKeys.generateAndSetPrimary(engine);

// Export public-only JWKS-style trust bundle for verifying microservices
const trustBundleJson = signingKeys.exportPublicTrustBundleJson();

// 1. Detached Hybrid / Pure Post-Quantum Signatures (Ed25519 + ML-DSA-65/87 or pure ML-DSA)
const sig = engine.signWithKeyset(signingKeys, Buffer.from("ledger-settlement-hash"));
const verifiedSig = engine.verifyWithTrustBundle(
  trustBundleJson,
  Buffer.from("ledger-settlement-hash"),
  sig,
);

// 2. Post-Quantum Compact Service Tokens (CS-PQC+JWT) with exp / nbf / iss / aud validation
const now = Math.floor(Date.now() / 1000);
const claims = Buffer.from(
  JSON.stringify({ iss: "auth.quantumnode", aud: "payments-api", sub: "svc-01", exp: now + 300 }),
);
const token = engine.issueTokenWithKeyset(signingKeys, claims);
const verifiedToken = engine.verifyTokenWithTrustBundle(trustBundleJson, token, {
  nowUnix: now,
  expectedIssuer: "auth.quantumnode",
  expectedAudience: "payments-api",
});

// 3. Cryptographically Signed Policy Bundles with Monotonic Anti-Rollback
const signedBundle = engine.signPolicyBundleJson(
  signingKeys,
  1,
  now,
  now + 86400,
  targetPolicyYaml,
);
const appliedSeq = engine.reloadSignedBundle(signedBundle, trustBundleJson, now);
```

---

## Encrypted KeySet Persistence (`CSKS` / `CSSK`) & Legacy RSA/ECDSA Transition

* **Encrypted At-Rest Key Custody:** Persist `KemKeySet` (`CSKS`) and `SigningKeySet` (`CSSK`) encrypted under a 32-byte `AES-256-GCM` Key-Encryption Key (`saveSealed` / `loadSealed` or `toSealedBytes` / `fromSealedBytes`).
* **Zero-Plaintext-Leakage RSA-OAEP Re-Sealing:** Migrate legacy `rsa-oaep-sha256` or `rsa-oaep-sha1` (`2048..8192`-bit) ciphertexts directly into PQC envelopes inside zeroized Rust RAM via `engine.reSealFromLegacyRsaOaep(...)`.
* **Policy-Gated Legacy Signature Verification:** Verify historical `rsa-pss-sha256`, `rsa-pkcs1-sha256`, `ecdsa-p256-sha256`, and `ecdsa-p384-sha384` signatures during Phase 1 transitions via `engine.verifyLegacyTransition(...)`.

---

## TypeScript API Overview

| Class / Method | Purpose |
| :--- | :--- |
| `new PolicyEngine()` / `PolicyEngine.fromYaml(yaml)` / `fromJson(json)` | Validates Shift-Left cryptographic policy and initializes native PQC backend. |
| `engine.sealEnvelopeWithKeyset(keyset, aad, plaintext)` | Seals data into a Version 2 `KeyId`-tagged hybrid or pure-PQC envelope. |
| `engine.openEnvelopeWithKeyset(keyset, aad, envelope)` | Resolves `KeyId` in `O(1)` (`Primary` or `DecryptOnly`) and authenticates + decrypts. |
| `engine.inspectEnvelope(envelope)` / `needsMigration(envelope, keyset)` | Zero-decryption metadata inspection and compliance drift check. |
| `engine.reSealEnvelope(keyset, aad, envelope)` | Idempotently migrates outdated ciphertexts to the active primary suite and key. |
| `engine.reSealFromLegacyRsaOaep(...)` / `verifyLegacyTransition(...)` | Phase 1 classical `RSA` / `ECDSA` transition bridges behind explicit policy allowlists. |
| `engine.signWithKeyset(...)` / `verifyWithTrustBundle(...)` | Version 2 `KeyId`-tagged `ML-DSA` / `Ed25519 + ML-DSA` signatures. |
| `engine.issueTokenWithKeyset(...)` / `verifyTokenWithTrustBundle(...)` | URL-safe `CS-PQC+JWT` token issuance and strict post-verification claim enforcement. |
| `engine.signPolicyBundleJson(...)` / `reloadSignedBundle(...)` | Signed remote policy governance with monotonic sequence anti-rollback and TTL checks. |
| `engine.metricsJson()` | JSON snapshot of seal/open/sign/verify/migration and legacy-bridge counters. |
| `KemKeySet` / `SigningKeySet` | Key generation, rotation, immediate RAM-zeroizing `revoke(kid)`, and `CSKS`/`CSSK` persistence. |

---

## Documentation & Links

* **Main Repository & Multi-Language SDKs (Rust, Python, Go, C/C++, WASM, KMS/HSM, Control Plane):** https://github.com/QuantumNode-Labs/CrypShift
* **Migration Playbook:** [`docs/MIGRATION_GUIDE.md`](https://github.com/QuantumNode-Labs/CrypShift/blob/main/docs/MIGRATION_GUIDE.md)
* **Binary Wire Specification:** [`docs/SPEC.md`](https://github.com/QuantumNode-Labs/CrypShift/blob/main/docs/SPEC.md)
* **API Reference:** https://quantumnode-labs.github.io/CrypShift/

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
Copyright (c) 2026 [QuantumNode Labs](https://quantumnode.com.co) (`contact@quantumnode.com.co`).

