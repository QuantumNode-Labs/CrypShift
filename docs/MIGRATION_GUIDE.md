# CrypShift Post-Quantum Migration Playbook & Architecture Guide

This guide provides an engineering playbook for migrating production applications, databases, backups, and microservice authentication from quantum-vulnerable classical cryptography (`RSA`, `ECDSA`, `X25519`/`Ed25519`) to **Hybrid Post-Quantum Cryptography (NIST FIPS 203/204)** and **Pure Post-Quantum CNSA 2.0** without downtime.

---

## 1. Architecture Comparison: Where CrypShift Fits

| Capability | Raw PQC Primitives (`liboqs` / `ml-kem`) | Transport TLS (`OpenSSL 3.5` / `rustls`) | Classical App SDKs (`Google Tink` / `AWS ESDK`) | **CrypShift** |
| :--- | :--- | :--- | :--- | :--- |
| **Layer** | Low-level math | Network transport (L4/L7) | Application data & keys | **Application data, tokens, files & key rollover** |
| **NIST FIPS 203/204 (`ML-KEM`, `ML-DSA`)** | Yes (manual wiring) | Yes (ephemeral TLS key share) | Partial / experimental | **Yes (Hybrid L3/L5 + Pure CNSA 2.0 across 2 backends)** |
| **Key Lifecycle (`Primary`, `DecryptOnly`, `Revoked`)** | No | N/A | Yes (classical) | **Yes (`KemKeySet` & `SigningKeySet` with 8-byte `KeyId`)** |
| **Idempotent DB Re-encryption (`re_seal_envelope`)** | No | N/A | Manual decrypt + encrypt | **Built-in (`needs_migration` + `re_seal_envelope`)** |
| **Legacy `RSA-OAEP` -> PQC In-RAM Bridge** | No | N/A | No | **Built-in (`re_seal_from_legacy_rsa_oaep`)** |
| **PQC Compact Tokens (`CS-PQC+JWT` + JWKS)** | No | N/A | Classical JWT only | **Built-in (`issue_token_with_keyset` + `PublicTrustBundle`)** |
| **Shift-Left CI Scanner (`SARIF` + CycloneDX 1.6 CBOM)** | No | No | No | **Built-in (`crypshift scan --format sarif` + `action.yml`)** |
| **Multi-Language Parity** | C / wrappers | C / Rust | Java, Go, C++, Python | **Rust, Python, Node.js/TS, Go, C/C++, WebAssembly** |

> **Architectural Rule of Thumb:** Use **`rustls` or OpenSSL 3.5+** to protect data-in-transit (HTTPS/mTLS). Use **CrypShift** to protect data-at-rest (database columns, object storage, backups), asynchronous message queues, detached artifact signatures, and service-to-service PQC tokens.

---

## 2. The 4-Phase Zero-Downtime Migration Playbook

### Phase 0: Discovery, SARIF Gate & Wire Sizing (Day 1 -- Zero Code Changes)

Before modifying production services, inventory quantum-vulnerable cryptography and check database/header size constraints:

```bash
# 1. Scan repository and export SARIF 2.1.0 (for GitHub Code Scanning) + CycloneDX 1.6 CBOM
crypshift scan . --format sarif > crypshift-pqc.sarif
crypshift scan . --format cyclonedx > crypshift-cbom.cdx.json

# 2. Check database column, cookie (4 KiB), and NGINX header (8 KiB) limits for target policy
crypshift estimate policies/default-hybrid-l3.yaml
crypshift estimate policies/cnsa-2.0-pure-pqc-l5.yaml
```

**GitHub Actions CI Gate (`action.yml`):**

```yaml
- name: CrypShift PQC Discovery & Policy Gate
  uses: QuantumNode-Labs/CrypShift@v0.2.1
  with:
    policy: policies/default-hybrid-l3.yaml
    scan-path: .
    sarif-output: crypshift-pqc.sarif
    cbom-output: crypshift-cbom.cdx.json

- name: Upload PQC Debt Findings to GitHub Security Tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: crypshift-pqc.sarif
```

**Database Column Sizing Checklist:**
* `x25519-mlkem768` envelope v2 overhead is **1,161 bytes** (`25 B` header + `1,120 B` KEM ciphertext + `16 B` AEAD tag). Migrate `VARCHAR(255)` columns to `BYTEA` (PostgreSQL), `BLOB` (SQLite/MySQL), or unrestricted `TEXT` (Base64).
* `ed25519-mldsa65` compact tokens (`CS-PQC+JWT`) are **~4.8 KiB**. Pass PQC tokens in `Authorization: Bearer <token>` HTTP headers rather than `4 KiB` browser cookies, and ensure reverse proxies allow `>= 16 KiB` header buffers (`large_client_header_buffers 4 16k;` in NGINX).

---

### Phase 1: Legacy `RSA-OAEP` & `RSA/ECDSA` Transition Bridge

When migrating an existing database encrypted with **RSA-2048/4096 OAEP**, enable `allow_legacy_rsa_oaep_unwrap: true` in your transition YAML policy so legacy rows can be unwrapped inside zeroizing Rust memory and immediately re-sealed into Version 2 Hybrid PQC envelopes without exposing plaintext to garbage-collected heaps:

```python
import crypshift

transition_yaml = """
version: "1.0"
policy_id: "phase1-rsa-to-hybrid-l3"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem768"
  allowed_decapsulation_suites: ["x25519-mlkem768"]
  allow_legacy_rsa_oaep_unwrap: true
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65"]
  allow_legacy_transition_verify: true
aead:
  active_cipher: "aes-256-gcm"
"""

engine = crypshift.PolicyEngine.from_yaml(transition_yaml)
keyset = crypshift.KemKeySet.load_sealed("/etc/secrets/app.csks", kek_32_bytes)

# Always bind immutable primary-key / tenant context in AAD to prevent cross-row ciphertext swapping!
aad = f"tenant:{tenant_id}|user:{user_id}".encode("utf-8")

migrated_v2_blob = engine.re_seal_from_legacy_rsa_oaep(
    "rsa-oaep-sha256",
    legacy_rsa_pkcs8_der,
    legacy_rsa_ciphertext,
    keyset,
    aad,
)
```

Once your telemetry (`engine.metrics_json()`) confirms `legacy_ops == 0`, reload a strict policy with `allow_legacy_rsa_oaep_unwrap: false` and `allow_legacy_transition_verify: false` to permanently close the classical downgrade surface.

---

### Phase 2: Zero-Downtime Hybrid Key & Suite Rollover (NIST Level 3 -> Level 5)

Every Version 2 envelope embeds the 8-byte `KeyId` in cleartext while authenticating the entire 25-byte `EnvelopeHeaderV2` inside AEAD Associated Data (AAD).

1. **Provision & Persist KeySets via CLI (`0600` permissions, KEK via environment variable):**
   ```bash
   export CRYPSHIFT_KEK_HEX="$(openssl rand -hex 32)"
   crypshift keyset init --kind kem --out prod.csks --policy policies/default-hybrid-l3.yaml
   crypshift keyset rotate --kind kem --file prod.csks --policy policies/rollover-l3-to-l5.json
   crypshift keyset inspect --kind kem --file prod.csks
   ```
   *(In cloud deployments, wrap KEKs with AWS KMS, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault Transit, or PKCS#11 HSMs via `crypshift-kms`.)*

2. **Lazy Read-Repair + Background Batch Re-Sealing:**
   * All **new** writes automatically encrypt under the new `Primary` NIST Level 5 key.
   * Existing NIST Level 3 rows decrypt transparently using the `DecryptOnly` key.
   * A background worker scans rows with `engine.needs_migration(blob, keyset)` (which inspects only the 25-byte header without decrypting!) and calls `engine.re_seal_envelope(keyset, aad, blob)` idempotently.
   * Finally, revoke the retired key (`crypshift keyset revoke --kind kem --file prod.csks --key-id <old_kid>`), zeroizing its secret material.

---

### Phase 3: Pure Post-Quantum Cutover (NSA CNSA 2.0: `mlkem1024` & `mldsa87`)

When regulatory timelines mandate retiring classical elliptic curves (`X25519` / `Ed25519`) in favor of pure NIST FIPS 203/204 algorithms:

1. Deploy a rollover policy allowing both `x25519-mlkem1024` (decrypt-only) and `mlkem1024` (active), with `require_hybrid: false` and `minimum_nist_level: 5`.
2. Rotate `KemKeySet` and `SigningKeySet` so new envelopes and signatures use `mlkem1024` (`0x04`) and `mldsa87` (`0x24`).
3. Re-seal remaining hybrid rows, then lock down to [policies/cnsa-2.0-pure-pqc-l5.yaml](../policies/cnsa-2.0-pure-pqc-l5.yaml).

---

## 3. Microservice Authentication (`CS-PQC+JWT` & `PublicTrustBundle`)

Replace quantum-vulnerable `RS256` / `ES256` JWTs between internal microservices with post-quantum compact tokens (`CS-PQC+JWT`) and JWKS-style `PublicTrustBundle` verification:

```ts
import { PolicyEngine, SigningKeySet } from "@crypshift/node";

// Identity Provider (Auth Service)
const engine = new PolicyEngine();
const signingKeys = SigningKeySet.loadSealed("/var/run/secrets/idp.cssk", kekBuffer);

const now = Math.floor(Date.now() / 1000);
const claims = Buffer.from(JSON.stringify({
  sub: "service:payments-worker",
  iss: "https://idp.internal",
  aud: "ledger-api",
  iat: now,
  nbf: now,
  exp: now + 900,
}));
const token = engine.issueTokenWithKeyset(signingKeys, claims);

// Publish public-only trust bundle (safe to cache/serve over /api/v1/trust-bundle)
const trustBundleJson = signingKeys.exportPublicTrustBundleJson();

// Verifier Microservice (Ledger API) -- enforces signature, revocation tombstones, exp, nbf, iat, iss, aud
const verified = engine.verifyTokenWithTrustBundle(trustBundleJson, token, {
  nowUnix: Math.floor(Date.now() / 1000),
  expectedIssuer: "https://idp.internal",
  expectedAudience: "ledger-api",
});
```

---

## 4. Hardened Backup & Artifact Encryption from CLI (`CSST` Streaming AEAD)

DevOps and DBA pipelines can encrypt multi-gigabyte backups in constant `64 KiB` memory and sign release artifacts directly from the CLI without writing code:

```bash
export CRYPSHIFT_KEK_HEX="<64-hex-256-bit-kek>"

# 1. Stream-encrypt and authenticate a multi-GB PostgreSQL dump (atomic 0600 output)
crypshift seal --keyset backup.csks --in pg_dump.sql.zst --out pg_dump.sql.zst.csst --aad "db:prod|date:2026-12-25"

# 2. Decrypt and verify (automatically deletes partial temp output if any chunk or AAD is tampered)
crypshift open --keyset backup.csks --in pg_dump.sql.zst.csst --out pg_dump.restored.sql.zst --aad "db:prod|date:2026-12-25"

# 3. Detached PQC v2 release signing and public trust-bundle verification
crypshift sign --keyset release.cssk --in app-v1.0.0.tar.gz --out app-v1.0.0.tar.gz.sig
crypshift keyset export-trust-bundle --file release.cssk > trust-bundle.json
crypshift verify --trust-bundle trust-bundle.json --in app-v1.0.0.tar.gz --sig app-v1.0.0.tar.gz.sig
```

