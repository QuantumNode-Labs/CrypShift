# CrypShift Wire Format & Migration Specification

Status: Draft v0.2 (Pre-1.0)
Author: CrypShift Contributors
License: MIT OR Apache-2.0

This document specifies the canonical binary wire formats used by CrypShift for
self-describing keys, KEM ciphertexts, digital signatures, and Hybrid Post-Quantum
AEAD envelopes. All multi-byte fields use explicit fixed-width byte layouts with
zero implicit padding.

---

## 1. Suite Wire Identifiers (`suite_id`)

Suite wire identifiers are 1-byte unsigned integers (`u8`) frozen across releases
to guarantee backward-compatible algorithm rollover:

### 1.1 KEM Suites (`KemSuite`)

| Suite Name | Wire ID | Hybrid | NIST Category | Public Key (B) | Secret Key (B) | Ciphertext (B) |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: |
| `x25519-mlkem768` | `0x01` | Yes | 3 | 1216 | 2432 | 1120 |
| `x25519-mlkem1024` | `0x02` | Yes | 5 | 1600 | 3200 | 1600 |
| `mlkem768` | `0x03` | No (Pure PQC) | 3 | 1184 | 2400 | 1088 |
| `mlkem1024` | `0x04` | No (Pure PQC) | 5 | 1568 | 3168 | 1568 |
| `classical-x25519` | `0x10` | No | 0 | 32 | 32 | 32 |

### 1.2 Signature Suites (`SigSuite`)

| Suite Name | Wire ID | Hybrid | NIST Category | Public Key (B) | Secret Seed (B) | Signature (B) |
| :--- | :---: | :---: | :---: | ---: | ---: | ---: |
| `ed25519-mldsa65` | `0x21` | Yes | 3 | 1984 | 64 | 3373 |
| `ed25519-mldsa87` | `0x22` | Yes | 5 | 2624 | 64 | 4691 |
| `mldsa65` | `0x23` | No (Pure PQC) | 3 | 1952 | 32 | 3309 |
| `mldsa87` | `0x24` | No (Pure PQC) | 5 | 2592 | 32 | 4627 |
| `classical-ed25519` | `0x30` | No | 0 | 32 | 32 | 64 |

### 1.3 AEAD Suites (`AeadSuite`)

| Cipher Name | Wire ID | Key Len (B) | Nonce Len (B) | Tag Len (B) |
| :--- | :---: | ---: | ---: | ---: |
| `aes-256-gcm` | `0x41` | 32 | 12 | 16 |
| `chacha20-poly1305` | `0x42` | 32 | 12 | 16 |

---

## 2. Tagged Key, Ciphertext, and Signature Framing (`WireHeader`)

Keys, standalone KEM ciphertexts, and digital signatures are prefixed with a
4-byte `WireHeader`:

```text
Offset  Size  Field
------  ----  -------------------------------------------
0       2     magic     = 0x43, 0x53 ("CS")
2       1     version   = 0x01
3       1     suite_id  = KemSuite or SigSuite wire_id
4       N     payload   = raw key, ciphertext, or signature
```

Decoders MUST reject inputs shorter than 4 bytes, inputs with magic != `"CS"`,
or unsupported `version` values before invoking any cryptographic primitive.

---

## 3. Hybrid Post-Quantum AEAD Envelopes

CrypShift defines two envelope wire versions. Version 2 is the recommended format
for all new data because it embeds an authenticated 64-bit `KeyId` enabling O(1)
key resolution during multi-key rotation and zero-downtime migration.

### 3.1 Envelope Version 1 (`EnvelopeHeader`, Legacy, 17-byte header)

```text
Offset  Size  Field
------  ----  -------------------------------------------
0       2     magic          = 0x43, 0x53 ("CS")
2       1     version        = 0x01
3       1     kem_suite_id   = KemSuite wire_id
4       1     aead_suite_id  = AeadSuite wire_id
5       12    nonce          = 96-bit CSPRNG AEAD nonce (and HKDF salt)
17      K     kem_ct         = raw KEM ciphertext (len = kem_suite.ciphertext_len())
17+K    C+16  aead_ct_tag    = AEAD ciphertext || 16-byte authentication tag
```

### 3.2 Envelope Version 2 (`EnvelopeHeaderV2`, Key-ID Tagged, 25-byte header)

```text
Offset  Size  Field
------  ----  -------------------------------------------
0       2     magic          = 0x43, 0x53 ("CS")
2       1     version        = 0x02
3       1     kem_suite_id   = KemSuite wire_id
4       1     aead_suite_id  = AeadSuite wire_id
5       8     key_id         = 64-bit recipient KeyId (opaque 8 bytes)
13      12    nonce          = 96-bit CSPRNG AEAD nonce (and HKDF salt)
25      K     kem_ct         = raw KEM ciphertext (len = kem_suite.ciphertext_len())
25+K    C+16  aead_ct_tag    = AEAD ciphertext || 16-byte authentication tag
```

### 3.3 Key Derivation and Associated Data Binding

For both Version 1 and Version 2 envelopes:

1. Encapsulate `(kem_ct, shared_secret)` under `kem_suite`.
2. Derive the 32-byte symmetric AEAD key via `HKDF-SHA384`:
   * `IKM = shared_secret` (32 bytes)
   * `salt = nonce` (12 bytes)
   * `info = b"CrypShift-Envelope-AEAD-v1"`
3. Construct the bound AEAD associated data:
   * `bound_aad = raw_header_bytes || kem_ct || caller_aad`
   * For v1, `raw_header_bytes` is the 17-byte `EnvelopeHeader`.
   * For v2, `raw_header_bytes` is the 25-byte `EnvelopeHeaderV2` (authenticating
     `version`, `kem_suite_id`, `aead_suite_id`, `key_id`, and `nonce`).
4. Encrypt and authenticate `plaintext` using `aead_suite` with `(aead_key, nonce, bound_aad)`.

Because `raw_header_bytes` and `kem_ct` are bound into `bound_aad`, any tampering
with the protocol version, suite IDs, `key_id`, nonce, or KEM ciphertext causes
AEAD tag verification failure.

---

## 4. Zero-Downtime Migration Lifecycle (`KemKeySet`)

1. **Inspection (`inspect_envelope`):** Reads magic, version, `kem_suite`,
   `aead_suite`, `key_id` (`None` for v1, `Some(kid)` for v2), and `nonce`
   without accessing secret keys.
2. **Policy & Key Rotation (`KemKeySet`):**
   * At most one key holds `KeyStatus::Primary` (used for all new v2 seals).
   * Previous keys are demoted to `KeyStatus::DecryptOnly` during the rollover
     window so existing v1 and v2 envelopes remain readable.
   * Compromised or retired keys transition to `KeyStatus::Revoked`, immediately
     zeroizing their secret bytes while retaining a `KeyId` tombstone that causes
     `PolicyError::KeyRevoked`.
3. **Migration (`needs_migration` & `re_seal_envelope`):**
   * An envelope needs migration if it is Version 1, uses a non-active KEM or
     AEAD suite, or is sealed to a non-primary `KeyId`.
   * `re_seal_envelope` is idempotent: already-current envelopes return
     `(envelope, false)` with zero cryptographic work; outdated envelopes are
     opened into a zeroizing `SecretVec` and re-sealed as Version 2 under the
     active policy and `Primary` key.

---

## 5. Encrypted KeySet Persistence (`CSKS`)

`KemKeySet::to_sealed_bytes` / `save_sealed` persists the complete keyset
(including `Primary`, `DecryptOnly`, and `Revoked` tombstones) encrypted with
`AES-256-GCM`:

```text
Offset  Size  Field
------  ----  -------------------------------------------
0       4     magic     = 0x43, 0x53, 0x4B, 0x53 ("CSKS")
4       1     version   = 0x01
5       12    nonce     = 96-bit CSPRNG AEAD nonce
17      C+16  ct_tag    = AES-256-GCM(KEK, nonce, aad = header[0..17], JSON)
```

---

## 6. Streaming Hybrid PQC AEAD (`CSST`, STREAM Construction)

For large files and backups, `seal_stream` / `open_stream` emits a 32-byte
`StreamHeader` followed by `kem_ct` and length-prefixed AEAD chunks:

```text
Offset  Size  Field
------  ----  -------------------------------------------
0       4     magic          = 0x43, 0x53, 0x53, 0x54 ("CSST")
4       1     version        = 0x01
5       1     kem_suite_id   = KemSuite wire_id
6       1     aead_suite_id  = AeadSuite wire_id
7       1     reserved       = 0x00
8       8     key_id         = 64-bit recipient KeyId
16      4     chunk_size     = big-endian u32 in [1024, 16777216]
20      12    salt           = 96-bit CSPRNG HKDF salt
32      K     kem_ct         = raw KEM ciphertext
32+K    ...   chunks         = repeated [ct_len_be (4B) || aead_ct_and_tag]
```

Each chunk `i` uses a deterministic 12-byte STREAM nonce:
`[nonce_prefix (7B) || chunk_index_be (4B) || is_final (1B: 0x00 or 0x01)]`,
derived via `HKDF-SHA384` from the hybrid KEM shared secret and `salt`. Every
chunk authenticates `header[0..32] || kem_ct || caller_aad` as AEAD AAD,
preventing reordering, truncation, and trailing-byte extension attacks.

---

## 7. Version 2 `KeyId`-Tagged Digital Signatures (`SignatureHeaderV2`)

`SigningKeySet` issues Version 2 signatures carrying an explicit 64-bit `KeyId`
for O(1) key lookup in `SigningKeySet` or `PublicTrustBundle` verifiers:

```text
Offset  Size  Field
------  ----  -------------------------------------------
0       2     magic         = 0x43, 0x53 ("CS")
2       1     version       = 0x02
3       1     sig_suite_id  = SigSuite wire_id
4       8     key_id        = 64-bit signer KeyId (opaque 8 bytes)
12      S     signature     = raw hybrid signature (len = sig_suite.signature_len())
```

---

## 8. Encrypted `SigningKeySet` Persistence (`CSSK`)

`SigningKeySet::to_sealed_bytes` / `save_sealed` persists the complete signing
keyset (including `Primary`, `VerifyOnly`, and `Revoked` tombstones) encrypted
with `AES-256-GCM`:

```text
Offset  Size  Field
------  ----  -------------------------------------------
0       4     magic     = 0x43, 0x53, 0x53, 0x4B ("CSSK")
4       1     version   = 0x01
5       12    nonce     = 96-bit CSPRNG AEAD nonce
17      C+16  ct_tag    = AES-256-GCM(KEK, nonce, aad = header[0..17], JSON)
```

---

## 9. Public Trust Bundles & Post-Quantum Compact Tokens (`CS-PQC+JWT`)

### 9.1 Public Trust Bundle (`PublicTrustBundle`, JWKS Equivalent)

`SigningKeySet::export_public_trust_bundle` exports a public-only JSON keyset
containing zero secret material while preserving `revoked` tombstones:

```json
{
  "version": "1.0",
  "keys": [
    {
      "key_id": "0123456789abcdef",
      "suite": "ed25519-mldsa87",
      "status": "primary",
      "public_key_b64": "Q1MB..."
    }
  ]
}
```

Verifiers resolving a `KeyId` MUST reject `"status": "revoked"` with
`PolicyError::KeyRevoked` before invoking signature verification.

### 9.2 Compact Signed Tokens (`CS-PQC+JWT`, RFC 7515 / RFC 7519 / RFC 8725)

Compact tokens follow RFC 7515 JWS Compact Serialization:

```text
BASE64URL(UTF8(TokenHeader)) || "." || BASE64URL(Payload) || "." || BASE64URL(WireTaggedSignature)
```

1. **Header (`TokenHeader`):**
   ```json
   {
     "typ": "CS-PQC+JWT",
     "alg": "ed25519-mldsa65",
     "kid": "0123456789abcdef"
   }
   ```
2. **Pre-Verification Bounds & Anti-Confusion Invariants (RFC 8725):**
   * Total token length MUST NOT exceed `65,536` bytes (`MAX_COMPACT_TOKEN_BYTES`).
   * Encoded header segment MUST NOT exceed `1,024` bytes (`MAX_TOKEN_HEADER_B64_BYTES`).
   * Decoded payload MUST NOT exceed `32,768` bytes (`MAX_TOKEN_PAYLOAD_BYTES`).
   * Verifiers MUST require `header.typ == "CS-PQC+JWT"`, reject `alg == "none"`
     (case-insensitive), verify `header.alg` matches both the `PublicTrustBundle`
     entry's `suite` and the 4-byte `WireHeader` `suite_id` of the signature,
     and verify `suite` is permitted by the active Shift-Left policy.
3. **Post-Verification Claim Enforcement (RFC 7519):**
   * JSON payload claim parsing (`exp`, `nbf`, `iat`, `iss`, `aud`) MUST occur
     strictly **after** cryptographic signature verification succeeds, eliminating
     pre-authentication JSON parser oracles.

---

## 10. Normative Cryptographic Standards References

* **NIST FIPS 203:** Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM-768`, `ML-KEM-1024`).
* **NIST FIPS 204:** Module-Lattice-Based Digital Signature Standard (`ML-DSA-65`, `ML-DSA-87`).
* **NIST FIPS 202:** `SHA-3` Standard (`SHA3-256`, `SHA3-512`).
* **NIST SP 800-38D:** Recommendation for Block Cipher Modes of Operation: `AES-256-GCM`.
* **GHP18 / IETF CFRG Hybrid KEMs:** F. Giacon, F. Heuer, B. Poettering, *"KEM Combiners"*, Eurocrypt 2018; `draft-irtf-cfrg-hybrid-kems`.
* **STREAM Online AEAD:** V. T. Hoang, R. Reyzin, P. Rogaway, R. Zhang, *"Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance"*, Eurocrypt 2015 (ePrint 2015/189).
* **RFC 5869:** HMAC-based Extract-and-Expand Key Derivation Function (`HKDF-SHA384`).
* **RFC 7515 / RFC 7519 / RFC 8725:** JSON Web Signature (JWS), JSON Web Token (JWT), and JWT Best Current Practices.
* **RFC 7748 / RFC 8032 / RFC 8439:** `X25519`, `Ed25519`, and `ChaCha20-Poly1305`.


