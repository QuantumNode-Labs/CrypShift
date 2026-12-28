//! @title CrypShift Native Node.js and TypeScript Bindings (`napi-rs`)
//! @author CrypShift Contributors
//! @notice Exposes `PolicyEngine`, `KemKeySet`, `SigningKeySet`, and `EnvelopeMetadata` to Node.js / Bun / Deno
//!         with native `aws-lc-rs` speed, zeroizing Rust secret memory, and full zero-downtime PQC migration APIs.
//! @custom:security Enforces `#![forbid(unsafe_code)]`. All secret keys remain in Rust `SecretVec` buffers and are
//!                  scrubbed immediately on `revoke()` or drop.

#![forbid(unsafe_code)]

use crypshift_core::{LegacyRsaOaepAlgorithm, LegacySignatureAlgorithm};
use crypshift_policy::{
    KemKeySet, KeyId, KeyStatus, MigrationMetricsObserver, PolicyEngine, PolicyError,
    PublicTrustBundle, SignedPolicyBundle, SigningKeySet, SigningKeyStatus,
    TokenValidationOptions, ValidatedPolicy,
};
use napi::bindgen_prelude::{Buffer, Error, Result, Status};
use napi_derive::napi;
use std::sync::Arc;

fn to_napi_err(err: PolicyError) -> Error {
    Error::new(Status::GenericFailure, err.to_string())
}

/// @title JsEnvelopeMetadata
/// @notice Non-sensitive metadata inspected from a CrypShift Version 1 or Version 2 envelope without decryption.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct JsEnvelopeMetadata {
    /// @notice Envelope wire protocol version (`1` or `2`).
    pub version: u32,
    /// @notice Canonical KEM suite identifier string.
    pub kem_suite: String,
    /// @notice Canonical AEAD cipher identifier string.
    pub aead_suite: String,
    /// @notice 16-character lowercase hex `KeyId` for Version 2 envelopes, or `null` for Version 1.
    pub key_id: Option<String>,
}

/// @title JsReSealResult
/// @notice Result returned by `PolicyEngine.reSealEnvelope`.
#[napi(object)]
pub struct JsReSealResult {
    /// @notice Resulting Version 2 envelope bytes (or original bytes if no migration was needed).
    pub envelope: Buffer,
    /// @notice `true` if the envelope was actively re-sealed, `false` if already current.
    pub migrated: bool,
}

impl std::fmt::Debug for JsReSealResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsReSealResult")
            .field("envelope_len", &self.envelope.len())
            .field("migrated", &self.migrated)
            .finish()
    }
}

/// @title JsVerifyResult
/// @notice Authenticated suite and signing `KeyId` returned by `verifyWithTrustBundle`.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct JsVerifyResult {
    /// @notice Canonical verified signature suite identifier.
    pub suite: String,
    /// @notice 16-character hex `KeyId` of the signing key.
    pub key_id: String,
}

/// @title JsKemKeySet
/// @notice Multi-key KEM container exposed to Node.js / TypeScript as `KemKeySet`.
#[napi(js_name = "KemKeySet")]
#[derive(Debug, Default)]
pub struct JsKemKeySet {
    inner: KemKeySet,
}

#[napi]
impl JsKemKeySet {
    /// @notice Constructs an empty `KemKeySet`.
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: KemKeySet::new(),
        }
    }

    /// @notice Generates a new KEM keypair under `engine`'s active policy, promotes it to `primary`,
    ///         and demotes any previous primary key to `decrypt_only`.
    #[napi]
    pub fn generate_and_set_primary(&mut self, engine: &JsPolicyEngine) -> Result<String> {
        let kid = self
            .inner
            .generate_and_set_primary(&engine.inner)
            .map_err(to_napi_err)?;
        Ok(kid.to_hex())
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret bytes in RAM.
    #[napi]
    pub fn revoke(&mut self, key_id: String) -> Result<()> {
        let kid = KeyId::from_hex(&key_id).map_err(to_napi_err)?;
        self.inner.revoke(kid).map_err(to_napi_err)
    }

    /// @notice Returns the 16-character hex `KeyId` of the active primary key, or `null`.
    #[napi(getter)]
    pub fn primary_key_id(&self) -> Option<String> {
        self.inner.primary_key_id().map(|k| k.to_hex())
    }

    /// @notice Returns the status string (`"primary"`, `"decrypt_only"`, or `"revoked"`) for `key_id`.
    #[napi]
    pub fn status(&self, key_id: String) -> Result<Option<String>> {
        let kid = KeyId::from_hex(&key_id).map_err(to_napi_err)?;
        Ok(self.inner.status(kid).map(|s| {
            match s {
                KeyStatus::Primary => "primary",
                KeyStatus::DecryptOnly => "decrypt_only",
                KeyStatus::Revoked => "revoked",
            }
            .to_owned()
        }))
    }

    /// @notice Encrypts this `KemKeySet` into `"CSKS"` AES-256-GCM bytes using a 32-byte KEK `Buffer`.
    #[napi]
    pub fn to_sealed_bytes(&self, kek: Buffer) -> Result<Buffer> {
        let bytes = self.inner.to_sealed_bytes_auto(&kek).map_err(to_napi_err)?;
        Ok(Buffer::from(bytes))
    }

    /// @notice Restores a `KemKeySet` from `"CSKS"` AES-256-GCM bytes using a 32-byte KEK `Buffer`.
    #[napi(factory)]
    pub fn from_sealed_bytes(sealed: Buffer, kek: Buffer) -> Result<Self> {
        let inner = KemKeySet::from_sealed_bytes_auto(&sealed, &kek).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    /// @notice Atomically saves an encrypted `"CSKS"` keyset file (`0600` on Unix) using a 32-byte KEK `Buffer`.
    #[napi]
    pub fn save_sealed(&self, path: String, kek: Buffer) -> Result<()> {
        self.inner.save_sealed_auto(&path, &kek).map_err(to_napi_err)
    }

    /// @notice Loads and decrypts an encrypted `"CSKS"` keyset file using a 32-byte KEK `Buffer`.
    #[napi(factory)]
    pub fn load_sealed(path: String, kek: Buffer) -> Result<Self> {
        let inner = KemKeySet::load_sealed_auto(&path, &kek).map_err(to_napi_err)?;
        Ok(Self { inner })
    }
}

/// @title JsSigningKeySet
/// @notice Multi-key digital signature container exposed to Node.js / TypeScript as `SigningKeySet`.
#[napi(js_name = "SigningKeySet")]
#[derive(Debug, Default)]
pub struct JsSigningKeySet {
    inner: SigningKeySet,
}

#[napi]
impl JsSigningKeySet {
    /// @notice Constructs an empty `SigningKeySet`.
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: SigningKeySet::new(),
        }
    }

    /// @notice Generates a new signing keypair under `engine`'s active policy, promotes it to `primary`,
    ///         and demotes any previous primary key to `verify_only`.
    #[napi]
    pub fn generate_and_set_primary(&mut self, engine: &JsPolicyEngine) -> Result<String> {
        let kid = self
            .inner
            .generate_and_set_primary(&engine.inner)
            .map_err(to_napi_err)?;
        Ok(kid.to_hex())
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret signing seed in RAM.
    #[napi]
    pub fn revoke(&mut self, key_id: String) -> Result<()> {
        let kid = KeyId::from_hex(&key_id).map_err(to_napi_err)?;
        self.inner.revoke(kid).map_err(to_napi_err)
    }

    /// @notice Exports a public-only JSON `PublicTrustBundle` (JWKS equivalent) safe for verifier services.
    #[napi]
    pub fn export_public_trust_bundle_json(&self) -> Result<String> {
        self.inner
            .export_public_trust_bundle()
            .to_json_string()
            .map_err(to_napi_err)
    }

    /// @notice Returns the 16-character hex `KeyId` of the active primary signing key, or `null`.
    #[napi(getter)]
    pub fn primary_key_id(&self) -> Option<String> {
        self.inner.primary_key_id().map(|k| k.to_hex())
    }

    /// @notice Returns the status string (`"primary"`, `"verify_only"`, or `"revoked"`) for `key_id`.
    #[napi]
    pub fn status(&self, key_id: String) -> Result<Option<String>> {
        let kid = KeyId::from_hex(&key_id).map_err(to_napi_err)?;
        Ok(self.inner.status(kid).map(|s| {
            match s {
                SigningKeyStatus::Primary => "primary",
                SigningKeyStatus::VerifyOnly => "verify_only",
                SigningKeyStatus::Revoked => "revoked",
            }
            .to_owned()
        }))
    }

    /// @notice Encrypts this `SigningKeySet` into `"CSSK"` AES-256-GCM bytes using a 32-byte KEK `Buffer`.
    #[napi]
    pub fn to_sealed_bytes(&self, kek: Buffer) -> Result<Buffer> {
        let bytes = self.inner.to_sealed_bytes_auto(&kek).map_err(to_napi_err)?;
        Ok(Buffer::from(bytes))
    }

    /// @notice Restores a `SigningKeySet` from `"CSSK"` AES-256-GCM bytes using a 32-byte KEK `Buffer`.
    #[napi(factory)]
    pub fn from_sealed_bytes(sealed: Buffer, kek: Buffer) -> Result<Self> {
        let inner = SigningKeySet::from_sealed_bytes_auto(&sealed, &kek).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    /// @notice Atomically saves an encrypted `"CSSK"` keyset file (`0600` on Unix) using a 32-byte KEK `Buffer`.
    #[napi]
    pub fn save_sealed(&self, path: String, kek: Buffer) -> Result<()> {
        self.inner.save_sealed_auto(&path, &kek).map_err(to_napi_err)
    }

    /// @notice Loads and decrypts an encrypted `"CSSK"` keyset file using a 32-byte KEK `Buffer`.
    #[napi(factory)]
    pub fn load_sealed(path: String, kek: Buffer) -> Result<Self> {
        let inner = SigningKeySet::load_sealed_auto(&path, &kek).map_err(to_napi_err)?;
        Ok(Self { inner })
    }
}

/// @title JsPolicyEngine
/// @notice Policy-governed Post-Quantum Crypto-Agility engine exposed to Node.js / TypeScript as `PolicyEngine`.
#[napi(js_name = "PolicyEngine")]
#[derive(Debug)]
pub struct JsPolicyEngine {
    inner: PolicyEngine,
    metrics: Arc<MigrationMetricsObserver>,
}

fn check_u64_f64(val: f64, name: &str) -> Result<u64> {
    if !val.is_finite() || val < 0.0 || val > (u64::MAX as f64) {
        return Err(Error::new(
            Status::InvalidArg,
            format!("{name} must be a finite non-negative integer"),
        ));
    }
    Ok(val as u64)
}

#[napi]
impl JsPolicyEngine {
    /// @notice Constructs a `PolicyEngine` initialized with the default NIST Category 3 Hybrid policy.
    #[napi(constructor)]
    pub fn new() -> Result<Self> {
        let inner = PolicyEngine::default_hybrid().map_err(to_napi_err)?;
        let metrics = Arc::new(MigrationMetricsObserver::new());
        inner
            .set_observer(Some(metrics.clone()))
            .map_err(to_napi_err)?;
        Ok(Self { inner, metrics })
    }

    /// @notice Parses, Shift-Left validates, and constructs a `PolicyEngine` from a YAML policy string.
    #[napi(factory)]
    pub fn from_yaml(yaml: String) -> Result<Self> {
        let inner = PolicyEngine::from_yaml_str(&yaml).map_err(to_napi_err)?;
        let metrics = Arc::new(MigrationMetricsObserver::new());
        inner
            .set_observer(Some(metrics.clone()))
            .map_err(to_napi_err)?;
        Ok(Self { inner, metrics })
    }

    /// @notice Parses, Shift-Left validates, and constructs a `PolicyEngine` from a JSON policy string.
    #[napi(factory)]
    pub fn from_json(json: String) -> Result<Self> {
        let inner = PolicyEngine::from_json_str(&json).map_err(to_napi_err)?;
        let metrics = Arc::new(MigrationMetricsObserver::new());
        inner
            .set_observer(Some(metrics.clone()))
            .map_err(to_napi_err)?;
        Ok(Self { inner, metrics })
    }

    /// @notice Returns a JSON snapshot of live PQC vs legacy runtime migration telemetry counters.
    #[napi]
    pub fn metrics_json(&self) -> Result<String> {
        self.metrics.snapshot_json().map_err(to_napi_err)
    }

    /// @notice Atomically hot-reloads a replacement YAML policy without restarting Node.js.
    #[napi]
    pub fn reload_yaml(&self, yaml: String) -> Result<()> {
        let validated = ValidatedPolicy::from_yaml_str(&yaml).map_err(to_napi_err)?;
        self.inner.reload_policy(validated).map_err(to_napi_err)
    }

    /// @notice Signs a validated YAML policy into a canonical JSON `SignedPolicyBundle` using `signingKeyset`.
    #[napi]
    pub fn sign_policy_bundle_json(
        &self,
        signing_keyset: &JsSigningKeySet,
        sequence: f64,
        issued_at_unix: f64,
        expires_at_unix: f64,
        target_policy_yaml: String,
    ) -> Result<String> {
        let seq = check_u64_f64(sequence, "sequence")?;
        let iat = check_u64_f64(issued_at_unix, "issuedAtUnix")?;
        let exp = check_u64_f64(expires_at_unix, "expiresAtUnix")?;
        let validated = ValidatedPolicy::from_yaml_str(&target_policy_yaml).map_err(to_napi_err)?;
        let bundle = SignedPolicyBundle::sign_with_signing_keyset(
            &self.inner,
            &signing_keyset.inner,
            seq,
            iat,
            exp,
            &validated,
        )
        .map_err(to_napi_err)?;
        bundle.to_json_string().map_err(to_napi_err)
    }

    /// @notice Verifies a Control Plane `SignedPolicyBundle` JSON against `trustBundleJson` (enforcing PQC signature,
    ///         monotonic anti-rollback sequence, TTL window, and revocation tombstones) and atomically hot-reloads it.
    #[napi]
    pub fn reload_signed_bundle(
        &self,
        bundle_json: String,
        trust_bundle_json: String,
        now_unix: f64,
    ) -> Result<f64> {
        let now = check_u64_f64(now_unix, "nowUnix")?;
        let bundle = SignedPolicyBundle::from_json_str(&bundle_json).map_err(to_napi_err)?;
        let trust = PublicTrustBundle::from_json_str(&trust_bundle_json).map_err(to_napi_err)?;
        let applied = self
            .inner
            .reload_signed_bundle_with_trust_bundle(&bundle, &trust, now)
            .map_err(to_napi_err)?;
        Ok(applied as f64)
    }

    /// @notice Returns the active policy identifier string.
    #[napi(getter)]
    pub fn policy_id(&self) -> Result<String> {
        Ok(self.inner.active_policy().map_err(to_napi_err)?.policy_id)
    }

    /// @notice Returns the active outbound backend identifier (`"aws-lc-rs"` or `"rustcrypto"`).
    #[napi(getter)]
    pub fn backend_name(&self) -> Result<String> {
        Ok(self.inner.backend_name().map_err(to_napi_err)?.to_owned())
    }

    /// @notice Inspects a Version 1 or Version 2 envelope without decrypting or touching secret keys.
    #[napi]
    pub fn inspect_envelope(&self, envelope: Buffer) -> Result<JsEnvelopeMetadata> {
        let meta = PolicyEngine::inspect_envelope(&envelope).map_err(to_napi_err)?;
        Ok(JsEnvelopeMetadata {
            version: u32::from(meta.version),
            kem_suite: meta.kem_suite.as_str().to_owned(),
            aead_suite: meta.aead_suite.as_str().to_owned(),
            key_id: meta.key_id.map(|k| k.to_hex()),
        })
    }

    /// @notice Returns `true` if `envelope` should be migrated under the active policy and optional `keyset`.
    #[napi]
    pub fn needs_migration(
        &self,
        envelope: Buffer,
        keyset: Option<&JsKemKeySet>,
    ) -> Result<bool> {
        self.inner
            .needs_migration(&envelope, keyset.map(|k| &k.inner))
            .map_err(to_napi_err)
    }

    /// @notice Seals `plaintext` into a Version 2 `KeyId`-tagged envelope using `keyset`'s primary key.
    #[napi]
    pub fn seal_envelope_with_keyset(
        &self,
        keyset: &JsKemKeySet,
        aad: Buffer,
        plaintext: Buffer,
    ) -> Result<Buffer> {
        let env = self
            .inner
            .seal_envelope_with_keyset(&keyset.inner, &aad, &plaintext)
            .map_err(to_napi_err)?;
        Ok(Buffer::from(env))
    }

    /// @notice Opens a Version 1 or Version 2 envelope by automatically resolving its key from `keyset`.
    #[napi]
    pub fn open_envelope_with_keyset(
        &self,
        keyset: &JsKemKeySet,
        aad: Buffer,
        envelope: Buffer,
    ) -> Result<Buffer> {
        let pt = self
            .inner
            .open_envelope_with_keyset(&keyset.inner, &aad, &envelope)
            .map_err(to_napi_err)?;
        Ok(Buffer::from(pt.as_slice().to_vec()))
    }

    /// @notice Idempotently migrates an envelope to the active policy suite and `keyset`'s primary key.
    #[napi]
    pub fn re_seal_envelope(
        &self,
        keyset: &JsKemKeySet,
        aad: Buffer,
        envelope: Buffer,
    ) -> Result<JsReSealResult> {
        let (out, migrated) = self
            .inner
            .re_seal_envelope(&keyset.inner, &aad, &envelope)
            .map_err(to_napi_err)?;
        Ok(JsReSealResult {
            envelope: Buffer::from(out),
            migrated,
        })
    }

    /// @notice Signs `message` with `keyset`'s active primary key, returning a Version 2 `KeyId`-tagged signature.
    #[napi]
    pub fn sign_with_keyset(&self, keyset: &JsSigningKeySet, message: Buffer) -> Result<Buffer> {
        let sig = self
            .inner
            .sign_with_keyset(&keyset.inner, &message)
            .map_err(to_napi_err)?;
        Ok(Buffer::from(sig))
    }

    /// @notice Verifies a Version 2 signature against a public-only JSON `PublicTrustBundle`.
    #[napi]
    pub fn verify_with_trust_bundle(
        &self,
        trust_bundle_json: String,
        message: Buffer,
        signature: Buffer,
    ) -> Result<JsVerifyResult> {
        let bundle = PublicTrustBundle::from_json_str(&trust_bundle_json).map_err(to_napi_err)?;
        let (suite, kid) = self
            .inner
            .verify_with_trust_bundle(&bundle, &message, &signature)
            .map_err(to_napi_err)?;
        Ok(JsVerifyResult {
            suite: suite.as_str().to_owned(),
            key_id: kid.to_hex(),
        })
    }

    /// @notice Unwraps a legacy RSA-OAEP (`"rsa-oaep-sha256"` or `"rsa-oaep-sha1"`) ciphertext in zeroized RAM
    ///         and re-seals directly into a Version 2 PQC envelope under `targetKeyset`.
    #[napi]
    pub fn re_seal_from_legacy_rsa_oaep(
        &self,
        algorithm: String,
        pkcs8_der_sk: Buffer,
        legacy_ciphertext: Buffer,
        target_keyset: &JsKemKeySet,
        target_aad: Buffer,
        oaep_label: Option<Buffer>,
    ) -> Result<Buffer> {
        let alg = LegacyRsaOaepAlgorithm::parse(&algorithm).ok_or_else(|| {
            Error::new(
                Status::InvalidArg,
                format!("unsupported RSA-OAEP algorithm '{algorithm}'"),
            )
        })?;
        let out = self
            .inner
            .re_seal_from_legacy_rsa_oaep(
                alg,
                &pkcs8_der_sk,
                oaep_label.as_deref(),
                &legacy_ciphertext,
                &target_keyset.inner,
                &target_aad,
            )
            .map_err(to_napi_err)?;
        Ok(Buffer::from(out))
    }

    /// @notice Verifies a historical RSA/ECDSA signature when `allow_legacy_transition_verify` is enabled.
    #[napi]
    pub fn verify_legacy_transition(
        &self,
        algorithm: String,
        public_key: Buffer,
        message: Buffer,
        signature: Buffer,
    ) -> Result<()> {
        let alg = LegacySignatureAlgorithm::parse(&algorithm).ok_or_else(|| {
            Error::new(
                Status::InvalidArg,
                format!("unsupported legacy signature algorithm '{algorithm}'"),
            )
        })?;
        self.inner
            .verify_legacy_transition(alg, &public_key, &message, &signature)
            .map_err(to_napi_err)
    }

    /// @notice Issues a 3-part URL-safe compact PQC token (`CS-PQC+JWT`) signed by `keyset`'s active `Primary` key.
    #[napi]
    pub fn issue_token_with_keyset(
        &self,
        keyset: &JsSigningKeySet,
        payload: Buffer,
    ) -> Result<String> {
        self.inner
            .issue_token_with_keyset(&keyset.inner, &payload)
            .map_err(to_napi_err)
    }

    /// @notice Verifies a 3-part compact PQC token against a JSON `PublicTrustBundle` and optional claim constraints.
    #[napi]
    pub fn verify_token_with_trust_bundle(
        &self,
        trust_bundle_json: String,
        token: String,
        options: Option<JsTokenValidationOptions>,
    ) -> Result<JsVerifiedToken> {
        let bundle = PublicTrustBundle::from_json_str(&trust_bundle_json).map_err(to_napi_err)?;
        let mut opts = TokenValidationOptions::new();
        let iss_holder: Option<String>;
        let aud_holder: Option<String>;
        if let Some(o) = options {
            if let Some(now_f64) = o.now_unix {
                opts = opts.with_now(parse_js_safe_u64(now_f64, "nowUnix")?);
            }
            if let Some(skew_f64) = o.clock_skew_secs {
                opts = opts.with_clock_skew(parse_js_safe_u64(skew_f64, "clockSkewSecs")?);
            }
            iss_holder = o.expected_issuer;
            aud_holder = o.expected_audience;
            if let Some(ref iss) = iss_holder {
                opts = opts.with_issuer(iss);
            }
            if let Some(ref aud) = aud_holder {
                opts = opts.with_audience(aud);
            }
        }
        let verified = self
            .inner
            .verify_token_with_trust_bundle(&bundle, &token, &opts)
            .map_err(to_napi_err)?;
        Ok(JsVerifiedToken {
            payload: Buffer::from(verified.payload),
            suite: verified.suite.as_str().to_owned(),
            key_id: verified.header.kid.unwrap_or_default(),
        })
    }
}

/// @notice Maximum exact integer representable in IEEE-754 double precision (`Number.MAX_SAFE_INTEGER = 2^53 - 1`).
const MAX_JS_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;

fn parse_js_safe_u64(val: f64, field_name: &str) -> Result<u64> {
    if !val.is_finite() || val < 0.0 || val > MAX_JS_SAFE_INT_F64 || val.fract() != 0.0 {
        return Err(Error::new(
            Status::InvalidArg,
            format!("{field_name} must be a safe non-negative integer (0..=9007199254740991)"),
        ));
    }
    Ok(val as u64)
}

/// @title JsTokenValidationOptions
/// @notice Post-verification temporal and identity claim options for Node.js / TypeScript token verification.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct JsTokenValidationOptions {
    /// @notice Current Unix timestamp in seconds (requires integer `exp > nowUnix` and checks optional `nbf`/`iat`).
    pub now_unix: Option<f64>,
    /// @notice Expected `"iss"` string claim.
    pub expected_issuer: Option<String>,
    /// @notice Expected `"aud"` string claim.
    pub expected_audience: Option<String>,
    /// @notice Permitted clock skew tolerance in seconds for `exp`, `nbf`, and `iat` (`0` by default).
    pub clock_skew_secs: Option<f64>,
}

/// @title JsVerifiedToken
/// @notice Authenticated PQC compact token result returned to Node.js / TypeScript.
#[napi(object)]
pub struct JsVerifiedToken {
    /// @notice Decoded payload bytes.
    pub payload: Buffer,
    /// @notice Verified `SigSuite` identifier string.
    pub suite: String,
    /// @notice 16-character lowercase hex `KeyId` that signed the token.
    pub key_id: String,
}

impl std::fmt::Debug for JsVerifiedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsVerifiedToken")
            .field("payload_len", &self.payload.len())
            .field("suite", &self.suite)
            .field("key_id", &self.key_id)
            .finish()
    }
}

