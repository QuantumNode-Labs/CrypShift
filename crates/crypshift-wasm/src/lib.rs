//! @title CrypShift WebAssembly Bindings (`wasm-bindgen`)
//! @author CrypShift Contributors
//! @notice Exposes pure-Rust Post-Quantum Hybrid KEM, Signature, and AEAD Envelope APIs to browser and edge runtimes.
//! @dev Compiles under `#![forbid(unsafe_code)]` over `RustCryptoBackend` without C or CMake dependencies.
//! @custom:security Retains secret keys inside WASM linear memory (`SecretVec`) with deterministic `.zeroize()` scrubbing.

#![forbid(unsafe_code)]

use crypshift_core::{BackendKind, SecretBytes, SecretVec, backends::rustcrypto::RustCryptoBackend};
use crypshift_policy::{
    CryptoPolicy, EnvelopeMetadata, KemKeySet, KeyId, KeyStatus, MigrationMetricsObserver,
    PolicyEngine, PublicTrustBundle, SignedPolicyBundle, SigningKeySet, TokenValidationOptions,
    ValidatedPolicy,
};
use std::sync::Arc;
use wasm_bindgen::prelude::*;

/// @title WasmKeyPair
/// @notice Zeroizing keypair container exposed to JavaScript and TypeScript runtimes.
/// @dev Avoids copying secret keys out to JS `Uint8Array` heaps; callers invoke `.zeroize()` to scrub WASM linear memory immediately.
#[wasm_bindgen]
#[derive(Debug)]
pub struct WasmKeyPair {
    /// @notice `WireHeader`-tagged public key bytes safe to export as `Uint8Array`.
    public_key: Vec<u8>,
    /// @notice Zeroizing secret key held inside WASM linear memory until `.zeroize()` or drop.
    secret_key: Option<SecretVec>,
}

#[wasm_bindgen]
impl WasmKeyPair {
    /// @notice Returns a copy of the `WireHeader`-tagged public key (`Uint8Array` in JS).
    /// @return Cloned public key byte vector.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// @notice Deterministically wipes the secret key in WASM linear memory immediately.
    /// @dev Dropping `SecretVec` executes `ZeroizeOnDrop` without waiting for JS `FinalizationRegistry`.
    pub fn zeroize(&mut self) {
        self.secret_key = None;
    }

    /// @notice Indicates whether the secret key is still active (not yet zeroized).
    /// @return `true` if active, `false` if zeroized.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.secret_key.is_some()
    }
}

impl WasmKeyPair {
    /// @notice Borrows the active secret key slice or returns a `JsError` if already zeroized.
    /// @return Shared secret byte slice `&[u8]` or `Err(JsError)`.
    fn secret_slice(&self) -> Result<&[u8], JsError> {
        self.secret_key
            .as_ref()
            .map(SecretVec::as_slice)
            .ok_or_else(|| JsError::new("WasmKeyPair secret key has already been zeroized"))
    }
}

/// @title WasmPolicyEngine
/// @notice WebAssembly Post-Quantum Crypto-Agility Engine backed by pure-Rust `ml-kem` and `ml-dsa`.
/// @dev Enforces declarative YAML/JSON Shift-Left policy rules identically to native Rust/C/Python builds.
#[wasm_bindgen]
#[derive(Debug)]
pub struct WasmPolicyEngine {
    /// @notice Underlying policy-governed engine bound to `RustCryptoBackend`.
    inner: PolicyEngine,
    /// @notice Non-sensitive runtime PQC migration telemetry observer.
    metrics: Arc<MigrationMetricsObserver>,
}

/// @notice Normalizes `BackendKind::Auto` to `BackendKind::RustCrypto` for WASM targets and runs Shift-Left validation.
/// @param policy Deserialized `CryptoPolicy` configuration.
/// @return `Ok(ValidatedPolicy)` or `Err(JsError)`.
fn force_pure_rust_backend(mut policy: CryptoPolicy) -> Result<ValidatedPolicy, JsError> {
    if policy.backend == BackendKind::Auto {
        policy.backend = BackendKind::RustCrypto;
    }
    policy.validate().map_err(|e| JsError::new(&e.to_string()))
}

fn build_wasm_engine(validated: ValidatedPolicy) -> Result<WasmPolicyEngine, JsError> {
    let inner = PolicyEngine::new(validated).map_err(|e| JsError::new(&e.to_string()))?;
    let metrics = Arc::new(MigrationMetricsObserver::new());
    inner
        .set_observer(Some(metrics.clone()))
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(WasmPolicyEngine { inner, metrics })
}

fn check_wasm_u64(val: f64, name: &str) -> Result<u64, JsError> {
    if !val.is_finite() || val < 0.0 || val > (u64::MAX as f64) {
        return Err(JsError::new(&format!(
            "{name} must be a finite non-negative integer"
        )));
    }
    Ok(val as u64)
}

#[wasm_bindgen]
impl WasmPolicyEngine {
    /// @notice Constructs a `WasmPolicyEngine` initialized with the default NIST Category 3 Hybrid policy.
    /// @return Initialized `WasmPolicyEngine` or `Err(JsError)`.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<Self, JsError> {
        let validated = force_pure_rust_backend(CryptoPolicy::default_hybrid_l3())?;
        build_wasm_engine(validated)
    }

    /// @notice Constructs a `WasmPolicyEngine` from a declarative JSON policy string.
    /// @param json UTF-8 JSON policy string.
    /// @return Validated `WasmPolicyEngine` or `Err(JsError)` on Shift-Left policy violation.
    pub fn from_json(json: &str) -> Result<Self, JsError> {
        let raw: CryptoPolicy =
            serde_json::from_str(json).map_err(|e| JsError::new(&e.to_string()))?;
        let validated = force_pure_rust_backend(raw)?;
        build_wasm_engine(validated)
    }

    /// @notice Constructs a `WasmPolicyEngine` from a declarative YAML policy string.
    /// @param yaml UTF-8 YAML policy string.
    /// @return Validated `WasmPolicyEngine` or `Err(JsError)` on Shift-Left policy violation.
    pub fn from_yaml(yaml: &str) -> Result<Self, JsError> {
        let raw: CryptoPolicy =
            serde_saphyr::from_str(yaml).map_err(|e| JsError::new(&e.to_string()))?;
        let validated = force_pure_rust_backend(raw)?;
        build_wasm_engine(validated)
    }

    /// @notice Returns a JSON snapshot of live PQC vs legacy runtime migration telemetry counters.
    pub fn metrics_json(&self) -> Result<String, JsError> {
        self.metrics
            .snapshot_json()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Generates a hybrid KEM `WasmKeyPair` under the active policy suite.
    /// @return `Ok(WasmKeyPair)` or `Err(JsError)`.
    pub fn generate_kem_keypair(&self) -> Result<WasmKeyPair, JsError> {
        let (pk, sk) = self
            .inner
            .generate_kem_keypair()
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(WasmKeyPair {
            public_key: pk,
            secret_key: Some(sk),
        })
    }

    /// @notice Generates a hybrid digital signature `WasmKeyPair` under the active policy suite.
    /// @return `Ok(WasmKeyPair)` or `Err(JsError)`.
    pub fn generate_signing_keypair(&self) -> Result<WasmKeyPair, JsError> {
        let (pk, sk) = self
            .inner
            .generate_signing_keypair()
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(WasmKeyPair {
            public_key: pk,
            secret_key: Some(sk),
        })
    }

    /// @notice Seals `plaintext` in a Hybrid Post-Quantum AEAD Envelope (`Uint8Array`).
    /// @param recipient_public_key Recipient `WireHeader`-tagged KEM public key bytes.
    /// @param aad Associated data bytes authenticated in cleartext.
    /// @param plaintext Secret payload bytes to encrypt.
    /// @return Serialized hybrid envelope bytes or `Err(JsError)`.
    pub fn seal_envelope(
        &self,
        recipient_public_key: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.inner
            .seal_envelope(recipient_public_key, aad, plaintext)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Opens and authenticates a Hybrid Post-Quantum AEAD Envelope using `keypair`.
    /// @param keypair Recipient KEM `WasmKeyPair`.
    /// @param aad Associated data bytes expected to match sealing context.
    /// @param envelope Serialized hybrid envelope bytes.
    /// @return Decrypted and authenticated plaintext bytes or `Err(JsError)`.
    pub fn open_envelope(
        &self,
        keypair: &WasmKeyPair,
        aad: &[u8],
        envelope: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let sk = keypair.secret_slice()?;
        let pt = self
            .inner
            .open_envelope(sk, aad, envelope)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(pt.as_slice().to_vec())
    }

    /// @notice Signs `message` using `keypair` under the active hybrid signature suite.
    /// @param keypair Signing `WasmKeyPair`.
    /// @param message Arbitrary message bytes to authenticate.
    /// @return `WireHeader`-tagged hybrid signature bytes or `Err(JsError)`.
    pub fn sign(&self, keypair: &WasmKeyPair, message: &[u8]) -> Result<Vec<u8>, JsError> {
        let sk = keypair.secret_slice()?;
        self.inner
            .sign(sk, message)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Verifies `signature` over `message` against `public_key` and active policy rules.
    /// @param public_key `WireHeader`-tagged public verification key bytes.
    /// @param message Message bytes being authenticated.
    /// @param signature `WireHeader`-tagged hybrid signature bytes.
    /// @return Canonical suite identifier string on success, or `Err(JsError)`.
    pub fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<String, JsError> {
        let suite = self
            .inner
            .verify(public_key, message, signature)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(suite.as_str().to_owned())
    }

    /// @notice Atomically hot-reloads a replacement YAML policy on the pure-Rust WASM backend.
    pub fn reload_yaml(&self, yaml: &str) -> Result<(), JsError> {
        let raw: CryptoPolicy =
            serde_saphyr::from_str(yaml).map_err(|e| JsError::new(&e.to_string()))?;
        let validated = force_pure_rust_backend(raw)?;
        self.inner
            .reload_policy(validated)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Signs a validated YAML policy into a canonical JSON `SignedPolicyBundle` on the pure-Rust WASM backend.
    pub fn sign_policy_bundle_json(
        &self,
        signing_keyset: &WasmSigningKeySet,
        sequence: f64,
        issued_at_unix: f64,
        expires_at_unix: f64,
        target_policy_yaml: &str,
    ) -> Result<String, JsError> {
        let seq = check_wasm_u64(sequence, "sequence")?;
        let iat = check_wasm_u64(issued_at_unix, "issued_at_unix")?;
        let exp = check_wasm_u64(expires_at_unix, "expires_at_unix")?;
        let raw: CryptoPolicy = serde_saphyr::from_str(target_policy_yaml)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let validated = force_pure_rust_backend(raw)?;
        let bundle = SignedPolicyBundle::sign_with_signing_keyset(
            &self.inner,
            &signing_keyset.inner,
            seq,
            iat,
            exp,
            &validated,
        )
        .map_err(|e| JsError::new(&e.to_string()))?;
        bundle
            .to_json_string()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Verifies a Control Plane `SignedPolicyBundle` JSON against `trust_bundle_json` and hot-reloads it on WASM.
    pub fn reload_signed_bundle(
        &self,
        bundle_json: &str,
        trust_bundle_json: &str,
        now_unix: f64,
    ) -> Result<f64, JsError> {
        let now = check_wasm_u64(now_unix, "now_unix")?;
        let bundle = SignedPolicyBundle::from_json_str(bundle_json)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let trust = PublicTrustBundle::from_json_str(trust_bundle_json)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let applied = self
            .inner
            .reload_signed_bundle_with_trust_bundle(&bundle, &trust, now)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(applied as f64)
    }

    /// @notice Inspects a Version 1 or Version 2 envelope without decrypting or touching secret keys.
    pub fn inspect_envelope(&self, envelope: &[u8]) -> Result<WasmEnvelopeMetadata, JsError> {
        let meta =
            PolicyEngine::inspect_envelope(envelope).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(WasmEnvelopeMetadata { inner: meta })
    }

    /// @notice Evaluates whether `envelope` requires migration under the active policy and `keyset`.
    pub fn needs_migration(&self, keyset: &WasmKemKeySet, envelope: &[u8]) -> Result<bool, JsError> {
        self.inner
            .needs_migration(envelope, Some(&keyset.inner))
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Seals `plaintext` into a Version 2 `KeyId`-tagged envelope using `keyset`'s primary key.
    pub fn seal_envelope_with_keyset(
        &self,
        keyset: &WasmKemKeySet,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.inner
            .seal_envelope_with_keyset(&keyset.inner, aad, plaintext)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Opens a Version 1 or Version 2 envelope by automatically resolving its key from `keyset`.
    pub fn open_envelope_with_keyset(
        &self,
        keyset: &WasmKemKeySet,
        aad: &[u8],
        envelope: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let pt = self
            .inner
            .open_envelope_with_keyset(&keyset.inner, aad, envelope)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(pt.as_slice().to_vec())
    }

    /// @notice Idempotently migrates an envelope to the active policy suite and `keyset`'s primary key.
    pub fn re_seal_envelope(
        &self,
        keyset: &WasmKemKeySet,
        aad: &[u8],
        envelope: &[u8],
    ) -> Result<WasmReSealResult, JsError> {
        let (out, migrated) = self
            .inner
            .re_seal_envelope(&keyset.inner, aad, envelope)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(WasmReSealResult {
            envelope: out,
            migrated,
        })
    }

    /// @notice Signs `message` with `keyset`'s active primary key, returning a Version 2 `KeyId`-tagged signature.
    pub fn sign_with_keyset(
        &self,
        keyset: &WasmSigningKeySet,
        message: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.inner
            .sign_with_keyset(&keyset.inner, message)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Verifies a Version 2 signature against a public-only JSON `PublicTrustBundle`, returning `"suite:key_id"`.
    pub fn verify_with_trust_bundle(
        &self,
        trust_bundle_json: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<String, JsError> {
        let bundle = PublicTrustBundle::from_json_str(trust_bundle_json)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let (suite, kid) = self
            .inner
            .verify_with_trust_bundle(&bundle, message, signature)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(format!("{}:{}", suite.as_str(), kid.to_hex()))
    }

    /// @notice Issues a 3-part URL-safe compact PQC token (`CS-PQC+JWT`) signed by `keyset`'s active Primary key.
    pub fn issue_token_with_keyset(
        &self,
        keyset: &WasmSigningKeySet,
        payload: &[u8],
    ) -> Result<String, JsError> {
        self.inner
            .issue_token_with_keyset(&keyset.inner, payload)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Verifies a 3-part compact PQC token against a JSON `PublicTrustBundle` and optional claims, returning payload bytes.
    pub fn verify_token_with_trust_bundle(
        &self,
        trust_bundle_json: &str,
        token: &str,
        now_unix: Option<f64>,
        expected_issuer: Option<String>,
        expected_audience: Option<String>,
        clock_skew_secs: Option<f64>,
    ) -> Result<Vec<u8>, JsError> {
        let bundle = PublicTrustBundle::from_json_str(trust_bundle_json)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let mut opts = TokenValidationOptions::new();
        if let Some(now_f) = now_unix {
            opts = opts.with_now(parse_wasm_safe_u64(now_f, "now_unix")?);
        }
        if let Some(skew_f) = clock_skew_secs {
            opts = opts.with_clock_skew(parse_wasm_safe_u64(skew_f, "clock_skew_secs")?);
        }
        if let Some(ref iss) = expected_issuer {
            opts = opts.with_issuer(iss);
        }
        if let Some(ref aud) = expected_audience {
            opts = opts.with_audience(aud);
        }
        let verified = self
            .inner
            .verify_token_with_trust_bundle(&bundle, token, &opts)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(verified.payload)
    }
}

/// @notice Maximum exact integer representable in IEEE-754 double precision (`Number.MAX_SAFE_INTEGER = 2^53 - 1`).
const MAX_WASM_JS_SAFE_INT_F64: f64 = 9_007_199_254_740_991.0;

fn validate_wasm_safe_u64(val: f64) -> Option<u64> {
    if !val.is_finite() || val < 0.0 || val > MAX_WASM_JS_SAFE_INT_F64 || val.fract() != 0.0 {
        None
    } else {
        Some(val as u64)
    }
}

fn parse_wasm_safe_u64(val: f64, field_name: &str) -> Result<u64, JsError> {
    validate_wasm_safe_u64(val).ok_or_else(|| {
        JsError::new(&format!(
            "{field_name} must be a safe non-negative integer (0..=9007199254740991)"
        ))
    })
}

/// @title WasmEnvelopeMetadata
/// @notice Non-sensitive metadata inspected from a Version 1 or Version 2 CrypShift envelope in WASM.
#[wasm_bindgen]
#[derive(Debug, Clone)]
pub struct WasmEnvelopeMetadata {
    inner: EnvelopeMetadata,
}

#[wasm_bindgen]
impl WasmEnvelopeMetadata {
    /// @notice Wire protocol version (`1` or `2`).
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn version(&self) -> u8 {
        self.inner.version
    }

    /// @notice Canonical KEM suite identifier string.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn kem_suite(&self) -> String {
        self.inner.kem_suite.as_str().to_owned()
    }

    /// @notice Canonical AEAD cipher identifier string.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn aead_suite(&self) -> String {
        self.inner.aead_suite.as_str().to_owned()
    }

    /// @notice 16-character lowercase hex `KeyId` for Version 2 envelopes, or `undefined` for Version 1.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn key_id(&self) -> Option<String> {
        self.inner.key_id.map(|k| k.to_hex())
    }
}

/// @title WasmReSealResult
/// @notice Result returned by `WasmPolicyEngine.re_seal_envelope`.
#[wasm_bindgen]
#[derive(Debug, Clone)]
pub struct WasmReSealResult {
    envelope: Vec<u8>,
    migrated: bool,
}

#[wasm_bindgen]
impl WasmReSealResult {
    /// @notice Resulting Version 2 envelope bytes (`Uint8Array`).
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn envelope(&self) -> Vec<u8> {
        self.envelope.clone()
    }

    /// @notice `true` if actively re-sealed, `false` if already current.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn migrated(&self) -> bool {
        self.migrated
    }
}

/// @title WasmKemKeySet
/// @notice Multi-key KEM container exposed to WebAssembly retaining secret keys strictly inside zeroizing WASM linear memory.
#[wasm_bindgen]
#[derive(Debug, Default)]
pub struct WasmKemKeySet {
    inner: KemKeySet,
}

#[wasm_bindgen]
impl WasmKemKeySet {
    /// @notice Constructs an empty `WasmKemKeySet`.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: KemKeySet::new(),
        }
    }

    /// @notice Generates a new KEM keypair under `engine`'s active policy, promotes it to `primary`,
    ///         and demotes any previous primary key to `decrypt_only`.
    pub fn generate_and_set_primary(&mut self, engine: &WasmPolicyEngine) -> Result<String, JsError> {
        let kid = self
            .inner
            .generate_and_set_primary(&engine.inner)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(kid.to_hex())
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret bytes in WASM linear memory.
    pub fn revoke(&mut self, key_id: &str) -> Result<(), JsError> {
        let kid = KeyId::from_hex(key_id).map_err(|e| JsError::new(&e.to_string()))?;
        self.inner
            .revoke(kid)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Returns the 16-character hex `KeyId` of the active primary key, or `undefined`.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn primary_key_id(&self) -> Option<String> {
        self.inner.primary_key_id().map(|k| k.to_hex())
    }

    /// @notice Returns the status string (`"primary"`, `"decrypt_only"`, or `"revoked"`) for `key_id`.
    pub fn status(&self, key_id: &str) -> Result<Option<String>, JsError> {
        let kid = KeyId::from_hex(key_id).map_err(|e| JsError::new(&e.to_string()))?;
        Ok(self.inner.status(kid).map(|s| {
            match s {
                KeyStatus::Primary => "primary",
                KeyStatus::DecryptOnly => "decrypt_only",
                KeyStatus::Revoked => "revoked",
            }
            .to_owned()
        }))
    }

    /// @notice Encrypts this `WasmKemKeySet` into `"CSKS"` AES-256-GCM bytes using a 32-byte KEK (`Uint8Array`).
    pub fn to_sealed_bytes(&self, kek: &[u8]) -> Result<Vec<u8>, JsError> {
        let kek_arr = SecretBytes::<32>::try_from_slice(kek, "wasm_kem_keyset.kek")
            .map_err(|e| JsError::new(&e.to_string()))?;
        let rc = RustCryptoBackend::new();
        self.inner
            .to_sealed_bytes(&kek_arr, &rc)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Restores a `WasmKemKeySet` from `"CSKS"` AES-256-GCM bytes using a 32-byte KEK (`Uint8Array`).
    pub fn from_sealed_bytes(sealed: &[u8], kek: &[u8]) -> Result<Self, JsError> {
        let kek_arr = SecretBytes::<32>::try_from_slice(kek, "wasm_kem_keyset.kek")
            .map_err(|e| JsError::new(&e.to_string()))?;
        let rc = RustCryptoBackend::new();
        let inner = KemKeySet::from_sealed_bytes(sealed, &kek_arr, &rc)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self { inner })
    }
}

/// @title WasmSigningKeySet
/// @notice Multi-key digital signature container exposed to WebAssembly retaining secret seeds in zeroizing WASM linear memory.
#[wasm_bindgen]
#[derive(Debug, Default)]
pub struct WasmSigningKeySet {
    inner: SigningKeySet,
}

#[wasm_bindgen]
impl WasmSigningKeySet {
    /// @notice Constructs an empty `WasmSigningKeySet`.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: SigningKeySet::new(),
        }
    }

    /// @notice Generates a new signing keypair under `engine`'s active policy and promotes it to `primary`.
    pub fn generate_and_set_primary(&mut self, engine: &WasmPolicyEngine) -> Result<String, JsError> {
        let kid = self
            .inner
            .generate_and_set_primary(&engine.inner)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(kid.to_hex())
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret seed in WASM linear memory.
    pub fn revoke(&mut self, key_id: &str) -> Result<(), JsError> {
        let kid = KeyId::from_hex(key_id).map_err(|e| JsError::new(&e.to_string()))?;
        self.inner
            .revoke(kid)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Exports a public-only JSON `PublicTrustBundle`.
    pub fn export_public_trust_bundle_json(&self) -> Result<String, JsError> {
        self.inner
            .export_public_trust_bundle()
            .to_json_string()
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Encrypts this `WasmSigningKeySet` into `"CSSK"` AES-256-GCM bytes using a 32-byte KEK (`Uint8Array`).
    pub fn to_sealed_bytes(&self, kek: &[u8]) -> Result<Vec<u8>, JsError> {
        let kek_arr = SecretBytes::<32>::try_from_slice(kek, "wasm_signing_keyset.kek")
            .map_err(|e| JsError::new(&e.to_string()))?;
        let rc = RustCryptoBackend::new();
        self.inner
            .to_sealed_bytes(&kek_arr, &rc)
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Restores a `WasmSigningKeySet` from `"CSSK"` AES-256-GCM bytes using a 32-byte KEK (`Uint8Array`).
    pub fn from_sealed_bytes(sealed: &[u8], kek: &[u8]) -> Result<Self, JsError> {
        let kek_arr = SecretBytes::<32>::try_from_slice(kek, "wasm_signing_keyset.kek")
            .map_err(|e| JsError::new(&e.to_string()))?;
        let rc = RustCryptoBackend::new();
        let inner = SigningKeySet::from_sealed_bytes(sealed, &kek_arr, &rc)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self { inner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies pure-Rust WASM policy engine hybrid envelope roundtrip and explicit key zeroization.
    #[test]
    fn wasm_pure_rust_engine_roundtrip() {
        let engine = WasmPolicyEngine::new().expect("wasm engine");
        let mut kem_kp = engine.generate_kem_keypair().expect("kem kp");
        let pk = kem_kp.public_key();

        let env = engine
            .seal_envelope(&pk, b"browser-origin", b"webassembly hybrid pqc")
            .expect("seal");
        let pt = engine
            .open_envelope(&kem_kp, b"browser-origin", &env)
            .expect("open");
        assert_eq!(pt, b"webassembly hybrid pqc");

        kem_kp.zeroize();
        assert!(!kem_kp.is_active());
    }

    /// @notice Verifies zero-downtime v2 `WasmKemKeySet` rollover, idempotent `re_seal_envelope`, and revocation.
    #[test]
    fn wasm_keyset_v2_migration_and_revocation() {
        let engine = WasmPolicyEngine::new().expect("wasm engine");
        let mut ks = WasmKemKeySet::new();
        let kid_l3 = ks.generate_and_set_primary(&engine).expect("l3 primary");
        let env_l3 = engine
            .seal_envelope_with_keyset(&ks, b"wasm-aad", b"wasm-v2-secret")
            .expect("seal v2");
        assert_eq!(
            engine.inspect_envelope(&env_l3).expect("inspect").version(),
            2
        );
        assert!(!engine.needs_migration(&ks, &env_l3).expect("current"));

        let rollover_yaml = r#"
version: "1.0"
policy_id: "wasm-rollover-l3-to-l5"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem768", "x25519-mlkem1024"]
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites: ["ed25519-mldsa65", "ed25519-mldsa87"]
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers: ["aes-256-gcm", "chacha20-poly1305"]
"#;
        engine.reload_yaml(rollover_yaml).expect("reload l5");
        let _kid_l5 = ks.generate_and_set_primary(&engine).expect("l5 primary");
        assert!(engine.needs_migration(&ks, &env_l3).expect("needs mig"));

        let res1 = engine
            .re_seal_envelope(&ks, b"wasm-aad", &env_l3)
            .expect("re-seal");
        assert!(res1.migrated());
        let env_l5 = res1.envelope();
        let res2 = engine
            .re_seal_envelope(&ks, b"wasm-aad", &env_l5)
            .expect("idempotent");
        assert!(!res2.migrated());

        ks.revoke(&kid_l3).expect("revoke l3");
        assert_eq!(ks.status(&kid_l3).expect("status").as_deref(), Some("revoked"));
        #[cfg(target_arch = "wasm32")]
        assert!(
            engine
                .open_envelope_with_keyset(&ks, b"wasm-aad", &env_l3)
                .is_err()
        );
        #[cfg(not(target_arch = "wasm32"))]
        assert!(
            engine
                .inner
                .open_envelope_with_keyset(&ks.inner, b"wasm-aad", &env_l3)
                .is_err()
        );
        let pt = engine
            .open_envelope_with_keyset(&ks, b"wasm-aad", &env_l5)
            .expect("open l5");
        assert_eq!(pt, b"wasm-v2-secret");

        // Verify metrics_json and SignedPolicyBundle hot-reload + anti-rollback in WASM.
        let metrics = engine.metrics_json().expect("wasm metrics json");
        assert!(metrics.contains("\"pqc_ops\":"));

        let mut cp_sks = WasmSigningKeySet::new();
        cp_sks.generate_and_set_primary(&engine).expect("cp keygen");
        let tb_json = cp_sks.export_public_trust_bundle_json().expect("tb json");
        let bundle_json = engine
            .sign_policy_bundle_json(&cp_sks, 1.0, 1_900_000_000.0, 1_900_003_600.0, rollover_yaml)
            .expect("sign bundle");
        let fleet_wasm = WasmPolicyEngine::from_yaml(rollover_yaml).expect("fleet wasm");
        let seq = fleet_wasm
            .reload_signed_bundle(&bundle_json, &tb_json, 1_900_000_100.0)
            .expect("reload signed bundle");
        assert_eq!(seq as u64, 1);

        // Verify PQC compact token clock_skew_secs parity and strict IEEE-754 integer bounds in WASM.
        let tok = engine
            .issue_token_with_keyset(
                &cp_sks,
                b"{\"sub\":\"wasm\",\"iss\":\"https://w.idp\",\"aud\":\"edge\",\"nbf\":1900000010,\"exp\":1900003600}",
            )
            .expect("issue wasm token");
        let skewed_pt = engine
            .verify_token_with_trust_bundle(
                &tb_json,
                &tok,
                Some(1_900_003_604.0),
                Some("https://w.idp".to_owned()),
                Some("edge".to_owned()),
                Some(5.0),
            )
            .expect("wasm clock_skew_secs=5 accepts +4s drift");
        assert!(skewed_pt.starts_with(b"{\"sub\":\"wasm\""));
        assert_eq!(validate_wasm_safe_u64(5.0), Some(5));
        assert_eq!(validate_wasm_safe_u64(0.0), Some(0));
        assert_eq!(validate_wasm_safe_u64(f64::NAN), None);
        assert_eq!(validate_wasm_safe_u64(f64::INFINITY), None);
        assert_eq!(validate_wasm_safe_u64(-1.0), None);
        assert_eq!(validate_wasm_safe_u64(1.5), None);
        assert_eq!(validate_wasm_safe_u64(MAX_WASM_JS_SAFE_INT_F64 + 2.0), None);
    }
}
