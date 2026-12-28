//! @title CrypShift Python Native Bindings (`PyO3`)
//! @author CrypShift Contributors
//! @notice Exposes `PolicyEngine` and `SecretKey` to Python 3.9+ with deterministic `.zeroize()` memory scrubbing.
//! @dev Enforces `#![forbid(unsafe_code)]` and keeps secret key bytes inside Rust `SecretVec` rather than immutable Python `bytes`.
//! @custom:security Prevents lingering secret copies in Python's garbage-collected heap.

#![forbid(unsafe_code)]

use crypshift_core::{LegacyRsaOaepAlgorithm, LegacySignatureAlgorithm, SecretVec};
use crypshift_policy::{
    EnvelopeMetadata, KemKeySet, KeyId, KeyStatus, MigrationMetricsObserver, PolicyEngine,
    PolicyError, PublicTrustBundle, SignedPolicyBundle, SigningKeySet, SigningKeyStatus,
    TokenValidationOptions, ValidatedPolicy,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use std::sync::Arc;

/// @notice Maps a domain `PolicyError` into an idiomatic Python exception (`ValueError` or `RuntimeError`).
/// @param err Error returned by `crypshift_policy`.
/// @return `PyErr` exception raised into the Python interpreter.
fn to_py_err(err: PolicyError) -> PyErr {
    match err {
        PolicyError::JsonParse(_)
        | PolicyError::YamlParse(_)
        | PolicyError::UnsupportedSchemaVersion(_)
        | PolicyError::EmptyPolicyId
        | PolicyError::InvalidNistLevel(_)
        | PolicyError::HybridRequiredViolation { .. }
        | PolicyError::InsufficientNistLevel { .. }
        | PolicyError::ActiveSuiteNotAllowed { .. }
        | PolicyError::SuiteDisallowedByPolicy { .. }
        | PolicyError::AntiRollbackViolation { .. }
        | PolicyError::BundleExpired { .. }
        | PolicyError::BundleNotYetValid { .. }
        | PolicyError::InvalidKeyId
        | PolicyError::TokenClaimValidationFailed(_)
        | PolicyError::KeyRevoked { .. } => PyValueError::new_err(err.to_string()),
        PolicyError::Io(_)
        | PolicyError::InvalidWireHeader
        | PolicyError::KeyNotFound { .. }
        | PolicyError::NoPrimaryKey
        | PolicyError::Crypto(_) => PyRuntimeError::new_err(err.to_string()),
    }
}

/// @title PySecretKey
/// @notice Opaque zeroizing secret key handle exposed to Python as `crypshift.SecretKey`.
/// @dev Retains secret bytes exclusively in Rust's `SecretVec` so `.zeroize()` scrubs RAM immediately before Python GC runs.
#[pyclass(name = "SecretKey")]
#[derive(Debug)]
pub struct PySecretKey {
    /// @notice Optional active secret buffer (`None` once explicitly zeroized).
    inner: Option<SecretVec>,
}

#[pymethods]
impl PySecretKey {
    /// @notice Immediately wipes secret key material in memory without waiting for Python garbage collection.
    /// @dev Dropping `SecretVec` executes `ZeroizeOnDrop`.
    pub fn zeroize(&mut self) {
        self.inner = None;
    }

    /// @notice Indicates whether the secret key material is still resident and usable.
    /// @return `true` if active, `false` if already zeroized.
    #[getter]
    pub fn is_active(&self) -> bool {
        self.inner.is_some()
    }

    /// @notice Returns the byte length of the tagged secret key (`0` once zeroized).
    /// @return Byte count of the underlying `SecretVec`.
    pub fn __len__(&self) -> usize {
        self.inner.as_ref().map_or(0, SecretVec::len)
    }

    /// @notice Redacted Python `repr()` never exposing secret key bytes.
    /// @return Redacted status string.
    pub fn __repr__(&self) -> String {
        match &self.inner {
            Some(s) => format!("<crypshift.SecretKey len={} [REDACTED]>", s.len()),
            None => "<crypshift.SecretKey [ZEROIZED]>".to_owned(),
        }
    }
}

impl PySecretKey {
    /// @notice Borrows the underlying secret key slice or raises `ValueError` if already zeroized.
    /// @return Borrowed secret slice `&[u8]` or `PyValueError`.
    fn as_bytes(&self) -> PyResult<&[u8]> {
        self.inner
            .as_ref()
            .map(SecretVec::as_slice)
            .ok_or_else(|| PyValueError::new_err("SecretKey has already been zeroized"))
    }
}

/// @title PyPolicyEngine
/// @notice Policy-governed Post-Quantum Crypto-Agility engine exposed to Python as `crypshift.PolicyEngine`.
/// @dev Thread-safe wrapper over `crypshift_policy::PolicyEngine` supporting live YAML hot-reloads.
#[pyclass(name = "PolicyEngine")]
#[derive(Debug)]
pub struct PyPolicyEngine {
    /// @notice Underlying Rust `PolicyEngine`.
    inner: PolicyEngine,
    /// @notice Attached thread-safe migration telemetry observer.
    metrics: Arc<MigrationMetricsObserver>,
}

#[pymethods]
impl PyPolicyEngine {
    /// @notice Constructs a `PolicyEngine` initialized with the default NIST Category 3 Hybrid policy.
    /// @return Initialized `PyPolicyEngine` instance.
    #[new]
    pub fn new() -> PyResult<Self> {
        let inner = PolicyEngine::default_hybrid().map_err(to_py_err)?;
        let metrics = Arc::new(MigrationMetricsObserver::new());
        inner
            .set_observer(Some(metrics.clone()))
            .map_err(to_py_err)?;
        Ok(Self { inner, metrics })
    }

    /// @notice Parses, Shift-Left validates, and constructs a `PolicyEngine` from a YAML policy string.
    /// @param yaml UTF-8 YAML policy string.
    /// @return Validated `PyPolicyEngine` or `ValueError` on policy violation.
    #[staticmethod]
    pub fn from_yaml(yaml: &str) -> PyResult<Self> {
        let inner = PolicyEngine::from_yaml_str(yaml).map_err(to_py_err)?;
        let metrics = Arc::new(MigrationMetricsObserver::new());
        inner
            .set_observer(Some(metrics.clone()))
            .map_err(to_py_err)?;
        Ok(Self { inner, metrics })
    }

    /// @notice Parses, Shift-Left validates, and constructs a `PolicyEngine` from a JSON policy string.
    /// @param json UTF-8 JSON policy string.
    /// @return Validated `PyPolicyEngine` or `ValueError` on policy violation.
    #[staticmethod]
    pub fn from_json(json: &str) -> PyResult<Self> {
        let inner = PolicyEngine::from_json_str(json).map_err(to_py_err)?;
        let metrics = Arc::new(MigrationMetricsObserver::new());
        inner
            .set_observer(Some(metrics.clone()))
            .map_err(to_py_err)?;
        Ok(Self { inner, metrics })
    }

    /// @notice Returns a JSON snapshot of live PQC vs legacy runtime migration metrics.
    pub fn metrics_json(&self) -> PyResult<String> {
        let snap = self.metrics.snapshot();
        serde_json::to_string(&snap).map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// @notice Hot-reloads a replacement YAML policy atomically without restarting the Python process.
    /// @param yaml Replacement UTF-8 YAML policy string.
    /// @return `Ok(())` on swap, or `ValueError` leaving the previous policy intact.
    pub fn reload_yaml(&self, yaml: &str) -> PyResult<()> {
        let validated = ValidatedPolicy::from_yaml_str(yaml).map_err(to_py_err)?;
        self.inner.reload_policy(validated).map_err(to_py_err)
    }

    /// @notice Signs a validated YAML policy into a canonical JSON `SignedPolicyBundle` using `signing_keyset`.
    pub fn sign_policy_bundle_json(
        &self,
        signing_keyset: &PySigningKeySet,
        sequence: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        target_policy_yaml: &str,
    ) -> PyResult<String> {
        let validated = ValidatedPolicy::from_yaml_str(target_policy_yaml).map_err(to_py_err)?;
        let bundle = SignedPolicyBundle::sign_with_signing_keyset(
            &self.inner,
            &signing_keyset.inner,
            sequence,
            issued_at_unix,
            expires_at_unix,
            &validated,
        )
        .map_err(to_py_err)?;
        bundle.to_json_string().map_err(to_py_err)
    }

    /// @notice Verifies a Control Plane `SignedPolicyBundle` JSON against `trust_bundle_json` (enforcing PQC signature,
    ///         monotonic anti-rollback sequence, TTL window, and revocation tombstones) and atomically hot-reloads the policy.
    /// @return Newly activated monotonic sequence number.
    pub fn reload_signed_bundle(
        &self,
        bundle_json: &str,
        trust_bundle_json: &str,
        now_unix: u64,
    ) -> PyResult<u64> {
        let bundle = SignedPolicyBundle::from_json_str(bundle_json).map_err(to_py_err)?;
        let trust = PublicTrustBundle::from_json_str(trust_bundle_json).map_err(to_py_err)?;
        self.inner
            .reload_signed_bundle_with_trust_bundle(&bundle, &trust, now_unix)
            .map_err(to_py_err)
    }

    /// @notice Returns the active policy identifier string.
    /// @return `policy_id` of the currently active policy.
    #[getter]
    pub fn policy_id(&self) -> PyResult<String> {
        Ok(self.inner.active_policy().map_err(to_py_err)?.policy_id)
    }

    /// @notice Returns the active outbound cryptographic backend identifier (`"aws-lc-rs"` or `"rustcrypto"`).
    /// @return Static backend name string.
    #[getter]
    pub fn backend_name(&self) -> PyResult<&'static str> {
        self.inner.backend_name().map_err(to_py_err)
    }

    /// @notice Generates a `WireHeader`-tagged hybrid KEM keypair `(public_key_bytes, SecretKey)`.
    /// @param py Active Python GIL token.
    /// @return Tuple `(bytes, SecretKey)`.
    pub fn generate_kem_keypair<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(Bound<'py, PyBytes>, PySecretKey)> {
        let (pk, sk) = self.inner.generate_kem_keypair().map_err(to_py_err)?;
        Ok((PyBytes::new(py, &pk), PySecretKey { inner: Some(sk) }))
    }

    /// @notice Encapsulates a shared secret to `public_key`.
    /// @param py Active Python GIL token.
    /// @param public_key Recipient `WireHeader`-tagged KEM public key bytes.
    /// @return Tuple `(ciphertext_bytes, shared_secret_bytes)`.
    pub fn encapsulate<'py>(
        &self,
        py: Python<'py>,
        public_key: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let (ct, ss) = self.inner.encapsulate(public_key).map_err(to_py_err)?;
        Ok((PyBytes::new(py, &ct), PyBytes::new(py, ss.as_slice())))
    }

    /// @notice Decapsulates `ciphertext` using `secret_key`.
    /// @param py Active Python GIL token.
    /// @param secret_key Recipient `SecretKey` handle.
    /// @param ciphertext `WireHeader`-tagged KEM ciphertext bytes.
    /// @return Recovered 32-byte shared secret as Python `bytes`.
    pub fn decapsulate<'py>(
        &self,
        py: Python<'py>,
        secret_key: &PySecretKey,
        ciphertext: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sk_bytes = secret_key.as_bytes()?;
        let ss = self
            .inner
            .decapsulate(sk_bytes, ciphertext)
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, ss.as_slice()))
    }

    /// @notice Generates a `WireHeader`-tagged hybrid digital signature keypair `(public_key_bytes, SecretKey)`.
    /// @param py Active Python GIL token.
    /// @return Tuple `(bytes, SecretKey)`.
    pub fn generate_signing_keypair<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(Bound<'py, PyBytes>, PySecretKey)> {
        let (pk, sk) = self.inner.generate_signing_keypair().map_err(to_py_err)?;
        Ok((PyBytes::new(py, &pk), PySecretKey { inner: Some(sk) }))
    }

    /// @notice Signs `message` using `secret_key` under the active hybrid signature policy.
    /// @param py Active Python GIL token.
    /// @param secret_key Signing `SecretKey` handle.
    /// @param message Arbitrary message bytes to sign.
    /// @return `WireHeader`-tagged signature as Python `bytes`.
    pub fn sign<'py>(
        &self,
        py: Python<'py>,
        secret_key: &PySecretKey,
        message: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sk_bytes = secret_key.as_bytes()?;
        let sig = self.inner.sign(sk_bytes, message).map_err(to_py_err)?;
        Ok(PyBytes::new(py, &sig))
    }

    /// @notice Verifies `signature` over `message` against `public_key` and active policy rules.
    /// @param public_key `WireHeader`-tagged public verification key bytes.
    /// @param message Message bytes being authenticated.
    /// @param signature `WireHeader`-tagged hybrid signature bytes.
    /// @return Canonical suite name string (e.g. `"ed25519-mldsa65"`) if valid.
    pub fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> PyResult<String> {
        let suite = self
            .inner
            .verify(public_key, message, signature)
            .map_err(to_py_err)?;
        Ok(suite.as_str().to_owned())
    }

    /// @notice Seals `plaintext` in a Hybrid Post-Quantum AEAD Envelope (`KEM + HKDF-SHA384 + AEAD`).
    /// @param py Active Python GIL token.
    /// @param public_key Recipient `WireHeader`-tagged KEM public key bytes.
    /// @param aad Associated data bytes authenticated in cleartext.
    /// @param plaintext Secret payload bytes to encrypt.
    /// @return Serialized envelope as Python `bytes`.
    pub fn seal_envelope<'py>(
        &self,
        py: Python<'py>,
        public_key: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let env = self
            .inner
            .seal_envelope(public_key, aad, plaintext)
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &env))
    }

    /// @notice Opens and authenticates a Hybrid Post-Quantum AEAD Envelope.
    /// @param py Active Python GIL token.
    /// @param secret_key Recipient KEM `SecretKey` handle.
    /// @param aad Associated data bytes expected to match sealing context.
    /// @param envelope Serialized envelope bytes.
    /// @return Authenticated plaintext as Python `bytes`.
    pub fn open_envelope<'py>(
        &self,
        py: Python<'py>,
        secret_key: &PySecretKey,
        aad: &[u8],
        envelope: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sk_bytes = secret_key.as_bytes()?;
        let pt = self
            .inner
            .open_envelope(sk_bytes, aad, envelope)
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, pt.as_slice()))
    }

    /// @notice Inspects a serialized Version 1 or Version 2 envelope without decrypting or touching secret keys.
    /// @param envelope Serialized CrypShift envelope bytes.
    /// @return `PyEnvelopeMetadata` describing wire version, suites, and optional hex `key_id`.
    #[staticmethod]
    pub fn inspect_envelope(envelope: &[u8]) -> PyResult<PyEnvelopeMetadata> {
        let meta = PolicyEngine::inspect_envelope(envelope).map_err(to_py_err)?;
        Ok(PyEnvelopeMetadata { inner: meta })
    }

    /// @notice Returns `True` if `envelope` should be migrated under the active policy and optional `keyset`.
    /// @param envelope Serialized Version 1 or Version 2 envelope bytes.
    /// @param keyset Optional `KemKeySet` whose primary `KeyId` is checked against the envelope.
    /// @return `bool` indicating whether re-sealing is required.
    #[pyo3(signature = (envelope, keyset=None))]
    pub fn needs_migration(
        &self,
        envelope: &[u8],
        keyset: Option<&PyKemKeySet>,
    ) -> PyResult<bool> {
        self.inner
            .needs_migration(envelope, keyset.map(|k| &k.inner))
            .map_err(to_py_err)
    }

    /// @notice Seals `plaintext` into a Version 2 envelope tagged with `keyset`'s active primary `KeyId`.
    /// @param py Active Python GIL token.
    /// @param keyset `KemKeySet` holding an active primary keypair.
    /// @param aad Associated data bytes authenticated in cleartext.
    /// @param plaintext Secret payload bytes to encrypt.
    /// @return Serialized Version 2 envelope as Python `bytes`.
    pub fn seal_envelope_with_keyset<'py>(
        &self,
        py: Python<'py>,
        keyset: &PyKemKeySet,
        aad: &[u8],
        plaintext: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let env = self
            .inner
            .seal_envelope_with_keyset(&keyset.inner, aad, plaintext)
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &env))
    }

    /// @notice Opens a Version 1 or Version 2 envelope by automatically resolving its key from `keyset`.
    /// @param py Active Python GIL token.
    /// @param keyset `KemKeySet` containing primary and rollover decryption keys.
    /// @param aad Associated data bytes expected to match sealing context.
    /// @param envelope Serialized Version 1 or Version 2 envelope bytes.
    /// @return Authenticated plaintext as Python `bytes`.
    pub fn open_envelope_with_keyset<'py>(
        &self,
        py: Python<'py>,
        keyset: &PyKemKeySet,
        aad: &[u8],
        envelope: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let pt = self
            .inner
            .open_envelope_with_keyset(&keyset.inner, aad, envelope)
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, pt.as_slice()))
    }

    /// @notice Idempotently migrates an envelope to the active policy suite and `keyset`'s primary key.
    /// @param py Active Python GIL token.
    /// @param keyset `KemKeySet` holding both legacy decryption and target primary keys.
    /// @param aad Associated data bytes bound to the envelope.
    /// @param envelope Serialized source envelope bytes.
    /// @return Tuple `(resulting_envelope_bytes, was_migrated)`.
    pub fn re_seal_envelope<'py>(
        &self,
        py: Python<'py>,
        keyset: &PyKemKeySet,
        aad: &[u8],
        envelope: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, bool)> {
        let (out, migrated) = self
            .inner
            .re_seal_envelope(&keyset.inner, aad, envelope)
            .map_err(to_py_err)?;
        Ok((PyBytes::new(py, &out), migrated))
    }

    /// @notice Signs `message` with `keyset`'s active `Primary` key, returning a Version 2 `KeyId`-tagged signature.
    pub fn sign_with_keyset<'py>(
        &self,
        py: Python<'py>,
        keyset: &PySigningKeySet,
        message: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sig = self
            .inner
            .sign_with_keyset(&keyset.inner, message)
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &sig))
    }

    /// @notice Verifies a Version 2 `KeyId`-tagged signature against a public-only JSON `PublicTrustBundle`.
    /// @return Tuple `(verified_suite_name, signing_key_id_hex)`.
    pub fn verify_with_trust_bundle(
        &self,
        trust_bundle_json: &str,
        message: &[u8],
        signature: &[u8],
    ) -> PyResult<(&'static str, String)> {
        let bundle = PublicTrustBundle::from_json_str(trust_bundle_json).map_err(to_py_err)?;
        let (suite, kid) = self
            .inner
            .verify_with_trust_bundle(&bundle, message, signature)
            .map_err(to_py_err)?;
        Ok((suite.as_str(), kid.to_hex()))
    }

    /// @notice Issues a 3-part URL-safe compact PQC token (`CS-PQC+JWT`) signed by `keyset`'s active `Primary` key.
    pub fn issue_token_with_keyset(
        &self,
        keyset: &PySigningKeySet,
        payload: &[u8],
    ) -> PyResult<String> {
        self.inner
            .issue_token_with_keyset(&keyset.inner, payload)
            .map_err(to_py_err)
    }

    /// @notice Verifies a 3-part compact PQC token against a JSON `PublicTrustBundle` and optional claim constraints.
    /// @return Tuple `(payload_bytes, verified_suite_name, key_id_hex)`.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (trust_bundle_json, token, now_unix=None, expected_issuer=None, expected_audience=None, clock_skew_secs=None))]
    pub fn verify_token_with_trust_bundle<'py>(
        &self,
        py: Python<'py>,
        trust_bundle_json: &str,
        token: &str,
        now_unix: Option<u64>,
        expected_issuer: Option<&str>,
        expected_audience: Option<&str>,
        clock_skew_secs: Option<u64>,
    ) -> PyResult<(Bound<'py, PyBytes>, &'static str, String)> {
        let bundle = PublicTrustBundle::from_json_str(trust_bundle_json).map_err(to_py_err)?;
        let mut opts = TokenValidationOptions::new();
        if let Some(now) = now_unix {
            opts = opts.with_now(now);
        }
        if let Some(iss) = expected_issuer {
            opts = opts.with_issuer(iss);
        }
        if let Some(aud) = expected_audience {
            opts = opts.with_audience(aud);
        }
        if let Some(skew) = clock_skew_secs {
            opts = opts.with_clock_skew(skew);
        }
        let verified = self
            .inner
            .verify_token_with_trust_bundle(&bundle, token, &opts)
            .map_err(to_py_err)?;
        let kid_hex = verified.header.kid.unwrap_or_default();
        Ok((
            PyBytes::new(py, &verified.payload),
            verified.suite.as_str(),
            kid_hex,
        ))
    }

    /// @notice Unwraps a legacy RSA-OAEP (`"rsa-oaep-sha256"` or `"rsa-oaep-sha1"`) ciphertext in zeroized RAM
    ///         and re-seals it directly into a Version 2 PQC envelope under `target_keyset`.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (algorithm, pkcs8_der_sk, legacy_ciphertext, target_keyset, target_aad, oaep_label=None))]
    pub fn re_seal_from_legacy_rsa_oaep<'py>(
        &self,
        py: Python<'py>,
        algorithm: &str,
        pkcs8_der_sk: &[u8],
        legacy_ciphertext: &[u8],
        target_keyset: &PyKemKeySet,
        target_aad: &[u8],
        oaep_label: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let alg = LegacyRsaOaepAlgorithm::parse(algorithm).ok_or_else(|| {
            PyValueError::new_err(format!("unsupported RSA-OAEP algorithm '{algorithm}'"))
        })?;
        let out = self
            .inner
            .re_seal_from_legacy_rsa_oaep(
                alg,
                pkcs8_der_sk,
                oaep_label,
                legacy_ciphertext,
                &target_keyset.inner,
                target_aad,
            )
            .map_err(to_py_err)?;
        Ok(PyBytes::new(py, &out))
    }

    /// @notice Verifies a historical legacy RSA/ECDSA signature when `allow_legacy_transition_verify` is enabled.
    pub fn verify_legacy_transition(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> PyResult<()> {
        let alg = LegacySignatureAlgorithm::parse(algorithm).ok_or_else(|| {
            PyValueError::new_err(format!("unsupported legacy signature algorithm '{algorithm}'"))
        })?;
        self.inner
            .verify_legacy_transition(alg, public_key, message, signature)
            .map_err(to_py_err)
    }
}

/// @title PyEnvelopeMetadata
/// @notice Non-sensitive metadata extracted from a CrypShift Version 1 or Version 2 envelope without decryption.
#[pyclass(name = "EnvelopeMetadata")]
#[derive(Debug, Clone)]
pub struct PyEnvelopeMetadata {
    /// @notice Underlying Rust `EnvelopeMetadata`.
    inner: EnvelopeMetadata,
}

#[pymethods]
impl PyEnvelopeMetadata {
    /// @notice Wire framing protocol version (`1` or `2`).
    #[getter]
    pub fn version(&self) -> u8 {
        self.inner.version
    }

    /// @notice Canonical KEM suite identifier string (e.g. `"x25519-mlkem768"`).
    #[getter]
    pub fn kem_suite(&self) -> &'static str {
        self.inner.kem_suite.as_str()
    }

    /// @notice Canonical AEAD cipher identifier string (e.g. `"aes-256-gcm"`).
    #[getter]
    pub fn aead_suite(&self) -> &'static str {
        self.inner.aead_suite.as_str()
    }

    /// @notice 16-character lowercase hex `KeyId` for Version 2 envelopes, or `None` for Version 1.
    #[getter]
    pub fn key_id(&self) -> Option<String> {
        self.inner.key_id.map(|k| k.to_hex())
    }

    /// @notice Human-readable metadata representation.
    pub fn __repr__(&self) -> String {
        format!(
            "<crypshift.EnvelopeMetadata v{} kem={} aead={} key_id={:?}>",
            self.inner.version,
            self.inner.kem_suite.as_str(),
            self.inner.aead_suite.as_str(),
            self.inner.key_id.map(|k| k.to_hex())
        )
    }
}

/// @title PyKemKeySet
/// @notice Multi-key KEM lifecycle container exposed to Python as `crypshift.KemKeySet`.
/// @dev Retains secret keys strictly inside Rust `SecretVec` entries and scrubs memory on revocation.
#[pyclass(name = "KemKeySet")]
#[derive(Debug, Default)]
pub struct PyKemKeySet {
    /// @notice Underlying Rust `KemKeySet`.
    inner: KemKeySet,
}

#[pymethods]
impl PyKemKeySet {
    /// @notice Constructs an empty `KemKeySet`.
    #[new]
    pub fn new() -> Self {
        Self {
            inner: KemKeySet::new(),
        }
    }

    /// @notice Generates a new KEM keypair under `engine`'s active policy, promotes it to `Primary`,
    ///         and demotes any previous primary key to `DecryptOnly`.
    /// @param engine Active `PolicyEngine`.
    /// @return 16-character lowercase hex `KeyId` of the new primary key.
    pub fn generate_and_set_primary(&mut self, engine: &PyPolicyEngine) -> PyResult<String> {
        let kid = self
            .inner
            .generate_and_set_primary(&engine.inner)
            .map_err(to_py_err)?;
        Ok(kid.to_hex())
    }

    /// @notice Promotes an existing non-revoked key to `Primary`, demoting any previous primary key.
    /// @param key_id 16-character hexadecimal key identifier.
    pub fn promote_primary(&mut self, key_id: &str) -> PyResult<()> {
        let kid = KeyId::from_hex(key_id).map_err(to_py_err)?;
        self.inner.promote_primary(kid).map_err(to_py_err)
    }

    /// @notice Demotes an existing non-revoked key to `DecryptOnly`.
    /// @param key_id 16-character hexadecimal key identifier.
    pub fn demote_to_decrypt_only(&mut self, key_id: &str) -> PyResult<()> {
        let kid = KeyId::from_hex(key_id).map_err(to_py_err)?;
        self.inner.demote_to_decrypt_only(kid).map_err(to_py_err)
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret key bytes in RAM.
    /// @param key_id 16-character hexadecimal key identifier.
    pub fn revoke(&mut self, key_id: &str) -> PyResult<()> {
        let kid = KeyId::from_hex(key_id).map_err(to_py_err)?;
        self.inner.revoke(kid).map_err(to_py_err)
    }

    /// @notice Returns the 16-character hex `KeyId` of the active primary key, or `None`.
    #[getter]
    pub fn primary_key_id(&self) -> Option<String> {
        self.inner.primary_key_id().map(|k| k.to_hex())
    }

    /// @notice Returns the lifecycle status string (`"primary"`, `"decrypt_only"`, or `"revoked"`) for `key_id`.
    /// @param key_id 16-character hexadecimal key identifier.
    /// @return Status string if present, or `None` if unknown.
    pub fn status(&self, key_id: &str) -> PyResult<Option<&'static str>> {
        let kid = KeyId::from_hex(key_id).map_err(to_py_err)?;
        Ok(self.inner.status(kid).map(status_to_str))
    }

    /// @notice Returns the public key bytes for `key_id`.
    /// @param py Active Python GIL token.
    /// @param key_id 16-character hexadecimal key identifier.
    /// @return `WireHeader`-tagged public key as Python `bytes`.
    pub fn public_key<'py>(&self, py: Python<'py>, key_id: &str) -> PyResult<Bound<'py, PyBytes>> {
        let kid = KeyId::from_hex(key_id).map_err(to_py_err)?;
        let pk = self.inner.public_key(kid).map_err(to_py_err)?;
        Ok(PyBytes::new(py, pk))
    }

    /// @notice Returns a non-sensitive list of `(key_id_hex, suite_name, status)` tuples for auditing.
    pub fn list_keys(&self) -> Vec<(String, &'static str, &'static str)> {
        self.inner
            .list_keys()
            .into_iter()
            .map(|m| (m.key_id.to_hex(), m.suite.as_str(), status_to_str(m.status)))
            .collect()
    }

    /// @notice Encrypts this `KemKeySet` into `"CSKS"` AES-256-GCM bytes using a 32-byte KEK.
    pub fn to_sealed_bytes<'py>(
        &self,
        py: Python<'py>,
        kek: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sealed = self.inner.to_sealed_bytes_auto(kek).map_err(to_py_err)?;
        Ok(PyBytes::new(py, &sealed))
    }

    /// @notice Decrypts and restores a `KemKeySet` from `"CSKS"` AES-256-GCM bytes using a 32-byte KEK.
    #[staticmethod]
    pub fn from_sealed_bytes(sealed: &[u8], kek: &[u8]) -> PyResult<Self> {
        let inner = KemKeySet::from_sealed_bytes_auto(sealed, kek).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// @notice Atomically saves an encrypted `"CSKS"` keyset file (`0600` on Unix) using a 32-byte KEK.
    pub fn save_sealed(&self, path: &str, kek: &[u8]) -> PyResult<()> {
        self.inner.save_sealed_auto(path, kek).map_err(to_py_err)
    }

    /// @notice Loads and decrypts an encrypted `"CSKS"` keyset file using a 32-byte KEK.
    #[staticmethod]
    pub fn load_sealed(path: &str, kek: &[u8]) -> PyResult<Self> {
        let inner = KemKeySet::load_sealed_auto(path, kek).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// @notice Returns the total number of tracked keys in the keyset.
    pub fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// @notice Redacted Python `repr()` never exposing secret key material.
    pub fn __repr__(&self) -> String {
        format!(
            "<crypshift.KemKeySet keys={} primary={:?}>",
            self.inner.len(),
            self.inner.primary_key_id().map(|k| k.to_hex())
        )
    }
}

/// @title PySigningKeySet
/// @notice Multi-key digital signature lifecycle container exposed to Python as `SigningKeySet`.
#[pyclass(name = "SigningKeySet")]
#[derive(Debug, Default)]
pub struct PySigningKeySet {
    inner: SigningKeySet,
}

#[pymethods]
impl PySigningKeySet {
    /// @notice Constructs an empty `SigningKeySet`.
    #[new]
    pub fn new() -> Self {
        Self {
            inner: SigningKeySet::new(),
        }
    }

    /// @notice Generates a new signing keypair under `engine`'s active policy, promotes it to `Primary`,
    ///         and demotes any previous primary key to `VerifyOnly`.
    pub fn generate_and_set_primary(&mut self, engine: &PyPolicyEngine) -> PyResult<String> {
        let kid = self
            .inner
            .generate_and_set_primary(&engine.inner)
            .map_err(to_py_err)?;
        Ok(kid.to_hex())
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret signing seed in RAM.
    pub fn revoke(&mut self, key_id: &str) -> PyResult<()> {
        let kid = KeyId::from_hex(key_id).map_err(to_py_err)?;
        self.inner.revoke(kid).map_err(to_py_err)
    }

    /// @notice Returns the 16-character hex `KeyId` of the active primary signing key, or `None`.
    #[getter]
    pub fn primary_key_id(&self) -> Option<String> {
        self.inner.primary_key_id().map(|k| k.to_hex())
    }

    /// @notice Returns the status string (`"primary"`, `"verify_only"`, or `"revoked"`) for `key_id`.
    pub fn status(&self, key_id: &str) -> PyResult<Option<&'static str>> {
        let kid = KeyId::from_hex(key_id).map_err(to_py_err)?;
        Ok(self.inner.status(kid).map(sig_status_to_str))
    }

    /// @notice Exports a public-only JSON `PublicTrustBundle` (JWKS equivalent) safe for verifier distribution.
    pub fn export_public_trust_bundle_json(&self) -> PyResult<String> {
        self.inner
            .export_public_trust_bundle()
            .to_json_string()
            .map_err(to_py_err)
    }

    /// @notice Encrypts this `SigningKeySet` into `"CSSK"` AES-256-GCM bytes using a 32-byte KEK.
    pub fn to_sealed_bytes<'py>(
        &self,
        py: Python<'py>,
        kek: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sealed = self.inner.to_sealed_bytes_auto(kek).map_err(to_py_err)?;
        Ok(PyBytes::new(py, &sealed))
    }

    /// @notice Decrypts and restores a `SigningKeySet` from `"CSSK"` AES-256-GCM bytes using a 32-byte KEK.
    #[staticmethod]
    pub fn from_sealed_bytes(sealed: &[u8], kek: &[u8]) -> PyResult<Self> {
        let inner = SigningKeySet::from_sealed_bytes_auto(sealed, kek).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// @notice Atomically saves an encrypted `"CSSK"` keyset file (`0600` on Unix) using a 32-byte KEK.
    pub fn save_sealed(&self, path: &str, kek: &[u8]) -> PyResult<()> {
        self.inner.save_sealed_auto(path, kek).map_err(to_py_err)
    }

    /// @notice Loads and decrypts an encrypted `"CSSK"` keyset file using a 32-byte KEK.
    #[staticmethod]
    pub fn load_sealed(path: &str, kek: &[u8]) -> PyResult<Self> {
        let inner = SigningKeySet::load_sealed_auto(path, kek).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// @notice Returns the total number of tracked keys in the signing keyset.
    pub fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// @notice Redacted Python `repr()` never exposing secret key material.
    pub fn __repr__(&self) -> String {
        format!(
            "<crypshift.SigningKeySet keys={} primary={:?}>",
            self.inner.len(),
            self.inner.primary_key_id().map(|k| k.to_hex())
        )
    }
}

/// @notice Converts a `KeyStatus` enum variant into its canonical lowercase snake_case label.
const fn status_to_str(status: KeyStatus) -> &'static str {
    match status {
        KeyStatus::Primary => "primary",
        KeyStatus::DecryptOnly => "decrypt_only",
        KeyStatus::Revoked => "revoked",
    }
}

const fn sig_status_to_str(status: SigningKeyStatus) -> &'static str {
    match status {
        SigningKeyStatus::Primary => "primary",
        SigningKeyStatus::VerifyOnly => "verify_only",
        SigningKeyStatus::Revoked => "revoked",
    }
}

/// @notice Registers the native `crypshift` Python extension module and its classes.
/// @param m Bound Python module object being initialized.
/// @return `Ok(())` on successful registration.
#[pymodule]
pub fn crypshift(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyPolicyEngine>()?;
    m.add_class::<PySecretKey>()?;
    m.add_class::<PyKemKeySet>()?;
    m.add_class::<PySigningKeySet>()?;
    m.add_class::<PyEnvelopeMetadata>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies embedded Python hybrid envelope roundtrip and deterministic `SecretKey.zeroize()`.
    #[test]
    fn pyo3_embedded_python_roundtrip_and_explicit_zeroize() {
        Python::attach(|py| {
            let engine = PyPolicyEngine::new().expect("engine");
            let (pk, mut sk) = engine.generate_kem_keypair(py).expect("keygen");
            assert!(sk.is_active());
            assert!(sk.__repr__().contains("REDACTED"));

            let env = engine
                .seal_envelope(py, pk.as_bytes(), b"py-aad", b"hola post-quantum python")
                .expect("seal");
            let pt = engine
                .open_envelope(py, &sk, b"py-aad", env.as_bytes())
                .expect("open");
            assert_eq!(pt.as_bytes(), b"hola post-quantum python");

            sk.zeroize();
            assert!(!sk.is_active());
            assert!(engine
                .open_envelope(py, &sk, b"py-aad", env.as_bytes())
                .is_err());
        });
    }
}
