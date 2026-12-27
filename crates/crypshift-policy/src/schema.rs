//! @title CrypShift Declarative Policy Schema and Shift-Left Validator
//! @author CrypShift Contributors
//! @notice Defines `serde`-compatible YAML/JSON cryptographic policy models and compile/startup Shift-Left validation.
//! @dev Guarantees that no `ValidatedPolicy` instance can exist unless hybrid and NIST floor invariants hold across all allowed suites.
//! @custom:security Hybrid mode (`require_hybrid = true`) and NIST Category 3 (`minimum_nist_level = 3`) are enforced by default.

use crate::error::PolicyError;
use crypshift_core::{AeadSuite, BackendKind, KemSuite, SigSuite};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// @notice Serde default enabling hybrid enforcement when omitted in policy files.
/// @return `true`.
const fn default_require_hybrid() -> bool {
    true
}

/// @notice Serde default enforcing NIST Quantum Category 3 when omitted in policy files.
/// @return `3`.
const fn default_min_nist_level() -> u8 {
    3
}

/// @title KemPolicy
/// @notice Declarative KEM suite selection and decapsulation rollover allow-list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KemPolicy {
    /// @notice Active KEM suite emitted for all new key generations and encapsulations.
    pub active_suite: KemSuite,
    /// @notice KEM suites accepted when decapsulating incoming ciphertexts during algorithm rotation.
    pub allowed_decapsulation_suites: Vec<KemSuite>,
    /// @notice Opt-in transition gate allowing unwrap-only decryption of legacy RSA-OAEP ciphertexts
    ///         directly into PQC `KemKeySet` envelopes (`false` by default). Never permits new RSA encryption.
    #[serde(default)]
    pub allow_legacy_rsa_oaep_unwrap: bool,
}

/// @title SignaturePolicy
/// @notice Declarative digital signature suite selection and verification rollover allow-list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturePolicy {
    /// @notice Active signature suite used for all new key generations and signing operations.
    pub active_suite: SigSuite,
    /// @notice Signature suites accepted when verifying incoming signed artifacts.
    pub allowed_verification_suites: Vec<SigSuite>,
    /// @notice Opt-in transition gate allowing verify-only validation of legacy RSA-2048+ and ECDSA P-256/P-384
    ///         signatures during migration (`false` by default). Never permits issuing new legacy signatures.
    #[serde(default)]
    pub allow_legacy_transition_verify: bool,
}

/// @title AeadPolicy
/// @notice Declarative symmetric AEAD cipher selection and envelope decryption allow-list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AeadPolicy {
    /// @notice Active AEAD cipher used when sealing new hybrid envelopes.
    pub active_cipher: AeadSuite,
    /// @notice AEAD ciphers accepted when opening existing hybrid envelopes (defaults to `[active_cipher]` if omitted).
    #[serde(default)]
    pub allowed_decryption_ciphers: Vec<AeadSuite>,
}

/// @title CryptoPolicy
/// @notice Root declarative crypto-agility configuration document deserializable from YAML or JSON.
/// @dev Must pass `CryptoPolicy::validate` to construct a `ValidatedPolicy` usable by `PolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoPolicy {
    /// @notice Schema specification version (must equal `"1.0"`).
    pub version: String,
    /// @notice Non-empty auditable identifier for compliance and telemetry tracking.
    pub policy_id: String,
    /// @notice Minimum NIST Post-Quantum Security Category permitted across all active and allowed suites (`3` by default).
    #[serde(default = "default_min_nist_level")]
    pub minimum_nist_level: u8,
    /// @notice Requires every configured KEM and Signature suite to be a classical+PQC hybrid (`true` by default).
    #[serde(default = "default_require_hybrid")]
    pub require_hybrid: bool,
    /// @notice Outbound cryptographic provider selector (`"auto"` by default).
    #[serde(default)]
    pub backend: BackendKind,
    /// @notice Key encapsulation configuration section.
    pub kem: KemPolicy,
    /// @notice Digital signature configuration section.
    pub signature: SignaturePolicy,
    /// @notice Symmetric AEAD envelope configuration section.
    pub aead: AeadPolicy,
}

impl CryptoPolicy {
    /// @notice Constructs the default production baseline policy at NIST Category 3 Hybrid (`X25519-MLKEM768`, `Ed25519-MLDSA65`, `AES-256-GCM`).
    /// @dev Accepts both Category 3 and Category 5 suites in `allowed_*` lists to support seamless upward migration.
    /// @return Unvalidated `CryptoPolicy` satisfying all Category 3 hybrid invariants.
    #[must_use]
    pub fn default_hybrid_l3() -> Self {
        Self {
            version: "1.0".to_owned(),
            policy_id: "default-hybrid-nist-l3".to_owned(),
            minimum_nist_level: 3,
            require_hybrid: true,
            backend: BackendKind::Auto,
            kem: KemPolicy {
                active_suite: KemSuite::X25519MlKem768,
                allowed_decapsulation_suites: vec![
                    KemSuite::X25519MlKem768,
                    KemSuite::X25519MlKem1024,
                ],
                allow_legacy_rsa_oaep_unwrap: false,
            },
            signature: SignaturePolicy {
                active_suite: SigSuite::Ed25519MlDsa65,
                allowed_verification_suites: vec![
                    SigSuite::Ed25519MlDsa65,
                    SigSuite::Ed25519MlDsa87,
                ],
                allow_legacy_transition_verify: false,
            },
            aead: AeadPolicy {
                active_cipher: AeadSuite::Aes256Gcm,
                allowed_decryption_ciphers: vec![
                    AeadSuite::Aes256Gcm,
                    AeadSuite::ChaCha20Poly1305,
                ],
            },
        }
    }

    /// @notice Constructs the high-security baseline policy strictly enforcing NIST Category 5 Hybrid (`X25519-MLKEM1024`, `Ed25519-MLDSA87`).
    /// @dev Rejects Category 3 and classical traffic at the wire header boundary.
    /// @return Unvalidated `CryptoPolicy` configured at NIST Category 5.
    #[must_use]
    pub fn high_security_l5() -> Self {
        Self {
            version: "1.0".to_owned(),
            policy_id: "high-security-hybrid-nist-l5".to_owned(),
            minimum_nist_level: 5,
            require_hybrid: true,
            backend: BackendKind::Auto,
            kem: KemPolicy {
                active_suite: KemSuite::X25519MlKem1024,
                allowed_decapsulation_suites: vec![KemSuite::X25519MlKem1024],
                allow_legacy_rsa_oaep_unwrap: false,
            },
            signature: SignaturePolicy {
                active_suite: SigSuite::Ed25519MlDsa87,
                allowed_verification_suites: vec![SigSuite::Ed25519MlDsa87],
                allow_legacy_transition_verify: false,
            },
            aead: AeadPolicy {
                active_cipher: AeadSuite::Aes256Gcm,
                allowed_decryption_ciphers: vec![AeadSuite::Aes256Gcm],
            },
        }
    }

    /// @notice Constructs a CNSA 2.0 pure Post-Quantum Category 5 policy (`ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`)
    ///         for post-hybrid regulatory regimes where classical ECC is retired (`require_hybrid = false`, `minimum_nist_level = 5`).
    #[must_use]
    pub fn pure_pqc_cnsa_l5() -> Self {
        Self {
            version: "1.0".to_owned(),
            policy_id: "cnsa-2.0-pure-pqc-nist-l5".to_owned(),
            minimum_nist_level: 5,
            require_hybrid: false,
            backend: BackendKind::Auto,
            kem: KemPolicy {
                active_suite: KemSuite::MlKem1024,
                allowed_decapsulation_suites: vec![KemSuite::MlKem1024],
                allow_legacy_rsa_oaep_unwrap: false,
            },
            signature: SignaturePolicy {
                active_suite: SigSuite::MlDsa87,
                allowed_verification_suites: vec![SigSuite::MlDsa87],
                allow_legacy_transition_verify: false,
            },
            aead: AeadPolicy {
                active_cipher: AeadSuite::Aes256Gcm,
                allowed_decryption_ciphers: vec![AeadSuite::Aes256Gcm],
            },
        }
    }

    /// @notice Executes Shift-Left security validation over all fields of `self`.
    /// @dev Verifies schema version, non-empty ID, valid NIST level, active-in-allowed membership, hybrid requirement, and NIST floor across all suites.
    /// @return `Ok(ValidatedPolicy)` on full compliance, or `Err(PolicyError)` describing the exact violation.
    pub fn validate(mut self) -> Result<ValidatedPolicy, PolicyError> {
        if self.version != "1.0" {
            return Err(PolicyError::UnsupportedSchemaVersion(self.version));
        }
        if self.policy_id.trim().is_empty() {
            return Err(PolicyError::EmptyPolicyId);
        }
        if !matches!(self.minimum_nist_level, 0 | 1 | 2 | 3 | 5) {
            return Err(PolicyError::InvalidNistLevel(self.minimum_nist_level));
        }

        self.backend = self.backend.normalize_for_compiled_targets()?;

        if self.aead.allowed_decryption_ciphers.is_empty() {
            self.aead
                .allowed_decryption_ciphers
                .push(self.aead.active_cipher);
        }

        if !self
            .kem
            .allowed_decapsulation_suites
            .contains(&self.kem.active_suite)
        {
            return Err(PolicyError::ActiveSuiteNotAllowed {
                primitive: "kem",
                suite: self.kem.active_suite.as_str(),
            });
        }
        if !self
            .signature
            .allowed_verification_suites
            .contains(&self.signature.active_suite)
        {
            return Err(PolicyError::ActiveSuiteNotAllowed {
                primitive: "signature",
                suite: self.signature.active_suite.as_str(),
            });
        }
        if !self
            .aead
            .allowed_decryption_ciphers
            .contains(&self.aead.active_cipher)
        {
            return Err(PolicyError::ActiveSuiteNotAllowed {
                primitive: "aead",
                suite: self.aead.active_cipher.as_str(),
            });
        }

        for &suite in &self.kem.allowed_decapsulation_suites {
            if self.require_hybrid && !suite.is_hybrid() {
                return Err(PolicyError::HybridRequiredViolation {
                    suite: suite.as_str(),
                });
            }
            if suite.nist_level() < self.minimum_nist_level {
                return Err(PolicyError::InsufficientNistLevel {
                    suite: suite.as_str(),
                    actual: suite.nist_level(),
                    required: self.minimum_nist_level,
                });
            }
        }

        for &suite in &self.signature.allowed_verification_suites {
            if self.require_hybrid && !suite.is_hybrid() {
                return Err(PolicyError::HybridRequiredViolation {
                    suite: suite.as_str(),
                });
            }
            if suite.nist_level() < self.minimum_nist_level {
                return Err(PolicyError::InsufficientNistLevel {
                    suite: suite.as_str(),
                    actual: suite.nist_level(),
                    required: self.minimum_nist_level,
                });
            }
        }

        Ok(ValidatedPolicy(self))
    }
}

/// @title ValidatedPolicy
/// @notice Type-safe witness proving a `CryptoPolicy` passed all Shift-Left cryptographic policy invariants.
/// @dev Immutable wrapper preventing post-validation mutation of security floors or allowed suite lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPolicy(CryptoPolicy);

impl ValidatedPolicy {
    /// @notice Deserializes and Shift-Left validates a YAML policy string.
    /// @param yaml UTF-8 YAML policy document content.
    /// @return `Ok(ValidatedPolicy)` or `Err(PolicyError)`.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, PolicyError> {
        let raw: CryptoPolicy = serde_saphyr::from_str(yaml)?;
        raw.validate()
    }

    /// @notice Deserializes and Shift-Left validates a JSON policy string.
    /// @param json UTF-8 JSON policy document content.
    /// @return `Ok(ValidatedPolicy)` or `Err(PolicyError)`.
    pub fn from_json_str(json: &str) -> Result<Self, PolicyError> {
        let raw: CryptoPolicy = serde_json::from_str(json)?;
        raw.validate()
    }

    /// @notice Reads a `.json`, `.yaml`, or `.yml` policy file from disk and validates it Shift-Left.
    /// @dev Selects JSON parser when file extension is `.json`, defaulting to YAML parser otherwise.
    /// @param path Filesystem path to the declarative policy document.
    /// @return `Ok(ValidatedPolicy)` or `Err(PolicyError)`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let path_ref = path.as_ref();
        let content = std::fs::read_to_string(path_ref)?;
        match path_ref.extension().and_then(|e| e.to_str()) {
            Some("json") => Self::from_json_str(&content),
            _ => Self::from_yaml_str(&content),
        }
    }

    /// @notice Borrows the underlying immutable `CryptoPolicy`.
    /// @return Shared reference `&CryptoPolicy`.
    #[inline]
    #[must_use]
    pub const fn as_policy(&self) -> &CryptoPolicy {
        &self.0
    }

    /// @notice Checks whether `suite` is permitted by `allowed_decapsulation_suites`.
    /// @param suite Candidate `KemSuite` read from wire traffic.
    /// @return `true` if allowed, `false` otherwise.
    #[inline]
    #[must_use]
    pub fn allows_kem(&self, suite: KemSuite) -> bool {
        self.0.kem.allowed_decapsulation_suites.contains(&suite)
    }

    /// @notice Checks whether `suite` is permitted by `allowed_verification_suites`.
    /// @param suite Candidate `SigSuite` read from wire traffic.
    /// @return `true` if allowed, `false` otherwise.
    #[inline]
    #[must_use]
    pub fn allows_sig(&self, suite: SigSuite) -> bool {
        self.0.signature.allowed_verification_suites.contains(&suite)
    }

    /// @notice Checks whether `suite` is permitted by `allowed_decryption_ciphers`.
    /// @param suite Candidate `AeadSuite` read from an envelope header.
    /// @return `true` if allowed, `false` otherwise.
    #[inline]
    #[must_use]
    pub fn allows_aead(&self, suite: AeadSuite) -> bool {
        self.0.aead.allowed_decryption_ciphers.contains(&suite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::PolicyEngine;

    const YAML_WITHOUT_BACKEND_FIELD: &str = r#"
version: "1.0"
policy_id: "omitted-backend-yaml-test"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem768"
  allowed_decapsulation_suites:
    - "x25519-mlkem768"
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites:
    - "ed25519-mldsa65"
aead:
  active_cipher: "aes-256-gcm"
"#;

    #[test]
    fn yaml_without_backend_loads_and_executes_under_current_feature_set() {
        let validated =
            ValidatedPolicy::from_yaml_str(YAML_WITHOUT_BACKEND_FIELD).expect("valid yaml");

        #[cfg(not(feature = "pure-rust"))]
        let _ = &validated;

        let engine = PolicyEngine::new(validated).expect("engine initializes");
        let (pk, sk) = engine.generate_kem_keypair().expect("kem keygen");
        let env = engine
            .seal_envelope(&pk, b"omitted-backend-aad", b"pure-or-native-payload")
            .expect("seal");
        let pt = engine
            .open_envelope(sk.as_slice(), b"omitted-backend-aad", &env)
            .expect("open");
        assert_eq!(pt.as_slice(), b"pure-or-native-payload");

        if BackendKind::AwsLc.resolve_effective().is_err() {
            // Single-backend pure-Rust build: Auto must normalize to RustCrypto and AwsLc must fail Shift-Left.
            let v = ValidatedPolicy::from_yaml_str(YAML_WITHOUT_BACKEND_FIELD).expect("valid");
            assert_eq!(v.as_policy().backend, BackendKind::RustCrypto);
            assert_eq!(engine.backend_name().expect("name"), "rustcrypto");

            let aws_yaml = format!("backend: \"aws-lc\"\n{YAML_WITHOUT_BACKEND_FIELD}");
            let err = ValidatedPolicy::from_yaml_str(&aws_yaml)
                .expect_err("Shift-Left must reject unavailable aws-lc backend in pure-rust build");
            assert!(
                err.to_string().contains("backend-aws-lc"),
                "unexpected error: {err}"
            );
        }
    }
}
