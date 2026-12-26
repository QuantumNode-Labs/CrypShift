//! @title CrypShift Policy-Governed Execution Engine
//! @author CrypShift Contributors
//! @notice Decouples application business logic from concrete PQC algorithms, key lengths, and provider selection.
//! @dev Supports atomic live hot-reloading (`RwLock<EngineState>`) of declarative YAML/JSON policies without service downtime.
//! @custom:security Enforces policy allow-lists on `WireHeader` / `EnvelopeHeader` tags prior to invoking cryptographic decapsulation or verification.

use crate::bundle::SignedPolicyBundle;
use crate::error::PolicyError;
use crate::keyset::KemKeySet;
use crate::schema::{CryptoPolicy, ValidatedPolicy};
use crate::signing_keyset::{PublicTrustBundle, SignatureHeaderV2, SigningKeySet};
use crate::telemetry::{CryptoEvent, CryptoObserver, CryptoOperation, CryptoOutcome};
use crate::wire::{
    EnvelopeHeader, EnvelopeHeaderV2, EnvelopeMetadata, KeyId, WireHeader, inspect_envelope,
};
use crypshift_core::{
    AeadSuite, CryptoBackend, CryptoError, KemSuite, LegacyRsaOaepAlgorithm,
    LegacySignatureAlgorithm, SecretBytes, SecretVec, SharedSecret, SigSuite,
    decrypt_legacy_rsa_oaep, derive_aead_key, resolve_backend, verify_legacy_signature,
};
use std::path::Path;
use std::sync::{Arc, RwLock};

/// @notice HKDF-SHA384 `info` domain-separation label for hybrid envelope symmetric key derivation.
const ENVELOPE_HKDF_INFO: &[u8] = b"CrypShift-Envelope-AEAD-v1";

/// @title PolicyEngine
/// @notice Thread-safe cryptographic execution engine governed by an active `ValidatedPolicy`.
/// @dev Coordinates `WireHeader` framing, Shift-Left suite enforcement, and hexagonal backend dispatch.
#[derive(Debug)]
pub struct PolicyEngine {
    /// @notice Interior read-write synchronized state holding the active validated policy and backend.
    state: RwLock<EngineState>,
}

/// @title EngineState
/// @notice Atomic unit swapped during live policy hot-reloads.
#[derive(Debug)]
struct EngineState {
    /// @notice Active Shift-Left validated cryptographic policy.
    policy: ValidatedPolicy,
    /// @notice Resolved thread-safe outbound cryptographic backend.
    backend: Arc<dyn CryptoBackend>,
    /// @notice Highest verified `SignedPolicyBundle` monotonic sequence applied so far.
    last_bundle_sequence: u64,
    /// @notice Optional runtime telemetry observer tracking PQC vs legacy cryptographic operations.
    observer: Option<Arc<dyn CryptoObserver>>,
}

impl PolicyEngine {
    /// @notice Constructs a `PolicyEngine` from an already validated policy, resolving its requested backend.
    /// @param policy Shift-Left validated cryptographic policy.
    /// @return `Ok(PolicyEngine)` or `Err(PolicyError)` if the requested backend is unavailable.
    pub fn new(policy: ValidatedPolicy) -> Result<Self, PolicyError> {
        let backend = resolve_backend(policy.as_policy().backend)?;
        Ok(Self {
            state: RwLock::new(EngineState {
                policy,
                backend,
                last_bundle_sequence: 0,
                observer: None,
            }),
        })
    }

    /// @notice Constructs a `PolicyEngine` injecting a custom `CryptoBackend` implementation.
    /// @dev Enables deterministic testing and custom hardware or isolated cryptographic backend injection.
    /// @param policy Shift-Left validated cryptographic policy.
    /// @param backend Custom thread-safe hexagonal backend.
    /// @return Configured `PolicyEngine`.
    #[must_use]
    pub fn with_backend(policy: ValidatedPolicy, backend: Arc<dyn CryptoBackend>) -> Self {
        Self {
            state: RwLock::new(EngineState {
                policy,
                backend,
                last_bundle_sequence: 0,
                observer: None,
            }),
        }
    }

    /// @notice Attaches or replaces a runtime `CryptoObserver` to record non-sensitive migration telemetry.
    /// @param observer Thread-safe `CryptoObserver` implementation (e.g. `MigrationMetricsObserver`).
    /// @return `Ok(())` on attach, or `Err(PolicyError)` if the internal lock is poisoned.
    pub fn set_observer(&self, observer: Option<Arc<dyn CryptoObserver>>) -> Result<(), PolicyError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        guard.observer = observer;
        Ok(())
    }

    /// @notice Internal helper emitting a `CryptoEvent` if an observer is currently attached.
    fn emit_event(&self, event: CryptoEvent) {
        let observer = {
            let guard = match self.state.read() {
                Ok(g) => g,
                Err(_) => return,
            };
            guard.observer.clone()
        };
        if let Some(obs) = observer {
            obs.on_event(&event);
        }
    }

    /// @notice Constructs a `PolicyEngine` initialized with `CryptoPolicy::default_hybrid_l3()`.
    /// @return `Ok(PolicyEngine)` configured at NIST Category 3 Hybrid by default.
    pub fn default_hybrid() -> Result<Self, PolicyError> {
        let validated = CryptoPolicy::default_hybrid_l3().validate()?;
        Self::new(validated)
    }

    /// @notice Parses, validates, and initializes a `PolicyEngine` from a YAML policy string.
    /// @param yaml UTF-8 YAML policy document.
    /// @return `Ok(PolicyEngine)` or `Err(PolicyError)`.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, PolicyError> {
        Self::new(ValidatedPolicy::from_yaml_str(yaml)?)
    }

    /// @notice Parses, validates, and initializes a `PolicyEngine` from a JSON policy string.
    /// @param json UTF-8 JSON policy document.
    /// @return `Ok(PolicyEngine)` or `Err(PolicyError)`.
    pub fn from_json_str(json: &str) -> Result<Self, PolicyError> {
        Self::new(ValidatedPolicy::from_json_str(json)?)
    }

    /// @notice Loads, validates, and initializes a `PolicyEngine` from a `.yaml`, `.yml`, or `.json` file.
    /// @param path Filesystem path to the declarative policy file.
    /// @return `Ok(PolicyEngine)` or `Err(PolicyError)`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        Self::new(ValidatedPolicy::from_file(path)?)
    }

    /// @notice Atomically hot-reloads the governing policy and backend without restarting the service.
    /// @dev Preserves the existing policy if backend resolution fails.
    /// @param new_policy Replacement `ValidatedPolicy` to activate.
    /// @return `Ok(())` once active, or `Err(PolicyError)`.
    pub fn reload_policy(&self, new_policy: ValidatedPolicy) -> Result<(), PolicyError> {
        let new_backend = resolve_backend(new_policy.as_policy().backend)?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let new_policy_id = new_policy.as_policy().policy_id.clone();
        let active_kem = new_policy.as_policy().kem.active_suite.as_str();
        guard.policy = new_policy;
        guard.backend = new_backend;
        drop(guard);
        self.emit_event(CryptoEvent::new(
            CryptoOperation::PolicyReload,
            active_kem,
            None,
            None,
            new_policy_id,
            false,
            CryptoOutcome::Success,
        ));
        Ok(())
    }

    /// @notice Verifies a `SignedPolicyBundle` against `root_pk`, enforces anti-rollback monotonicity
    ///         and timestamp validity, and atomically hot-reloads the contained policy.
    /// @param bundle Signed control-plane policy bundle.
    /// @param root_pk Pinned control-plane `WireHeader`-tagged hybrid verification key.
    /// @param now_unix Current Unix timestamp in seconds.
    /// @return `Ok(u64)` returning the newly activated sequence number, or `Err(PolicyError)`.
    pub fn reload_signed_bundle(
        &self,
        bundle: &SignedPolicyBundle,
        root_pk: &[u8],
        now_unix: u64,
    ) -> Result<u64, PolicyError> {
        let current_seq = {
            let guard = self
                .state
                .read()
                .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
            guard.last_bundle_sequence
        };

        let validated = bundle.verify_and_validate(self, root_pk, current_seq, now_unix)?;
        let new_backend = resolve_backend(validated.as_policy().backend)?;

        let mut guard = self
            .state
            .write()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        // Re-check monotonicity under write lock against concurrent bundle updates
        if bundle.sequence <= guard.last_bundle_sequence {
            return Err(PolicyError::AntiRollbackViolation {
                incoming: bundle.sequence,
                current: guard.last_bundle_sequence,
            });
        }
        guard.policy = validated;
        guard.backend = new_backend;
        guard.last_bundle_sequence = bundle.sequence;
        Ok(bundle.sequence)
    }

    /// @notice Verifies a `SignedPolicyBundle` against a multi-key `PublicTrustBundle` by resolving `bundle.issuer_kid`
    ///         (enforcing revocation tombstones during Control Plane root key rotation) and atomically hot-reloads the policy.
    pub fn reload_signed_bundle_with_trust_bundle(
        &self,
        bundle: &SignedPolicyBundle,
        trust_bundle: &PublicTrustBundle,
        now_unix: u64,
    ) -> Result<u64, PolicyError> {
        let issuer_kid = KeyId::from_hex(&bundle.issuer_kid)?;
        let root_pk = trust_bundle.public_key_for_verification(issuer_kid)?;
        self.reload_signed_bundle(bundle, &root_pk, now_unix)
    }

    /// @notice Returns a cloned snapshot of the currently active `CryptoPolicy`.
    /// @return `Ok(CryptoPolicy)` or `Err(PolicyError)` if the lock is poisoned.
    pub fn active_policy(&self) -> Result<CryptoPolicy, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        Ok(guard.policy.as_policy().clone())
    }

    /// @notice Returns the static identifier of the currently active outbound backend.
    /// @return `Ok(&'static str)` such as `"aws-lc-rs"` or `"rustcrypto"`.
    pub fn backend_name(&self) -> Result<&'static str, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        Ok(guard.backend.backend_name())
    }

    /// @notice Internal snapshot returning cloned `(ValidatedPolicy, Arc<dyn CryptoBackend>)` for streaming operations.
    pub(crate) fn snapshot_policy_and_backend(
        &self,
    ) -> Result<(ValidatedPolicy, Arc<dyn CryptoBackend>), PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        Ok((guard.policy.clone(), Arc::clone(&guard.backend)))
    }

    /// @notice Verifies a legacy classical signature (`ECDSA P-256/P-384` or `RSA-2048+ PKCS#1/PSS`)
    ///         strictly when `signature.allow_legacy_transition_verify` is enabled in the active policy.
    /// @dev Allows enterprises to verify historical RSA/ECDSA artifacts during PQC migration while keeping
    ///      `require_hybrid = true` and `minimum_nist_level >= 3` enforced for all newly generated keys and signatures.
    /// @param algorithm Legacy classical signature algorithm variant.
    /// @param public_key Public key bytes (SEC1 uncompressed for ECDSA; ASN.1 DER PKCS#1/SPKI for RSA).
    /// @param message Original signed message bytes.
    /// @param signature Legacy signature bytes.
    /// @return `Ok(())` on valid verification, or `Err(PolicyError::SuiteDisallowedByPolicy)` if legacy transition is disabled.
    pub fn verify_legacy_transition(
        &self,
        algorithm: LegacySignatureAlgorithm,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let policy_id = guard.policy.as_policy().policy_id.clone();
        if !guard.policy.as_policy().signature.allow_legacy_transition_verify {
            drop(guard);
            self.emit_event(CryptoEvent::new(
                CryptoOperation::VerifyLegacyTransition,
                algorithm.as_str(),
                None,
                None,
                policy_id.clone(),
                true,
                CryptoOutcome::Rejected,
            ));
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: 0x00,
                policy_id,
            });
        }
        drop(guard);
        match verify_legacy_signature(algorithm, public_key, message, signature) {
            Ok(()) => {
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::VerifyLegacyTransition,
                    algorithm.as_str(),
                    None,
                    None,
                    policy_id,
                    true,
                    CryptoOutcome::Success,
                ));
                Ok(())
            }
            Err(e) => {
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::VerifyLegacyTransition,
                    algorithm.as_str(),
                    None,
                    None,
                    policy_id,
                    true,
                    CryptoOutcome::Rejected,
                ));
                Err(PolicyError::Crypto(e))
            }
        }
    }

    /// @notice Signs `message` using the active `Primary` key in `keyset`, emitting a Version 2
    ///         `SignatureHeaderV2`-prefixed signature embedding the 64-bit `KeyId`.
    /// @param keyset `SigningKeySet` holding an active primary signing key.
    /// @param message Arbitrary message bytes to sign.
    /// @return `SignatureHeaderV2 || raw_signature` bytes, or `Err(PolicyError)`.
    pub fn sign_with_keyset(
        &self,
        keyset: &SigningKeySet,
        message: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        let (primary_id, tagged_sk) = keyset.primary_secret_key()?;
        let (sk_hdr, raw_sk) = WireHeader::decode(tagged_sk)?;
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let policy_id = guard.policy.as_policy().policy_id.clone();
        let suite = SigSuite::from_wire_id(sk_hdr.suite_id).ok_or(
            PolicyError::SuiteDisallowedByPolicy {
                wire_id: sk_hdr.suite_id,
                policy_id: policy_id.clone(),
            },
        )?;
        if !guard.policy.allows_sig(suite) {
            drop(guard);
            self.emit_event(CryptoEvent::new(
                CryptoOperation::Sign,
                suite.as_str(),
                Some(WireHeader::VERSION_V2),
                Some(primary_id),
                policy_id.clone(),
                suite.nist_level() == 0,
                CryptoOutcome::Rejected,
            ));
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: sk_hdr.suite_id,
                policy_id,
            });
        }

        let header = SignatureHeaderV2 {
            sig_suite: suite,
            key_id: primary_id,
        }
        .encode();
        let mut out = vec![0u8; SignatureHeaderV2::LEN + suite.signature_len()];
        out[..SignatureHeaderV2::LEN].copy_from_slice(&header);
        guard
            .backend
            .sign_into(suite, raw_sk, message, &mut out[SignatureHeaderV2::LEN..])?;
        drop(guard);
        self.emit_event(CryptoEvent::new(
            CryptoOperation::Sign,
            suite.as_str(),
            Some(WireHeader::VERSION_V2),
            Some(primary_id),
            policy_id,
            suite.nist_level() == 0,
            CryptoOutcome::Success,
        ));
        Ok(out)
    }

    /// @notice Verifies a Version 2 `SignatureHeaderV2`-tagged signature against a public-only
    ///         `PublicTrustBundle`, enforcing active policy allow-lists and revocation tombstones.
    /// @param bundle Public-only `PublicTrustBundle` distributed to verifier services.
    /// @param message Message bytes being authenticated.
    /// @param tagged_signature Version 2 signature produced by `sign_with_keyset`.
    /// @return Tuple `(authenticated_suite, signing_key_id)` on valid verification, or `Err(PolicyError)`.
    pub fn verify_with_trust_bundle(
        &self,
        bundle: &PublicTrustBundle,
        message: &[u8],
        tagged_signature: &[u8],
    ) -> Result<(SigSuite, KeyId), PolicyError> {
        let (sig_hdr, raw_sig) = SignatureHeaderV2::decode(tagged_signature)?;
        let policy_id = self.active_policy()?.policy_id;
        let tagged_pk = match bundle.public_key_for_verification(sig_hdr.key_id) {
            Ok(pk) => pk,
            Err(e) => {
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::Verify,
                    sig_hdr.sig_suite.as_str(),
                    Some(WireHeader::VERSION_V2),
                    Some(sig_hdr.key_id),
                    policy_id,
                    sig_hdr.sig_suite.nist_level() == 0,
                    CryptoOutcome::Rejected,
                ));
                return Err(e);
            }
        };
        let (pk_hdr, raw_pk) = WireHeader::decode(&tagged_pk)?;
        if pk_hdr.suite_id != sig_hdr.sig_suite.wire_id() {
            return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
        }

        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        if !guard.policy.allows_sig(sig_hdr.sig_suite) {
            let pid = guard.policy.as_policy().policy_id.clone();
            drop(guard);
            self.emit_event(CryptoEvent::new(
                CryptoOperation::Verify,
                sig_hdr.sig_suite.as_str(),
                Some(WireHeader::VERSION_V2),
                Some(sig_hdr.key_id),
                pid.clone(),
                sig_hdr.sig_suite.nist_level() == 0,
                CryptoOutcome::Rejected,
            ));
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: sig_hdr.sig_suite.wire_id(),
                policy_id: pid,
            });
        }
        let res = guard
            .backend
            .verify(sig_hdr.sig_suite, raw_pk, message, raw_sig);
        drop(guard);
        match res {
            Ok(()) => {
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::Verify,
                    sig_hdr.sig_suite.as_str(),
                    Some(WireHeader::VERSION_V2),
                    Some(sig_hdr.key_id),
                    policy_id,
                    sig_hdr.sig_suite.nist_level() == 0,
                    CryptoOutcome::Success,
                ));
                Ok((sig_hdr.sig_suite, sig_hdr.key_id))
            }
            Err(e) => {
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::Verify,
                    sig_hdr.sig_suite.as_str(),
                    Some(WireHeader::VERSION_V2),
                    Some(sig_hdr.key_id),
                    policy_id,
                    sig_hdr.sig_suite.nist_level() == 0,
                    CryptoOutcome::Rejected,
                ));
                Err(PolicyError::Crypto(e))
            }
        }
    }

    /// @notice Verifies a Version 2 `SignatureHeaderV2`-tagged signature directly against a `SigningKeySet`.
    /// @dev Convenience wrapper exporting the public trust bundle and delegating to `verify_with_trust_bundle`.
    pub fn verify_with_keyset(
        &self,
        keyset: &SigningKeySet,
        message: &[u8],
        tagged_signature: &[u8],
    ) -> Result<(SigSuite, KeyId), PolicyError> {
        let bundle = keyset.export_public_trust_bundle();
        self.verify_with_trust_bundle(&bundle, message, tagged_signature)
    }

    /// @notice Generates a `WireHeader`-tagged KEM keypair under `kem.active_suite`.
    /// @dev Both returned buffers begin with the 4-byte `WireHeader` so keys are self-describing during rollover.
    /// @return Tuple `(tagged_public_key, tagged_zeroizing_secret_key)` or `Err(PolicyError)`.
    pub fn generate_kem_keypair(&self) -> Result<(Vec<u8>, SecretVec), PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let suite = guard.policy.as_policy().kem.active_suite;
        let header = WireHeader::for_kem(suite).encode();

        let mut tagged_pk = vec![0u8; WireHeader::LEN + suite.public_key_len()];
        tagged_pk[..WireHeader::LEN].copy_from_slice(&header);

        let mut tagged_sk = SecretVec::zeroed(WireHeader::LEN + suite.secret_key_len());
        tagged_sk.as_mut_slice()[..WireHeader::LEN].copy_from_slice(&header);

        guard.backend.kem_keygen_into(
            suite,
            &mut tagged_pk[WireHeader::LEN..],
            &mut tagged_sk.as_mut_slice()[WireHeader::LEN..],
        )?;

        Ok((tagged_pk, tagged_sk))
    }

    /// @notice Encapsulates a 32-byte `SharedSecret` to `tagged_recipient_pk`, verifying policy permission.
    /// @dev Emits a 4-byte `WireHeader`-prefixed KEM ciphertext matching the recipient key's suite.
    /// @param tagged_recipient_pk Recipient public key prefixed with a valid 4-byte `WireHeader`.
    /// @return Tuple `(tagged_ciphertext, SharedSecret)` or `Err(PolicyError)`.
    pub fn encapsulate(
        &self,
        tagged_recipient_pk: &[u8],
    ) -> Result<(Vec<u8>, SharedSecret), PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let (pk_header, raw_pk) = WireHeader::decode(tagged_recipient_pk)?;
        let suite = KemSuite::from_wire_id(pk_header.suite_id).ok_or(
            PolicyError::SuiteDisallowedByPolicy {
                wire_id: pk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            },
        )?;

        if !guard.policy.allows_kem(suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: pk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }

        let mut tagged_ct = vec![0u8; WireHeader::LEN + suite.ciphertext_len()];
        tagged_ct[..WireHeader::LEN].copy_from_slice(&WireHeader::for_kem(suite).encode());
        let mut ss = SharedSecret::zeroed();

        guard
            .backend
            .encapsulate_into(suite, raw_pk, &mut tagged_ct[WireHeader::LEN..], &mut ss)?;
        Ok((tagged_ct, ss))
    }

    /// @notice Decapsulates `tagged_ciphertext` using `tagged_recipient_sk` if permitted by `allowed_decapsulation_suites`.
    /// @dev Verifies suite match between secret key and ciphertext headers before invoking backend decapsulation.
    /// @param tagged_recipient_sk Recipient secret key prefixed with `WireHeader`.
    /// @param tagged_ciphertext KEM ciphertext prefixed with `WireHeader`.
    /// @return Zeroizing `SharedSecret` on success, or `Err(PolicyError)`.
    pub fn decapsulate(
        &self,
        tagged_recipient_sk: &[u8],
        tagged_ciphertext: &[u8],
    ) -> Result<SharedSecret, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let (ct_header, raw_ct) = WireHeader::decode(tagged_ciphertext)?;
        let (sk_header, raw_sk) = WireHeader::decode(tagged_recipient_sk)?;

        if ct_header.suite_id != sk_header.suite_id {
            return Err(PolicyError::Crypto(CryptoError::InvalidKey));
        }

        let suite = KemSuite::from_wire_id(ct_header.suite_id).ok_or(
            PolicyError::SuiteDisallowedByPolicy {
                wire_id: ct_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            },
        )?;

        if !guard.policy.allows_kem(suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: ct_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }

        let mut ss = SharedSecret::zeroed();
        guard
            .backend
            .decapsulate_into(suite, raw_sk, raw_ct, &mut ss)?;
        Ok(ss)
    }

    /// @notice Generates a `WireHeader`-tagged digital signature keypair under `signature.active_suite`.
    /// @return Tuple `(tagged_public_key, tagged_zeroizing_secret_seed)` or `Err(PolicyError)`.
    pub fn generate_signing_keypair(&self) -> Result<(Vec<u8>, SecretVec), PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let suite = guard.policy.as_policy().signature.active_suite;
        let header = WireHeader::for_sig(suite).encode();

        let mut tagged_pk = vec![0u8; WireHeader::LEN + suite.public_key_len()];
        tagged_pk[..WireHeader::LEN].copy_from_slice(&header);

        let mut tagged_sk = SecretVec::zeroed(WireHeader::LEN + suite.secret_key_len());
        tagged_sk.as_mut_slice()[..WireHeader::LEN].copy_from_slice(&header);

        guard.backend.sig_keygen_into(
            suite,
            &mut tagged_pk[WireHeader::LEN..],
            &mut tagged_sk.as_mut_slice()[WireHeader::LEN..],
        )?;

        Ok((tagged_pk, tagged_sk))
    }

    /// @notice Signs `message` with `tagged_secret_key` if the key's suite is allowed by active policy.
    /// @param tagged_secret_key Signing secret seed prefixed with `WireHeader`.
    /// @param message Arbitrary-length payload bytes to authenticate.
    /// @return `WireHeader`-prefixed signature vector, or `Err(PolicyError)`.
    pub fn sign(&self, tagged_secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let (sk_header, raw_sk) = WireHeader::decode(tagged_secret_key)?;
        let suite = SigSuite::from_wire_id(sk_header.suite_id).ok_or(
            PolicyError::SuiteDisallowedByPolicy {
                wire_id: sk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            },
        )?;

        if !guard.policy.allows_sig(suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: sk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }

        let mut tagged_sig = vec![0u8; WireHeader::LEN + suite.signature_len()];
        tagged_sig[..WireHeader::LEN].copy_from_slice(&WireHeader::for_sig(suite).encode());
        guard
            .backend
            .sign_into(suite, raw_sk, message, &mut tagged_sig[WireHeader::LEN..])?;
        Ok(tagged_sig)
    }

    /// @notice Verifies `tagged_signature` over `message` against `tagged_public_key` and active policy rules.
    /// @dev Rejects disallowed suites via `PolicyError::SuiteDisallowedByPolicy` before running signature verification.
    /// @param tagged_public_key Public verification key prefixed with `WireHeader`.
    /// @param message Message payload bytes being verified.
    /// @param tagged_signature Signature bytes prefixed with `WireHeader`.
    /// @return Authenticated `SigSuite` on valid verification, or `Err(PolicyError)`.
    pub fn verify(
        &self,
        tagged_public_key: &[u8],
        message: &[u8],
        tagged_signature: &[u8],
    ) -> Result<SigSuite, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let (sig_header, raw_sig) = WireHeader::decode(tagged_signature)?;
        let (pk_header, raw_pk) = WireHeader::decode(tagged_public_key)?;

        if sig_header.suite_id != pk_header.suite_id {
            return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
        }

        let suite = SigSuite::from_wire_id(sig_header.suite_id).ok_or(
            PolicyError::SuiteDisallowedByPolicy {
                wire_id: sig_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            },
        )?;

        if !guard.policy.allows_sig(suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: sig_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }

        guard.backend.verify(suite, raw_pk, message, raw_sig)?;
        Ok(suite)
    }

    /// @notice Seals `plaintext` inside a Hybrid Post-Quantum AEAD Envelope (`KEM + HKDF-SHA384 + AEAD`).
    /// @dev Binds `EnvelopeHeader || kem_ciphertext || aad` into AEAD associated data to prevent header downgrade attacks.
    /// @param tagged_recipient_pk Recipient KEM public key prefixed with `WireHeader`.
    /// @param aad Caller-supplied associated data authenticated in cleartext.
    /// @param plaintext Secret application payload to encrypt.
    /// @return Complete serialized envelope `EnvelopeHeader || kem_ct || aead_ct_and_tag`, or `Err(PolicyError)`.
    pub fn seal_envelope(
        &self,
        tagged_recipient_pk: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let (pk_header, raw_pk) = WireHeader::decode(tagged_recipient_pk)?;
        let kem_suite = KemSuite::from_wire_id(pk_header.suite_id).ok_or(
            PolicyError::SuiteDisallowedByPolicy {
                wire_id: pk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            },
        )?;
        if !guard.policy.allows_kem(kem_suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: pk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }

        let aead_suite = guard.policy.as_policy().aead.active_cipher;
        let nonce = generate_nonce()?;
        let env_header = EnvelopeHeader {
            kem_suite,
            aead_suite,
            nonce,
        };
        let env_header_bytes = env_header.encode();

        let mut kem_ct = vec![0u8; kem_suite.ciphertext_len()];
        let mut ss = SharedSecret::zeroed();
        guard
            .backend
            .encapsulate_into(kem_suite, raw_pk, &mut kem_ct, &mut ss)?;

        let mut aead_key = SecretBytes::<32>::zeroed();
        derive_aead_key(&ss, Some(&nonce), ENVELOPE_HKDF_INFO, &mut aead_key)?;

        let mut bound_aad = Vec::with_capacity(EnvelopeHeader::LEN + kem_ct.len() + aad.len());
        bound_aad.extend_from_slice(&env_header_bytes);
        bound_aad.extend_from_slice(&kem_ct);
        bound_aad.extend_from_slice(aad);

        let aead_ct = guard
            .backend
            .seal(aead_suite, &aead_key, &nonce, &bound_aad, plaintext)?;

        let mut out = Vec::with_capacity(EnvelopeHeader::LEN + kem_ct.len() + aead_ct.len());
        out.extend_from_slice(&env_header_bytes);
        out.extend_from_slice(&kem_ct);
        out.extend_from_slice(&aead_ct);
        Ok(out)
    }

    /// @notice Opens and authenticates a Hybrid Post-Quantum AEAD Envelope into a zeroizing `SecretVec`.
    /// @dev Enforces both `allows_kem` and `allows_aead` policy predicates before decapsulation and AEAD opening.
    /// @param tagged_recipient_sk Recipient KEM secret key prefixed with `WireHeader`.
    /// @param aad Caller-supplied associated data expected to match sealing context.
    /// @param envelope Serialized envelope produced by `seal_envelope`.
    /// @return Zeroizing `SecretVec` holding verified plaintext, or `Err(PolicyError)`.
    pub fn open_envelope(
        &self,
        tagged_recipient_sk: &[u8],
        aad: &[u8],
        envelope: &[u8],
    ) -> Result<SecretVec, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let (env_header, rest) = EnvelopeHeader::decode(envelope)?;
        let (sk_header, raw_sk) = WireHeader::decode(tagged_recipient_sk)?;

        if sk_header.suite_id != env_header.kem_suite.wire_id() {
            return Err(PolicyError::Crypto(CryptoError::InvalidKey));
        }
        if !guard.policy.allows_kem(env_header.kem_suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: env_header.kem_suite.wire_id(),
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }
        if !guard.policy.allows_aead(env_header.aead_suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: env_header.aead_suite.wire_id(),
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }

        let kem_ct_len = env_header.kem_suite.ciphertext_len();
        if rest.len() < kem_ct_len + AeadSuite::TAG_LEN {
            return Err(PolicyError::Crypto(CryptoError::DecapsulationFailed));
        }
        let (kem_ct, aead_ct) = rest.split_at(kem_ct_len);

        let mut ss = SharedSecret::zeroed();
        guard
            .backend
            .decapsulate_into(env_header.kem_suite, raw_sk, kem_ct, &mut ss)?;

        let mut aead_key = SecretBytes::<32>::zeroed();
        derive_aead_key(
            &ss,
            Some(&env_header.nonce),
            ENVELOPE_HKDF_INFO,
            &mut aead_key,
        )?;

        let env_header_bytes = &envelope[..EnvelopeHeader::LEN];
        let mut bound_aad = Vec::with_capacity(EnvelopeHeader::LEN + kem_ct.len() + aad.len());
        bound_aad.extend_from_slice(env_header_bytes);
        bound_aad.extend_from_slice(kem_ct);
        bound_aad.extend_from_slice(aad);

        let pt = guard.backend.open(
            env_header.aead_suite,
            &aead_key,
            &env_header.nonce,
            &bound_aad,
            aead_ct,
        )?;
        Ok(pt)
    }

    /// @notice Inspects a serialized CrypShift envelope (Version 1 or Version 2) without decrypting or accessing secret keys.
    /// @dev Useful for migration scanners, lazy re-encryption hooks, and audit telemetry.
    /// @param envelope Serialized envelope bytes.
    /// @return `Ok(EnvelopeMetadata)` containing version, suites, optional `KeyId`, and nonce.
    pub fn inspect_envelope(envelope: &[u8]) -> Result<EnvelopeMetadata, PolicyError> {
        inspect_envelope(envelope)
    }

    /// @notice Evaluates whether `envelope` should be migrated under the currently active policy and optional `KemKeySet`.
    /// @dev Returns `true` if any of the following hold:
    ///      1. The envelope uses legacy Version 1 framing (no embedded `KeyId`),
    ///      2. Its KEM suite differs from `policy.kem.active_suite`,
    ///      3. Its AEAD cipher differs from `policy.aead.active_cipher`, or
    ///      4. `keyset` is provided and the envelope's `KeyId` differs from `keyset.primary_key_id()`.
    /// @param envelope Serialized Version 1 or Version 2 envelope bytes.
    /// @param keyset Optional `KemKeySet` whose primary key ID is checked against the envelope's `KeyId`.
    /// @return `Ok(true)` if the envelope needs re-sealing, `Ok(false)` if already current.
    pub fn needs_migration(
        &self,
        envelope: &[u8],
        keyset: Option<&KemKeySet>,
    ) -> Result<bool, PolicyError> {
        let meta = inspect_envelope(envelope)?;
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let policy = guard.policy.as_policy();

        if meta.version < WireHeader::VERSION_V2 {
            return Ok(true);
        }
        if meta.kem_suite != policy.kem.active_suite {
            return Ok(true);
        }
        if meta.aead_suite != policy.aead.active_cipher {
            return Ok(true);
        }
        if let Some(ks) = keyset {
            let primary = ks.primary_key_id().ok_or(PolicyError::NoPrimaryKey)?;
            if meta.key_id != Some(primary) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// @notice Seals `plaintext` inside a Version 2 Hybrid Post-Quantum AEAD Envelope carrying an authenticated `KeyId`.
    /// @dev Binds `EnvelopeHeaderV2 || kem_ciphertext || aad` into AEAD associated data to prevent suite or key-ID tampering.
    /// @param key_id Recipient 64-bit `KeyId` embedded in `EnvelopeHeaderV2`.
    /// @param tagged_recipient_pk Recipient KEM public key prefixed with `WireHeader`.
    /// @param aad Caller-supplied associated data authenticated in cleartext.
    /// @param plaintext Secret application payload to encrypt.
    /// @return Complete serialized Version 2 envelope `EnvelopeHeaderV2 || kem_ct || aead_ct_and_tag`.
    pub fn seal_envelope_v2(
        &self,
        key_id: KeyId,
        tagged_recipient_pk: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        let guard = self
            .state
            .read()
            .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
        let (pk_header, raw_pk) = WireHeader::decode(tagged_recipient_pk)?;
        let kem_suite = KemSuite::from_wire_id(pk_header.suite_id).ok_or(
            PolicyError::SuiteDisallowedByPolicy {
                wire_id: pk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            },
        )?;
        if !guard.policy.allows_kem(kem_suite) {
            return Err(PolicyError::SuiteDisallowedByPolicy {
                wire_id: pk_header.suite_id,
                policy_id: guard.policy.as_policy().policy_id.clone(),
            });
        }

        let aead_suite = guard.policy.as_policy().aead.active_cipher;
        let nonce = generate_nonce()?;
        let env_header = EnvelopeHeaderV2 {
            kem_suite,
            aead_suite,
            key_id,
            nonce,
        };
        let env_header_bytes = env_header.encode();

        let mut kem_ct = vec![0u8; kem_suite.ciphertext_len()];
        let mut ss = SharedSecret::zeroed();
        guard
            .backend
            .encapsulate_into(kem_suite, raw_pk, &mut kem_ct, &mut ss)?;

        let mut aead_key = SecretBytes::<32>::zeroed();
        derive_aead_key(&ss, Some(&nonce), ENVELOPE_HKDF_INFO, &mut aead_key)?;

        let mut bound_aad = Vec::with_capacity(EnvelopeHeaderV2::LEN + kem_ct.len() + aad.len());
        bound_aad.extend_from_slice(&env_header_bytes);
        bound_aad.extend_from_slice(&kem_ct);
        bound_aad.extend_from_slice(aad);

        let aead_ct = guard
            .backend
            .seal(aead_suite, &aead_key, &nonce, &bound_aad, plaintext)?;
        let policy_id = guard.policy.as_policy().policy_id.clone();
        drop(guard);

        let mut out = Vec::with_capacity(EnvelopeHeaderV2::LEN + kem_ct.len() + aead_ct.len());
        out.extend_from_slice(&env_header_bytes);
        out.extend_from_slice(&kem_ct);
        out.extend_from_slice(&aead_ct);
        self.emit_event(CryptoEvent::new(
            CryptoOperation::SealEnvelope,
            kem_suite.as_str(),
            Some(WireHeader::VERSION_V2),
            Some(key_id),
            policy_id,
            kem_suite.nist_level() == 0,
            CryptoOutcome::Success,
        ));
        Ok(out)
    }

    /// @notice Seals `plaintext` into a Version 2 envelope using the active `Primary` key in `keyset`.
    /// @param keyset `KemKeySet` holding the active `Primary` keypair.
    /// @param aad Caller-supplied associated data authenticated in cleartext.
    /// @param plaintext Secret application payload to encrypt.
    /// @return Serialized Version 2 envelope tagged with the primary `KeyId`.
    pub fn seal_envelope_with_keyset(
        &self,
        keyset: &KemKeySet,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        let (primary_id, tagged_pk) = keyset.primary_public_key()?;
        self.seal_envelope_v2(primary_id, tagged_pk, aad, plaintext)
    }

    /// @notice Opens a Version 1 or Version 2 CrypShift envelope by automatically resolving the recipient key from `keyset`.
    /// @dev For Version 2 envelopes, performs O(1) lookup by embedded `KeyId` and rejects revoked keys with `PolicyError::KeyRevoked`.
    ///      For legacy Version 1 envelopes (no `KeyId`), attempts non-revoked keys in `keyset` matching the envelope's `KemSuite`.
    ///      Active policy allow-lists are strictly enforced before decapsulation.
    /// @param keyset `KemKeySet` containing `Primary` and `DecryptOnly` keys.
    /// @param aad Caller-supplied associated data expected to match sealing context.
    /// @param envelope Serialized Version 1 or Version 2 envelope bytes.
    /// @return Zeroizing `SecretVec` holding verified plaintext, or `Err(PolicyError)`.
    pub fn open_envelope_with_keyset(
        &self,
        keyset: &KemKeySet,
        aad: &[u8],
        envelope: &[u8],
    ) -> Result<SecretVec, PolicyError> {
        let meta = inspect_envelope(envelope)?;
        match meta.version {
            WireHeader::VERSION_V2 => {
                let (env_header, rest) = EnvelopeHeaderV2::decode(envelope)?;
                let tagged_sk = keyset.secret_key_for_decryption(env_header.key_id)?;
                let (sk_header, raw_sk) = WireHeader::decode(tagged_sk)?;

                let guard = self
                    .state
                    .read()
                    .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;

                if sk_header.suite_id != env_header.kem_suite.wire_id() {
                    return Err(PolicyError::Crypto(CryptoError::InvalidKey));
                }
                if !guard.policy.allows_kem(env_header.kem_suite) {
                    return Err(PolicyError::SuiteDisallowedByPolicy {
                        wire_id: env_header.kem_suite.wire_id(),
                        policy_id: guard.policy.as_policy().policy_id.clone(),
                    });
                }
                if !guard.policy.allows_aead(env_header.aead_suite) {
                    return Err(PolicyError::SuiteDisallowedByPolicy {
                        wire_id: env_header.aead_suite.wire_id(),
                        policy_id: guard.policy.as_policy().policy_id.clone(),
                    });
                }

                let kem_ct_len = env_header.kem_suite.ciphertext_len();
                if rest.len() < kem_ct_len + AeadSuite::TAG_LEN {
                    return Err(PolicyError::Crypto(CryptoError::DecapsulationFailed));
                }
                let (kem_ct, aead_ct) = rest.split_at(kem_ct_len);

                let mut ss = SharedSecret::zeroed();
                guard
                    .backend
                    .decapsulate_into(env_header.kem_suite, raw_sk, kem_ct, &mut ss)?;

                let mut aead_key = SecretBytes::<32>::zeroed();
                derive_aead_key(
                    &ss,
                    Some(&env_header.nonce),
                    ENVELOPE_HKDF_INFO,
                    &mut aead_key,
                )?;

                let env_header_bytes = &envelope[..EnvelopeHeaderV2::LEN];
                let mut bound_aad =
                    Vec::with_capacity(EnvelopeHeaderV2::LEN + kem_ct.len() + aad.len());
                bound_aad.extend_from_slice(env_header_bytes);
                bound_aad.extend_from_slice(kem_ct);
                bound_aad.extend_from_slice(aad);

                let pt = guard.backend.open(
                    env_header.aead_suite,
                    &aead_key,
                    &env_header.nonce,
                    &bound_aad,
                    aead_ct,
                )?;
                let policy_id = guard.policy.as_policy().policy_id.clone();
                drop(guard);
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::OpenEnvelope,
                    env_header.kem_suite.as_str(),
                    Some(WireHeader::VERSION_V2),
                    Some(env_header.key_id),
                    policy_id,
                    env_header.kem_suite.nist_level() == 0,
                    CryptoOutcome::Success,
                ));
                Ok(pt)
            }
            WireHeader::VERSION_V1 => {
                let candidates = keyset.candidate_secret_keys_for_v1(meta.kem_suite);
                if candidates.is_empty() {
                    return Err(PolicyError::Crypto(CryptoError::InvalidKey));
                }
                let mut last_err = PolicyError::Crypto(CryptoError::DecapsulationFailed);
                for tagged_sk in candidates {
                    match self.open_envelope(tagged_sk, aad, envelope) {
                        Ok(pt) => return Ok(pt),
                        Err(e @ PolicyError::SuiteDisallowedByPolicy { .. }) => return Err(e),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
            _ => Err(PolicyError::InvalidWireHeader),
        }
    }

    /// @notice Migrates an existing Version 1 or Version 2 envelope to the active policy suite and `keyset`'s `Primary` key.
    /// @dev Idempotent: if `needs_migration(envelope, Some(keyset))` is `false`, returns `(envelope.to_vec(), false)`
    ///      without performing unnecessary cryptographic work. Otherwise opens into a zeroizing `SecretVec` and re-seals
    ///      as a Version 2 envelope under the primary key, returning `(new_envelope, true)`.
    /// @param keyset `KemKeySet` containing the legacy decryption key and the active `Primary` target key.
    /// @param aad Caller-supplied associated data bound to both source and migrated envelopes.
    /// @param envelope Source serialized envelope bytes.
    /// @return Tuple `(resulting_envelope, was_migrated)` or `Err(PolicyError)`.
    pub fn re_seal_envelope(
        &self,
        keyset: &KemKeySet,
        aad: &[u8],
        envelope: &[u8],
    ) -> Result<(Vec<u8>, bool), PolicyError> {
        if !self.needs_migration(envelope, Some(keyset))? {
            return Ok((envelope.to_vec(), false));
        }
        let plaintext = self.open_envelope_with_keyset(keyset, aad, envelope)?;
        let migrated = self.seal_envelope_with_keyset(keyset, aad, plaintext.as_slice())?;
        let new_meta = inspect_envelope(&migrated)?;
        let policy_id = self.active_policy()?.policy_id;
        self.emit_event(CryptoEvent::new(
            CryptoOperation::ReSealEnvelope,
            new_meta.kem_suite.as_str(),
            Some(new_meta.version),
            new_meta.key_id,
            policy_id,
            new_meta.kem_suite.nist_level() == 0,
            CryptoOutcome::Success,
        ));
        Ok((migrated, true))
    }

    /// @notice Unwraps a legacy RSA-OAEP (2048..8192-bit) ciphertext inside zeroizing memory and immediately
    ///         re-seals the recovered secret as a Version 2 `KeyId`-tagged Hybrid PQC envelope under `target_keyset`.
    /// @dev Strictly gated behind `policy.kem.allow_legacy_rsa_oaep_unwrap = true`. Decrypted plaintext never
    ///      leaves `SecretVec` before being sealed under the active post-quantum KEM + AEAD policy.
    /// @param algorithm RSA-OAEP hash variant (`RsaOaepSha256` or `RsaOaepSha1`).
    /// @param legacy_pkcs8_der_sk ASN.1 DER PKCS#8 RSA private key bytes.
    /// @param oaep_label Optional RSA-OAEP label bytes (`None` in standard deployments).
    /// @param legacy_ciphertext Legacy RSA-OAEP ciphertext bytes.
    /// @param target_keyset Target `KemKeySet` holding the active `Primary` PQC key.
    /// @param target_aad Caller-supplied associated data bound to the new Version 2 PQC envelope.
    /// @return Newly sealed Version 2 Hybrid PQC envelope bytes, or `Err(PolicyError)`.
    pub fn re_seal_from_legacy_rsa_oaep(
        &self,
        algorithm: LegacyRsaOaepAlgorithm,
        legacy_pkcs8_der_sk: &[u8],
        oaep_label: Option<&[u8]>,
        legacy_ciphertext: &[u8],
        target_keyset: &KemKeySet,
        target_aad: &[u8],
    ) -> Result<Vec<u8>, PolicyError> {
        let policy_id = {
            let guard = self
                .state
                .read()
                .map_err(|_| PolicyError::Crypto(CryptoError::BackendFailure))?;
            let p = guard.policy.as_policy();
            let pid = p.policy_id.clone();
            if !p.kem.allow_legacy_rsa_oaep_unwrap {
                drop(guard);
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::MigrateLegacyRsaOaep,
                    algorithm.as_str(),
                    None,
                    target_keyset.primary_key_id(),
                    pid.clone(),
                    true,
                    CryptoOutcome::Rejected,
                ));
                return Err(PolicyError::SuiteDisallowedByPolicy {
                    wire_id: 0x00,
                    policy_id: pid,
                });
            }
            pid
        };

        let plaintext = match decrypt_legacy_rsa_oaep(
            algorithm,
            legacy_pkcs8_der_sk,
            oaep_label,
            legacy_ciphertext,
        ) {
            Ok(pt) => pt,
            Err(e) => {
                self.emit_event(CryptoEvent::new(
                    CryptoOperation::MigrateLegacyRsaOaep,
                    algorithm.as_str(),
                    None,
                    target_keyset.primary_key_id(),
                    policy_id,
                    true,
                    CryptoOutcome::Rejected,
                ));
                return Err(PolicyError::Crypto(e));
            }
        };

        let migrated =
            self.seal_envelope_with_keyset(target_keyset, target_aad, plaintext.as_slice())?;
        let meta = inspect_envelope(&migrated)?;
        self.emit_event(CryptoEvent::new(
            CryptoOperation::MigrateLegacyRsaOaep,
            meta.kem_suite.as_str(),
            Some(meta.version),
            meta.key_id,
            policy_id,
            false,
            CryptoOutcome::Success,
        ));
        Ok(migrated)
    }

    /// @notice Issues a URL-safe 3-part post-quantum compact token (`CS-PQC+JWT`) signed by `keyset`'s active `Primary` key.
    pub fn issue_token_with_keyset(
        &self,
        keyset: & crate::signing_keyset::SigningKeySet,
        payload: &[u8],
    ) -> Result<String, PolicyError> {
        crate::token::sign_compact_token_with_keyset(self, keyset, payload)
    }

    /// @notice Verifies a 3-part compact token against a `PublicTrustBundle` under the active policy,
    ///         enforcing revocation tombstones and post-verification claim constraints (`options`).
    pub fn verify_token_with_trust_bundle(
        &self,
        trust_bundle: &crate::signing_keyset::PublicTrustBundle,
        token: &str,
        options: &crate::token::TokenValidationOptions<'_>,
    ) -> Result<crate::token::VerifiedToken, PolicyError> {
        crate::token::verify_compact_token_with_trust_bundle(self, trust_bundle, token, options)
    }
}

/// @notice Generates a fresh cryptographically random 96-bit (12-byte) AEAD nonce.
/// @dev Draws directly from the OS/platform CSPRNG via `getrandom` on both native and WASM targets.
/// @return 12-byte random nonce array, or `Err(CryptoError::EntropyFailure)`.
fn generate_nonce() -> Result<[u8; AeadSuite::NONCE_LEN], CryptoError> {
    let mut nonce = [0u8; AeadSuite::NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| CryptoError::EntropyFailure)?;
    Ok(nonce)
}
