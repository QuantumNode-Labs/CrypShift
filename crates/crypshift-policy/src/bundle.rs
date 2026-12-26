//! @title CrypShift Signed Policy Bundles for Remote Control-Plane Distribution
//! @author CrypShift Contributors
//! @notice Provides hybrid post-quantum signed policy bundles (`SignedPolicyBundle`) with monotonic
//!         anti-rollback sequence numbers and issuance/expiration timestamps.
//! @dev Signs canonical `CrypShift-PolicyBundle-v1 || sequence_le || issued_at_le || expires_at_le || issuer_kid || policy_json`
//!      so no metadata field can be tampered with or replayed across epochs.
//! @custom:security Prevents remote policy downgrade and replay attacks in distributed fleets.

use crate::engine::PolicyEngine;
use crate::error::PolicyError;
use crate::pem::{decode_base64, encode_base64};
use crate::schema::{CryptoPolicy, ValidatedPolicy};
use crate::signing_keyset::SigningKeySet;
use serde::{Deserialize, Serialize};

/// @title SignedPolicyBundle
/// @notice Cryptographically signed policy distribution artifact emitted by a control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyBundle {
    /// @notice Bundle format version (`1`).
    pub bundle_version: u8,
    /// @notice Strictly increasing monotonic sequence number preventing replay/rollback attacks.
    pub sequence: u64,
    /// @notice Unix timestamp (seconds) when the bundle becomes valid.
    pub issued_at_unix: u64,
    /// @notice Unix timestamp (seconds) after which the bundle must be rejected.
    pub expires_at_unix: u64,
    /// @notice Control-plane root signing key identifier.
    pub issuer_kid: String,
    /// @notice Serialized JSON `CryptoPolicy` payload.
    pub policy_json: String,
    /// @notice Base64-encoded `WireHeader`-tagged hybrid signature over canonical bundle transcript.
    pub signature_b64: String,
}

impl SignedPolicyBundle {
    /// @notice Deserializes a `SignedPolicyBundle` from a UTF-8 JSON string (bounded to `1 MiB`).
    pub fn from_json_str(json: &str) -> Result<Self, PolicyError> {
        if json.len() > 1024 * 1024 {
            return Err(PolicyError::InvalidWireHeader);
        }
        Ok(serde_json::from_str(json)?)
    }

    /// @notice Serializes this `SignedPolicyBundle` to a canonical JSON string.
    pub fn to_json_string(&self) -> Result<String, PolicyError> {
        Ok(serde_json::to_string(self)?)
    }

    /// @notice Computes the canonical domain-separated byte transcript covered by the hybrid signature.
    fn canonical_transcript(
        bundle_version: u8,
        sequence: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        issuer_kid: &str,
        policy_json: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + issuer_kid.len() + policy_json.len());
        out.extend_from_slice(b"CrypShift-PolicyBundle-v1");
        out.push(bundle_version);
        out.extend_from_slice(&sequence.to_le_bytes());
        out.extend_from_slice(&issued_at_unix.to_le_bytes());
        out.extend_from_slice(&expires_at_unix.to_le_bytes());
        out.extend_from_slice(&(issuer_kid.len() as u32).to_le_bytes());
        out.extend_from_slice(issuer_kid.as_bytes());
        out.extend_from_slice(&(policy_json.len() as u32).to_le_bytes());
        out.extend_from_slice(policy_json.as_bytes());
        out
    }

    /// @notice Signs a validated `CryptoPolicy` into a `SignedPolicyBundle` using `signing_engine`.
    /// @param signing_engine Control-plane `PolicyEngine` governing the signing keypair.
    /// @param root_sk `WireHeader`-tagged hybrid signing secret key.
    /// @param sequence Monotonic bundle sequence number (`>= 1`).
    /// @param issued_at_unix Issuance Unix timestamp in seconds.
    /// @param expires_at_unix Expiration Unix timestamp in seconds (`>= issued_at_unix`).
    /// @param issuer_kid Identifier of the control-plane signing key.
    /// @param policy Shift-Left validated `ValidatedPolicy` to distribute.
    /// @return `Ok(SignedPolicyBundle)` or `Err(PolicyError)`.
    pub fn sign(
        signing_engine: &PolicyEngine,
        root_sk: &[u8],
        sequence: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        issuer_kid: impl Into<String>,
        policy: &ValidatedPolicy,
    ) -> Result<Self, PolicyError> {
        if sequence == 0 || expires_at_unix < issued_at_unix {
            return Err(PolicyError::InvalidWireHeader);
        }
        let issuer_kid = issuer_kid.into();
        let policy_json = serde_json::to_string(policy.as_policy())?;
        let transcript = Self::canonical_transcript(
            1,
            sequence,
            issued_at_unix,
            expires_at_unix,
            &issuer_kid,
            &policy_json,
        );
        let sig = signing_engine.sign(root_sk, &transcript)?;
        Ok(Self {
            bundle_version: 1,
            sequence,
            issued_at_unix,
            expires_at_unix,
            issuer_kid,
            policy_json,
            signature_b64: encode_base64(&sig),
        })
    }

    /// @notice Signs a validated `CryptoPolicy` into a `SignedPolicyBundle` using `signing_keyset`'s active `Primary` key,
    ///         automatically embedding its 16-character hex `KeyId` as `issuer_kid` for zero-downtime root key rotation.
    pub fn sign_with_signing_keyset(
        signing_engine: &PolicyEngine,
        signing_keyset: &SigningKeySet,
        sequence: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        policy: &ValidatedPolicy,
    ) -> Result<Self, PolicyError> {
        let (kid, root_sk) = signing_keyset.primary_secret_key()?;
        Self::sign(
            signing_engine,
            root_sk,
            sequence,
            issued_at_unix,
            expires_at_unix,
            kid.to_hex(),
            policy,
        )
    }

    /// @notice Verifies bundle signature, timestamp window, anti-rollback sequence, and Shift-Left policy rules.
    /// @param engine Receiving `PolicyEngine` verifying the signature under its active signature policy.
    /// @param root_pk Control-plane `WireHeader`-tagged root public verification key.
    /// @param min_required_sequence Minimum strictly greater sequence (`last_sequence`, or `0` for initial).
    /// @param now_unix Current Unix timestamp in seconds.
    /// @return `Ok(ValidatedPolicy)` if authentic, fresh, monotonic, and Shift-Left compliant.
    pub fn verify_and_validate(
        &self,
        engine: &PolicyEngine,
        root_pk: &[u8],
        min_required_sequence: u64,
        now_unix: u64,
    ) -> Result<ValidatedPolicy, PolicyError> {
        if self.bundle_version != 1 {
            return Err(PolicyError::InvalidWireHeader);
        }
        if self.sequence <= min_required_sequence {
            return Err(PolicyError::AntiRollbackViolation {
                incoming: self.sequence,
                current: min_required_sequence,
            });
        }
        if now_unix < self.issued_at_unix {
            return Err(PolicyError::BundleNotYetValid {
                issued_at: self.issued_at_unix,
                now: now_unix,
            });
        }
        if now_unix > self.expires_at_unix {
            return Err(PolicyError::BundleExpired {
                expires_at: self.expires_at_unix,
                now: now_unix,
            });
        }

        let sig_bytes = decode_base64(&self.signature_b64)?;
        let transcript = Self::canonical_transcript(
            self.bundle_version,
            self.sequence,
            self.issued_at_unix,
            self.expires_at_unix,
            &self.issuer_kid,
            &self.policy_json,
        );
        engine.verify(root_pk, &transcript, &sig_bytes)?;

        let raw_policy: CryptoPolicy = serde_json::from_str(&self.policy_json)?;
        raw_policy.validate()
    }
}

