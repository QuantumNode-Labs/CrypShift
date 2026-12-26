//! @title CrypShift Declarative Policy Error Definitions
//! @author CrypShift Contributors
//! @notice Defines typed errors for Shift-Left policy parsing, security invariant validation, and wire-header enforcement.
//! @dev Distinguishes syntax/schema failures from security policy violations to support precise CI/CD and runtime auditing.

use crypshift_core::CryptoError;
use thiserror::Error;

/// @title PolicyError
/// @notice Enumeration of errors returned during declarative policy validation and policy-governed execution.
/// @dev Wraps underlying `serde_json`, `serde_saphyr`, `std::io`, and `crypshift_core::CryptoError` causes.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// @notice JSON policy document failed syntax or structural deserialization.
    #[error("invalid JSON policy: {0}")]
    JsonParse(#[from] serde_json::Error),

    /// @notice YAML policy document failed syntax or structural deserialization.
    #[error("invalid YAML policy: {0}")]
    YamlParse(#[from] serde_saphyr::Error),

    /// @notice Filesystem read failed while loading a policy document from disk.
    #[error("failed to read policy file: {0}")]
    Io(#[from] std::io::Error),

    /// @notice Policy specifies an unsupported schema version string.
    #[error("unsupported policy schema version '{0}', expected '1.0'")]
    UnsupportedSchemaVersion(String),

    /// @notice Policy specifies an empty or whitespace-only `policy_id`.
    #[error("policy_id must not be empty")]
    EmptyPolicyId,

    /// @notice Policy specifies an unrecognized NIST security category floor.
    #[error("invalid minimum_nist_level {0}; valid values are 0, 1, 2, 3, or 5")]
    InvalidNistLevel(u8),

    /// @notice Shift-Left check caught a classical-only suite while `require_hybrid` is enabled.
    #[error("Shift-Left policy violation: suite '{suite}' is classical-only while require_hybrid=true")]
    HybridRequiredViolation {
        /// @notice Identifier of the rejected classical-only suite.
        suite: &'static str,
    },

    /// @notice Shift-Left check caught a suite whose quantum security category is below `minimum_nist_level`.
    #[error(
        "Shift-Left policy violation: suite '{suite}' provides NIST level {actual}, below minimum_nist_level {required}"
    )]
    InsufficientNistLevel {
        /// @notice Identifier of the under-strength suite.
        suite: &'static str,
        /// @notice NIST quantum security category offered by `suite`.
        actual: u8,
        /// @notice Minimum NIST category required by the policy.
        required: u8,
    },

    /// @notice Shift-Left check found that `active_suite` or `active_cipher` is missing from its `allowed_*` rollover list.
    #[error("Shift-Left policy violation: active {primitive} suite '{suite}' must be present in allowed list")]
    ActiveSuiteNotAllowed {
        /// @notice Primitive family (`"kem"`, `"signature"`, or `"aead"`).
        primitive: &'static str,
        /// @notice Active suite missing from the allowed list.
        suite: &'static str,
    },

    /// @notice Wire payload lacks the `"CS"` magic prefix, uses an unknown protocol version, or is truncated.
    #[error("invalid or unsupported CrypShift wire header")]
    InvalidWireHeader,

    /// @notice Incoming wire payload specifies a suite wire ID disallowed by the currently active policy.
    #[error("suite wire_id 0x{wire_id:02x} is forbidden by active policy '{policy_id}'")]
    SuiteDisallowedByPolicy {
        /// @notice Rejected 1-byte suite wire identifier.
        wire_id: u8,
        /// @notice Identifier of the policy rejecting the payload.
        policy_id: String,
    },

    /// @notice Signed policy bundle sequence number is not strictly greater than the previously applied sequence.
    #[error("anti-rollback violation: bundle sequence {incoming} <= active sequence {current}")]
    AntiRollbackViolation {
        /// @notice Incoming bundle monotonic sequence number.
        incoming: u64,
        /// @notice Currently applied bundle monotonic sequence number.
        current: u64,
    },

    /// @notice Signed policy bundle has passed its expiration timestamp.
    #[error("signed policy bundle expired at unix timestamp {expires_at} (now={now})")]
    BundleExpired {
        /// @notice Bundle expiration timestamp (Unix seconds).
        expires_at: u64,
        /// @notice Verification timestamp (Unix seconds).
        now: u64,
    },

    /// @notice Signed policy bundle is not yet valid at the verification timestamp.
    #[error("signed policy bundle not valid before unix timestamp {issued_at} (now={now})")]
    BundleNotYetValid {
        /// @notice Bundle issuance timestamp (Unix seconds).
        issued_at: u64,
        /// @notice Verification timestamp (Unix seconds).
        now: u64,
    },

    /// @notice Requested key identifier is not present in the active `KemKeySet`.
    #[error("key id '{key_id}' not found in keyset")]
    KeyNotFound {
        /// @notice Lowercase hexadecimal representation of the missing `KeyId`.
        key_id: String,
    },

    /// @notice Requested key identifier has been revoked and cannot be used for cryptographic operations.
    #[error("key id '{key_id}' has been revoked")]
    KeyRevoked {
        /// @notice Lowercase hexadecimal representation of the revoked `KeyId`.
        key_id: String,
    },

    /// @notice Operation requires an active primary key in the `KemKeySet`, but none is configured.
    #[error("keyset has no active primary key")]
    NoPrimaryKey,

    /// @notice Key identifier string failed hex decoding or length validation (must be 16 hex characters).
    #[error("invalid key identifier format; expected 16 hexadecimal characters")]
    InvalidKeyId,

    /// @notice Compact signed token failed temporal (`exp`, `nbf`, `iat`) or identity (`iss`, `aud`) claim checks.
    #[error("compact token claim validation failed: {0}")]
    TokenClaimValidationFailed(String),

    /// @notice Underlying cryptographic primitive returned an error.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
}
