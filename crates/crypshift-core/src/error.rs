//! @title CrypShift Cryptographic Error Definitions
//! @author CrypShift Contributors
//! @notice Defines typed, non-panicking domain errors for all CrypShift core ports and adapters.
//! @dev Error variants intentionally coalesce failure modes to prevent padding, timing, or decapsulation side-channel oracles.
//! @custom:security Oracle-resistant error taxonomy for IND-CCA2 and EUF-CMA primitives.

use thiserror::Error;

/// @title CryptoError
/// @notice Unified error enumeration across all CrypShift core ports and backend adapters.
/// @dev Avoids exposing fine-grained internal secret validation states across trust boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// @notice Provided buffer does not match the exact byte length required by the suite or primitive.
    #[error("invalid buffer length for {context}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// @notice Static identifier of the buffer or parameter being validated.
        context: &'static str,
        /// @notice Expected exact length in bytes.
        expected: usize,
        /// @notice Actual received length in bytes.
        actual: usize,
    },

    /// @notice Public key, secret key, or seed failed structural, modulus, or curve-order validation.
    #[error("invalid or rejected cryptographic key material")]
    InvalidKey,

    /// @notice Ciphertext failed KEM decapsulation or AEAD authentication tag verification.
    #[error("decapsulation or authenticated decryption failed")]
    DecapsulationFailed,

    /// @notice Digital signature verification failed in at least one component scheme.
    #[error("signature verification failed")]
    VerificationFailed,

    /// @notice Operating system or platform CSPRNG failed to supply cryptographic entropy.
    #[error("cryptographic random number generator failure")]
    EntropyFailure,

    /// @notice Requested cryptographic backend or algorithm suite is not compiled into this build.
    #[error("backend or suite unavailable: {0}")]
    BackendUnavailable(&'static str),

    /// @notice Underlying cryptographic provider failed during internal execution.
    #[error("cryptographic backend execution failure")]
    BackendFailure,
}
