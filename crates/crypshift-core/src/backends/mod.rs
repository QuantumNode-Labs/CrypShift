//! @title CrypShift Outbound Cryptographic Backend Registry
//! @author CrypShift Contributors
//! @notice Provides compile-time feature-gated backend adapters and runtime backend resolution.
//! @dev Supports simultaneous compilation of `aws-lc-rs` and `RustCrypto` for differential verification and WASM portability.

#[cfg(feature = "backend-aws-lc")]
pub mod awslc;
#[cfg(feature = "backend-rustcrypto")]
pub mod rustcrypto;

use crate::error::CryptoError;
use crate::ports::CryptoBackend;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// @title BackendKind
/// @notice Declarative selector choosing which outbound cryptographic provider executes domain ports.
/// @dev Deserializable from YAML/JSON policies (`"auto"`, `"aws-lc"`, `"rustcrypto"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BackendKind {
    /// @notice Automatically selects `aws-lc-rs` on native targets when compiled, falling back to pure-Rust `RustCrypto`.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    /// @notice Native C/Assembly AWS-LC backend aligned with NIST FIPS 203/204 validation paths.
    #[serde(rename = "aws-lc")]
    AwsLc,
    /// @notice 100% Pure-Rust audited RustCrypto backend supporting `wasm32-unknown-unknown`.
    #[serde(rename = "rustcrypto")]
    RustCrypto,
}

/// @notice Resolves and instantiates a thread-safe hexagonal `CryptoBackend` for `kind`.
/// @dev Returns `CryptoError::BackendUnavailable` if the requested provider feature flag was disabled at build time.
/// @param kind Desired `BackendKind` policy setting.
/// @return `Ok(Arc<dyn CryptoBackend>)` ready for concurrent execution, or `Err(CryptoError::BackendUnavailable)`.
pub fn resolve_backend(kind: BackendKind) -> Result<Arc<dyn CryptoBackend>, CryptoError> {
    match kind {
        BackendKind::Auto => {
            #[cfg(feature = "backend-aws-lc")]
            {
                Ok(Arc::new(awslc::AwsLcBackend::new()))
            }
            #[cfg(all(not(feature = "backend-aws-lc"), feature = "backend-rustcrypto"))]
            {
                Ok(Arc::new(rustcrypto::RustCryptoBackend::new()))
            }
            #[cfg(all(not(feature = "backend-aws-lc"), not(feature = "backend-rustcrypto")))]
            {
                Err(CryptoError::BackendUnavailable(
                    "no default cryptographic backend feature enabled",
                ))
            }
        }
        BackendKind::AwsLc => {
            #[cfg(feature = "backend-aws-lc")]
            {
                Ok(Arc::new(awslc::AwsLcBackend::new()))
            }
            #[cfg(not(feature = "backend-aws-lc"))]
            {
                Err(CryptoError::BackendUnavailable("backend-aws-lc"))
            }
        }
        BackendKind::RustCrypto => {
            #[cfg(feature = "backend-rustcrypto")]
            {
                Ok(Arc::new(rustcrypto::RustCryptoBackend::new()))
            }
            #[cfg(not(feature = "backend-rustcrypto"))]
            {
                Err(CryptoError::BackendUnavailable("backend-rustcrypto"))
            }
        }
    }
}
