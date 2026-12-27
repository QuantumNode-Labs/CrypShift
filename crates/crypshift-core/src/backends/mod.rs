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

impl BackendKind {
    /// @notice Resolves `BackendKind::Auto` to the concrete provider compiled into this binary
    ///         (`AwsLc` when `backend-aws-lc` is enabled, falling back to `RustCrypto` on pure-Rust builds),
    ///         and verifies Shift-Left that an explicitly requested provider feature is enabled.
    /// @return Concrete `Ok(BackendKind::AwsLc)` or `Ok(BackendKind::RustCrypto)`, or
    ///         `Err(CryptoError::BackendUnavailable)` when the requested backend was excluded at build time.
    pub const fn resolve_effective(self) -> Result<Self, CryptoError> {
        match self {
            Self::Auto => {
                #[cfg(feature = "backend-aws-lc")]
                {
                    Ok(Self::AwsLc)
                }
                #[cfg(all(not(feature = "backend-aws-lc"), feature = "backend-rustcrypto"))]
                {
                    Ok(Self::RustCrypto)
                }
                #[cfg(all(not(feature = "backend-aws-lc"), not(feature = "backend-rustcrypto")))]
                {
                    Err(CryptoError::BackendUnavailable(
                        "no default cryptographic backend feature enabled",
                    ))
                }
            }
            Self::AwsLc => {
                #[cfg(feature = "backend-aws-lc")]
                {
                    Ok(Self::AwsLc)
                }
                #[cfg(not(feature = "backend-aws-lc"))]
                {
                    Err(CryptoError::BackendUnavailable("backend-aws-lc"))
                }
            }
            Self::RustCrypto => {
                #[cfg(feature = "backend-rustcrypto")]
                {
                    Ok(Self::RustCrypto)
                }
                #[cfg(not(feature = "backend-rustcrypto"))]
                {
                    Err(CryptoError::BackendUnavailable("backend-rustcrypto"))
                }
            }
        }
    }

    /// @notice Validates that `self` is supported by the compiled feature set and normalizes
    ///         `BackendKind::Auto` to the sole compiled backend on single-backend (e.g. pure-Rust / WASM) builds.
    /// @dev Preserves `BackendKind::Auto` when both `backend-aws-lc` and `backend-rustcrypto` are compiled so
    ///      `SignedPolicyBundle` distributions signed on native control planes remain portable to pure-Rust/WASM fleet nodes.
    /// @return Normalized `BackendKind` guaranteed to succeed in `resolve_backend`, or `Err(CryptoError::BackendUnavailable)`.
    pub const fn normalize_for_compiled_targets(self) -> Result<Self, CryptoError> {
        let effective = match self.resolve_effective() {
            Ok(kind) => kind,
            Err(err) => return Err(err),
        };
        match self {
            Self::Auto => {
                #[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
                {
                    let _ = effective;
                    Ok(Self::Auto)
                }
                #[cfg(not(all(feature = "backend-aws-lc", feature = "backend-rustcrypto")))]
                {
                    Ok(effective)
                }
            }
            explicit => Ok(explicit),
        }
    }
}

/// @notice Resolves and instantiates a thread-safe hexagonal `CryptoBackend` for `kind`.
/// @dev Returns `CryptoError::BackendUnavailable` if the requested provider feature flag was disabled at build time.
/// @param kind Desired `BackendKind` policy setting.
/// @return `Ok(Arc<dyn CryptoBackend>)` ready for concurrent execution, or `Err(CryptoError::BackendUnavailable)`.
pub fn resolve_backend(kind: BackendKind) -> Result<Arc<dyn CryptoBackend>, CryptoError> {
    match kind.resolve_effective()? {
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
        BackendKind::Auto => Err(CryptoError::BackendUnavailable(
            "no default cryptographic backend feature enabled",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_kind_effective_resolution_and_idempotence() {
        let effective_auto = BackendKind::Auto
            .resolve_effective()
            .expect("at least one backend compiled");
        assert_ne!(effective_auto, BackendKind::Auto);
        assert_eq!(
            effective_auto.resolve_effective().expect("idempotent"),
            effective_auto
        );

        #[cfg(feature = "backend-aws-lc")]
        {
            assert_eq!(effective_auto, BackendKind::AwsLc);
            assert_eq!(
                BackendKind::AwsLc.resolve_effective().expect("aws-lc"),
                BackendKind::AwsLc
            );
            assert_eq!(
                resolve_backend(BackendKind::Auto)
                    .expect("resolve auto")
                    .backend_name(),
                "aws-lc-rs"
            );
        }

        #[cfg(all(not(feature = "backend-aws-lc"), feature = "backend-rustcrypto"))]
        {
            assert_eq!(effective_auto, BackendKind::RustCrypto);
            assert_eq!(
                BackendKind::Auto
                    .normalize_for_compiled_targets()
                    .expect("normalize pure-rust"),
                BackendKind::RustCrypto
            );
            assert!(matches!(
                BackendKind::AwsLc.resolve_effective(),
                Err(CryptoError::BackendUnavailable("backend-aws-lc"))
            ));
            assert!(matches!(
                BackendKind::AwsLc.normalize_for_compiled_targets(),
                Err(CryptoError::BackendUnavailable("backend-aws-lc"))
            ));
            assert_eq!(
                resolve_backend(BackendKind::Auto)
                    .expect("resolve auto pure-rust")
                    .backend_name(),
                "rustcrypto"
            );
        }

        #[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
        {
            assert_eq!(
                BackendKind::Auto
                    .normalize_for_compiled_targets()
                    .expect("dual-backend preserves Auto for fleet bundles"),
                BackendKind::Auto
            );
        }
    }
}
