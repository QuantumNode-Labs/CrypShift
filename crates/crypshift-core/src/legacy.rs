//! @title CrypShift Legacy Classical Transition Verification (RSA & ECDSA P-256/P-384)
//! @author CrypShift Contributors
//! @notice Provides strictly verify-only support for legacy RSA-2048+ (PKCS#1 v1.5 / PSS) and NIST ECDSA
//!         (P-256 / P-384) signatures during controlled enterprise migration to Post-Quantum hybrid suites.
//! @dev Backed by `aws-lc-rs` (zero additional dependencies) and intentionally omits legacy signing APIs
//!      to prevent accidental issuance of new quantum-vulnerable signatures.
//! @custom:security Enforces `#![forbid(unsafe_code)]`. Must be gated behind explicit migration policy
//!                  (`signature.allow_legacy_transition_verify = true`) in `crypshift-policy`.

#![forbid(unsafe_code)]

use crate::error::CryptoError;
use crate::secret::SecretVec;
use serde::{Deserialize, Serialize};

/// @title LegacySignatureAlgorithm
/// @notice Classical signature algorithms supported strictly in verify-only transition mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LegacySignatureAlgorithm {
    /// @notice NIST P-256 ECDSA with SHA-256 and ASN.1 DER signature encoding (uncompressed SEC1 public key).
    #[serde(rename = "ecdsa-p256-sha256")]
    EcdsaP256Sha256,
    /// @notice NIST P-384 ECDSA with SHA-384 and ASN.1 DER signature encoding (uncompressed SEC1 public key).
    #[serde(rename = "ecdsa-p384-sha384")]
    EcdsaP384Sha384,
    /// @notice RSA-2048..8192 PKCS#1 v1.5 with SHA-256 (ASN.1 DER RSAPublicKey or SPKI public key).
    #[serde(rename = "rsa-pkcs1-sha256")]
    RsaPkcs1Sha256,
    /// @notice RSA-2048..8192 PSS with SHA-256 (ASN.1 DER RSAPublicKey or SPKI public key).
    #[serde(rename = "rsa-pss-sha256")]
    RsaPssSha256,
}

impl LegacySignatureAlgorithm {
    /// @notice Returns the canonical kebab-case identifier of this legacy algorithm.
    /// @return Static string slice naming the legacy signature algorithm.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            Self::EcdsaP384Sha384 => "ecdsa-p384-sha384",
            Self::RsaPkcs1Sha256 => "rsa-pkcs1-sha256",
            Self::RsaPssSha256 => "rsa-pss-sha256",
        }
    }

    /// @notice Parses a `LegacySignatureAlgorithm` from its canonical kebab-case identifier.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ecdsa-p256-sha256" => Some(Self::EcdsaP256Sha256),
            "ecdsa-p384-sha384" => Some(Self::EcdsaP384Sha384),
            "rsa-pkcs1-sha256" => Some(Self::RsaPkcs1Sha256),
            "rsa-pss-sha256" => Some(Self::RsaPssSha256),
            _ => None,
        }
    }
}

/// @notice Verifies a legacy classical signature (`ECDSA P-256/P-384` or `RSA-2048+ PKCS#1/PSS`) in verify-only transition mode.
/// @dev Requires the `backend-aws-lc` feature (enabled by default on native targets). Returns `CryptoError::BackendUnavailable`
///      when compiled without `backend-aws-lc` (such as pure-Rust WASM targets).
/// @param algorithm Legacy classical signature algorithm variant.
/// @param public_key Public key bytes (uncompressed SEC1 point for ECDSA; ASN.1 DER PKCS#1 or SPKI for RSA).
/// @param message Original signed message bytes.
/// @param signature Signature bytes (ASN.1 DER for ECDSA; raw big-endian signature for RSA).
/// @return `Ok(())` if the legacy signature is valid, or `Err(CryptoError::VerificationFailed)`.
pub fn verify_legacy_signature(
    algorithm: LegacySignatureAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    #[cfg(feature = "backend-aws-lc")]
    {
        use aws_lc_rs::signature as aws_sig;

        let alg: &dyn aws_sig::VerificationAlgorithm = match algorithm {
            LegacySignatureAlgorithm::EcdsaP256Sha256 => &aws_sig::ECDSA_P256_SHA256_ASN1,
            LegacySignatureAlgorithm::EcdsaP384Sha384 => &aws_sig::ECDSA_P384_SHA384_ASN1,
            LegacySignatureAlgorithm::RsaPkcs1Sha256 => &aws_sig::RSA_PKCS1_2048_8192_SHA256,
            LegacySignatureAlgorithm::RsaPssSha256 => &aws_sig::RSA_PSS_2048_8192_SHA256,
        };
        let verifier = aws_sig::UnparsedPublicKey::new(alg, public_key);
        verifier
            .verify(message, signature)
            .map_err(|_| CryptoError::VerificationFailed)
    }
    #[cfg(not(feature = "backend-aws-lc"))]
    {
        let _ = (algorithm, public_key, message, signature);
        Err(CryptoError::BackendUnavailable("backend-aws-lc"))
    }
}

/// @title LegacyRsaOaepAlgorithm
/// @notice Classical RSA-OAEP padding variants supported strictly in decrypt/unwrap-only transition mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LegacyRsaOaepAlgorithm {
    /// @notice RSA-OAEP with SHA-256 digest and MGF1-SHA256 (`OAEP_SHA256_MGF1SHA256`).
    #[serde(rename = "rsa-oaep-sha256")]
    RsaOaepSha256,
    /// @notice Legacy RSA-OAEP with SHA-1 digest and MGF1-SHA1 (`OAEP_SHA1_MGF1SHA1`).
    #[serde(rename = "rsa-oaep-sha1")]
    RsaOaepSha1,
}

impl LegacyRsaOaepAlgorithm {
    /// @notice Returns the canonical kebab-case identifier of this legacy RSA-OAEP variant.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RsaOaepSha256 => "rsa-oaep-sha256",
            Self::RsaOaepSha1 => "rsa-oaep-sha1",
        }
    }

    /// @notice Parses a `LegacyRsaOaepAlgorithm` from its canonical kebab-case identifier.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "rsa-oaep-sha256" => Some(Self::RsaOaepSha256),
            "rsa-oaep-sha1" => Some(Self::RsaOaepSha1),
            _ => None,
        }
    }
}

/// @notice Decrypts a legacy RSA-OAEP (2048..8192-bit) ciphertext into a zeroizing `SecretVec` for PQC re-sealing.
/// @dev Intentionally omits any RSA-OAEP encryption API so applications cannot create new quantum-vulnerable ciphertexts.
///      Transient decryption buffers are wrapped in `zeroize::Zeroizing` and scrubbed immediately on return.
/// @param algorithm RSA-OAEP hash/MGF1 variant (`RsaOaepSha256` or `RsaOaepSha1`).
/// @param pkcs8_der_private_key ASN.1 DER-encoded PKCS#8 RSA private key bytes.
/// @param label Optional RSA-OAEP label bytes (`None` in standard deployments).
/// @param ciphertext Raw big-endian RSA-OAEP ciphertext bytes.
/// @return Zeroizing `SecretVec` holding decrypted plaintext, or `Err(CryptoError)`.
pub fn decrypt_legacy_rsa_oaep(
    algorithm: LegacyRsaOaepAlgorithm,
    pkcs8_der_private_key: &[u8],
    label: Option<&[u8]>,
    ciphertext: &[u8],
) -> Result<SecretVec, CryptoError> {
    #[cfg(feature = "backend-aws-lc")]
    {
        use aws_lc_rs::rsa::{
            OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey,
            PrivateDecryptingKey,
        };
        use zeroize::Zeroizing;

        let priv_key = PrivateDecryptingKey::from_pkcs8(pkcs8_der_private_key)
            .map_err(|_| CryptoError::InvalidKey)?;
        let oaep_key =
            OaepPrivateDecryptingKey::new(priv_key).map_err(|_| CryptoError::InvalidKey)?;
        let oaep_alg = match algorithm {
            LegacyRsaOaepAlgorithm::RsaOaepSha256 => &OAEP_SHA256_MGF1SHA256,
            LegacyRsaOaepAlgorithm::RsaOaepSha1 => &OAEP_SHA1_MGF1SHA1,
        };
        let mut scratch = Zeroizing::new(vec![0u8; oaep_key.min_output_size()]);
        let pt_slice = oaep_key
            .decrypt(oaep_alg, ciphertext, &mut scratch, label)
            .map_err(|_| CryptoError::DecapsulationFailed)?;
        Ok(SecretVec::new(pt_slice.to_vec()))
    }
    #[cfg(not(feature = "backend-aws-lc"))]
    {
        let _ = (algorithm, pkcs8_der_private_key, label, ciphertext);
        Err(CryptoError::BackendUnavailable("backend-aws-lc"))
    }
}
