//! @title Google Cloud KMS / Cloud HSM Connector
//! @author CrypShift Contributors
//! @notice Implements `KmsWrapPort` for Google Cloud KMS / Cloud HSM REST v1
//!         (`POST /v1/{cryptoKeyName}:encrypt` and `:decrypt`).

use crate::http::{base64_decode, base64_encode, http_post_json_with_roots};
use crypshift_core::{CryptoError, KmsWrapPort, SecretBytes};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// @notice GCP Cloud KMS / Cloud HSM adapter implementing `KmsWrapPort`.
#[derive(Clone, Debug)]
pub struct GcpKmsAdapter {
    endpoint: String,
    crypto_key_resource: String,
    bearer_token: Zeroizing<String>,
    extra_roots_der: Vec<Vec<u8>>,
}

#[derive(Serialize)]
struct GcpEncryptRequest<'a> {
    plaintext: &'a str,
}

#[derive(Deserialize)]
struct GcpEncryptResponse {
    ciphertext: String,
}

#[derive(Serialize)]
struct GcpDecryptRequest<'a> {
    ciphertext: &'a str,
}

#[derive(Deserialize)]
struct GcpDecryptResponse {
    plaintext: String,
}

impl GcpKmsAdapter {
    /// @notice Creates a GCP Cloud KMS / Cloud HSM adapter.
    /// @param endpoint Base KMS HTTPS endpoint (e.g. `https://cloudkms.googleapis.com`).
    /// @param crypto_key_resource Full GCP resource path
    ///        (`projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}`).
    /// @param bearer_token OAuth2 Bearer access token.
    /// @return Initialized `GcpKmsAdapter`.
    pub fn new(
        endpoint: impl Into<String>,
        crypto_key_resource: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            crypto_key_resource: crypto_key_resource.into().trim_matches('/').to_string(),
            bearer_token: Zeroizing::new(bearer_token.into()),
            extra_roots_der: Vec::new(),
        }
    }

    /// @notice Constructs a `GcpKmsAdapter` targeting `https://cloudkms.googleapis.com` using
    ///         the `GOOGLE_OAUTH_ACCESS_TOKEN` environment variable.
    pub fn from_env(crypto_key_resource: impl Into<String>) -> Result<Self, CryptoError> {
        let token = Zeroizing::new(
            std::env::var("GOOGLE_OAUTH_ACCESS_TOKEN").map_err(|_| CryptoError::InvalidKey)?,
        );
        if token.trim().is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self::new(
            "https://cloudkms.googleapis.com",
            crypto_key_resource,
            token.as_str(),
        ))
    }

    /// @notice Registers an additional DER-encoded Root CA certificate for private TLS proxies or tests.
    pub fn with_custom_root_ca_der(mut self, root_ca_der: Vec<u8>) -> Self {
        self.extra_roots_der.push(root_ca_der);
        self
    }
}

impl KmsWrapPort for GcpKmsAdapter {
    /// @notice Returns the provider identifier `"gcp-cloud-kms"`.
    fn provider_name(&self) -> &'static str {
        "gcp-cloud-kms"
    }

    /// @notice Wraps a 32-byte KEK via GCP Cloud KMS `:encrypt`.
    /// @param kek 32-byte KEK wrapped in `SecretBytes<32>`.
    /// @return Raw GCP Cloud KMS ciphertext bytes.
    fn wrap_kek(&self, kek: &SecretBytes<32>) -> Result<Vec<u8>, CryptoError> {
        let b64 = Zeroizing::new(base64_encode(kek.as_slice()));
        let req = GcpEncryptRequest { plaintext: &b64 };
        let body = Zeroizing::new(
            serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?,
        );
        let auth = Zeroizing::new(format!("Bearer {}", self.bearer_token.as_str()));
        let path = format!("/v1/{}:encrypt", self.crypto_key_resource);
        let resp = http_post_json_with_roots(
            &self.endpoint,
            &path,
            &[("Authorization", &auth)],
            &body,
            &self.extra_roots_der,
        )?;
        if resp.status >= 400 {
            return Err(CryptoError::BackendFailure);
        }
        let parsed: GcpEncryptResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::BackendFailure)?;
        base64_decode(&parsed.ciphertext)
    }

    /// @notice Unwraps a GCP Cloud KMS ciphertext via `:decrypt`.
    /// @param wrapped_kek Raw ciphertext bytes returned by `wrap_kek`.
    /// @return Unwrapped 32-byte `SecretBytes<32>`.
    fn unwrap_kek(&self, wrapped_kek: &[u8]) -> Result<SecretBytes<32>, CryptoError> {
        let ct_b64 = base64_encode(wrapped_kek);
        let req = GcpDecryptRequest {
            ciphertext: &ct_b64,
        };
        let body = serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?;
        let auth = Zeroizing::new(format!("Bearer {}", self.bearer_token.as_str()));
        let path = format!("/v1/{}:decrypt", self.crypto_key_resource);
        let resp = http_post_json_with_roots(
            &self.endpoint,
            &path,
            &[("Authorization", &auth)],
            &body,
            &self.extra_roots_der,
        )?;
        if resp.status >= 400 {
            return Err(CryptoError::DecapsulationFailed);
        }
        let mut parsed: GcpDecryptResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::DecapsulationFailed)?;
        let raw_res = base64_decode(&parsed.plaintext);
        zeroize::Zeroize::zeroize(&mut parsed.plaintext);
        let raw = Zeroizing::new(raw_res?);
        if raw.len() != 32 {
            return Err(CryptoError::InvalidLength {
                context: "gcp-kms-unwrapped-kek",
                expected: 32,
                actual: raw.len(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        let secret = SecretBytes::new(arr);
        zeroize::Zeroize::zeroize(&mut arr);
        Ok(secret)
    }
}
