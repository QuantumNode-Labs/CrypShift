//! @title Azure Key Vault Key Wrapping Connector
//! @author CrypShift Contributors
//! @notice Implements `KmsWrapPort` for Azure Key Vault REST API 7.4
//!         (`POST /keys/{name}/{version}/wrapkey?api-version=7.4` and `unwrapkey`).

use crate::http::{base64_decode, base64url_encode_nopad, http_post_json_with_roots};
use crypshift_core::{CryptoError, KmsWrapPort, SecretBytes};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// @notice Azure Key Vault adapter implementing `KmsWrapPort` with RSA-OAEP-256.
#[derive(Clone, Debug)]
pub struct AzureKeyVaultAdapter {
    endpoint: String,
    key_name: String,
    key_version: String,
    bearer_token: Zeroizing<String>,
    extra_roots_der: Vec<Vec<u8>>,
}

#[derive(Serialize)]
struct AzureWrapRequest<'a> {
    alg: &'a str,
    value: &'a str,
}

#[derive(Deserialize)]
struct AzureWrapResponse {
    value: String,
}

impl AzureKeyVaultAdapter {
    /// @notice Creates an Azure Key Vault adapter for KEK wrapping (`RSA-OAEP-256`).
    /// @param endpoint Key Vault base HTTPS endpoint (e.g. `https://<vault>.vault.azure.net`).
    /// @param key_name Key Vault key name.
    /// @param key_version Key version identifier.
    /// @param bearer_token Azure AD / Entra ID Bearer token.
    /// @return Initialized `AzureKeyVaultAdapter`.
    pub fn new(
        endpoint: impl Into<String>,
        key_name: impl Into<String>,
        key_version: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            key_name: key_name.into(),
            key_version: key_version.into(),
            bearer_token: Zeroizing::new(bearer_token.into()),
            extra_roots_der: Vec::new(),
        }
    }

    /// @notice Constructs an `AzureKeyVaultAdapter` from `AZURE_KEYVAULT_URL` and `AZURE_ACCESS_TOKEN` env vars.
    pub fn from_env(
        key_name: impl Into<String>,
        key_version: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let vault_url =
            std::env::var("AZURE_KEYVAULT_URL").map_err(|_| CryptoError::InvalidKey)?;
        let token = Zeroizing::new(
            std::env::var("AZURE_ACCESS_TOKEN").map_err(|_| CryptoError::InvalidKey)?,
        );
        if vault_url.trim().is_empty() || token.trim().is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self::new(vault_url, key_name, key_version, token.as_str()))
    }

    /// @notice Registers an additional DER-encoded Root CA certificate for private TLS proxies or tests.
    pub fn with_custom_root_ca_der(mut self, root_ca_der: Vec<u8>) -> Self {
        self.extra_roots_der.push(root_ca_der);
        self
    }
}

impl KmsWrapPort for AzureKeyVaultAdapter {
    /// @notice Returns the provider identifier `"azure-key-vault"`.
    fn provider_name(&self) -> &'static str {
        "azure-key-vault"
    }

    /// @notice Wraps a 32-byte KEK via Azure Key Vault `wrapkey` (`RSA-OAEP-256`).
    /// @param kek 32-byte KEK wrapped in `SecretBytes<32>`.
    /// @return Raw wrapped KEK bytes.
    fn wrap_kek(&self, kek: &SecretBytes<32>) -> Result<Vec<u8>, CryptoError> {
        let val_b64u = Zeroizing::new(base64url_encode_nopad(kek.as_slice()));
        let req = AzureWrapRequest {
            alg: "RSA-OAEP-256",
            value: &val_b64u,
        };
        let body = Zeroizing::new(
            serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?,
        );
        let auth = Zeroizing::new(format!("Bearer {}", self.bearer_token.as_str()));
        let path = format!(
            "/keys/{}/{}/wrapkey?api-version=7.4",
            self.key_name, self.key_version
        );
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
        let parsed: AzureWrapResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::BackendFailure)?;
        base64_decode(&parsed.value)
    }

    /// @notice Unwraps a wrapped KEK via Azure Key Vault `unwrapkey`.
    /// @param wrapped_kek Raw wrapped bytes returned by `wrap_kek`.
    /// @return Unwrapped 32-byte `SecretBytes<32>`.
    fn unwrap_kek(&self, wrapped_kek: &[u8]) -> Result<SecretBytes<32>, CryptoError> {
        let val_b64u = base64url_encode_nopad(wrapped_kek);
        let req = AzureWrapRequest {
            alg: "RSA-OAEP-256",
            value: &val_b64u,
        };
        let body = serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?;
        let auth = Zeroizing::new(format!("Bearer {}", self.bearer_token.as_str()));
        let path = format!(
            "/keys/{}/{}/unwrapkey?api-version=7.4",
            self.key_name, self.key_version
        );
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
        let mut parsed: AzureWrapResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::DecapsulationFailed)?;
        let raw_res = base64_decode(&parsed.value);
        zeroize::Zeroize::zeroize(&mut parsed.value);
        let raw = Zeroizing::new(raw_res?);
        if raw.len() != 32 {
            return Err(CryptoError::InvalidLength {
                context: "azure-key-vault-unwrapped-kek",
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
