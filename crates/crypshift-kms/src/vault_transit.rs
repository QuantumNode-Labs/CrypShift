//! @title HashiCorp Vault Transit KMS Connector
//! @author CrypShift Contributors
//! @notice Implements `KmsWrapPort` against HashiCorp Vault's Transit Secrets Engine
//!         (`POST /v1/{mount}/encrypt/{key}` and `POST /v1/{mount}/decrypt/{key}`).
//! @dev Plaintext KEK bytes are wrapped in `Zeroizing<String>` immediately before Base64
//!      encoding and wiped from memory after serialization.

use crate::http::{base64_decode, base64_encode, http_post_json_with_roots};
use crypshift_core::{CryptoError, KmsWrapPort, SecretBytes};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// @notice Configuration and client for HashiCorp Vault Transit KEK wrapping.
#[derive(Clone, Debug)]
pub struct VaultTransitKms {
    endpoint: String,
    mount: String,
    key_name: String,
    token: Zeroizing<String>,
    namespace: Option<String>,
    extra_roots_der: Vec<Vec<u8>>,
}

#[derive(Serialize)]
struct VaultEncryptRequest<'a> {
    plaintext: &'a str,
}

#[derive(Deserialize)]
struct VaultEncryptResponse {
    data: VaultCiphertextData,
}

#[derive(Deserialize)]
struct VaultCiphertextData {
    ciphertext: String,
}

#[derive(Serialize)]
struct VaultDecryptRequest<'a> {
    ciphertext: &'a str,
}

#[derive(Deserialize)]
struct VaultDecryptResponse {
    data: VaultPlaintextData,
}

#[derive(Deserialize)]
struct VaultPlaintextData {
    plaintext: String,
}

impl VaultTransitKms {
    /// @notice Creates a new HashiCorp Vault Transit adapter.
    /// @param endpoint Base HTTPS endpoint (or `http://127.0.0.1:8200` loopback Vault agent).
    /// @param key_name Transit key name (e.g. `crypshift-vault-kek`).
    /// @param token Vault authentication token (`X-Vault-Token`).
    /// @return Initialized `VaultTransitKms` adapter.
    pub fn new(
        endpoint: impl Into<String>,
        key_name: impl Into<String>,
        token: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            mount: "transit".to_string(),
            key_name: key_name.into(),
            token: Zeroizing::new(token.into()),
            namespace: None,
            extra_roots_der: Vec::new(),
        }
    }

    /// @notice Constructs a `VaultTransitKms` client from `VAULT_ADDR`, `VAULT_TOKEN`,
    ///         and optional `VAULT_NAMESPACE` / `VAULT_TRANSIT_MOUNT` environment variables.
    pub fn from_env(key_name: impl Into<String>) -> Result<Self, CryptoError> {
        let addr = std::env::var("VAULT_ADDR").map_err(|_| CryptoError::InvalidKey)?;
        let tok = Zeroizing::new(
            std::env::var("VAULT_TOKEN").map_err(|_| CryptoError::InvalidKey)?,
        );
        if addr.trim().is_empty() || tok.trim().is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        let mut client = Self::new(addr, key_name, tok.as_str());
        if let Ok(ns) = std::env::var("VAULT_NAMESPACE") {
            if !ns.trim().is_empty() {
                client = client.with_namespace(ns);
            }
        }
        if let Ok(mnt) = std::env::var("VAULT_TRANSIT_MOUNT") {
            if !mnt.trim().is_empty() {
                client = client.with_mount(mnt);
            }
        }
        Ok(client)
    }

    /// @notice Registers an additional DER-encoded Root CA certificate for self-hosted Vault HTTPS clusters.
    pub fn with_custom_root_ca_der(mut self, root_ca_der: Vec<u8>) -> Self {
        self.extra_roots_der.push(root_ca_der);
        self
    }

    /// @notice Overrides the default `transit` mount path.
    /// @param mount Custom Vault Transit mount path.
    /// @return Updated `VaultTransitKms` builder.
    pub fn with_mount(mut self, mount: impl Into<String>) -> Self {
        self.mount = mount.into().trim_matches('/').to_string();
        self
    }

    /// @notice Sets an optional Vault Enterprise namespace (`X-Vault-Namespace`).
    /// @param namespace Vault namespace string.
    /// @return Updated `VaultTransitKms` builder.
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    fn auth_headers(&self) -> Vec<(&str, &str)> {
        let mut h = vec![("X-Vault-Token", self.token.as_str())];
        if let Some(ns) = &self.namespace {
            h.push(("X-Vault-Namespace", ns.as_str()));
        }
        h
    }
}

impl KmsWrapPort for VaultTransitKms {
    /// @notice Returns the provider identifier `"hashicorp-vault-transit"`.
    fn provider_name(&self) -> &'static str {
        "hashicorp-vault-transit"
    }

    /// @notice Wraps a 32-byte KEK using Vault Transit `/encrypt/{key}`.
    /// @param kek 32-byte KEK wrapped in `SecretBytes<32>`.
    /// @return UTF-8 bytes of Vault's `vault:v1:...` ciphertext token.
    fn wrap_kek(&self, kek: &SecretBytes<32>) -> Result<Vec<u8>, CryptoError> {
        let b64 = Zeroizing::new(base64_encode(kek.as_slice()));
        let req = VaultEncryptRequest { plaintext: &b64 };
        let body = Zeroizing::new(
            serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?,
        );
        let path = format!("/v1/{}/encrypt/{}", self.mount, self.key_name);
        let resp = http_post_json_with_roots(
            &self.endpoint,
            &path,
            &self.auth_headers(),
            &body,
            &self.extra_roots_der,
        )?;
        if resp.status >= 400 {
            return Err(CryptoError::BackendFailure);
        }
        let parsed: VaultEncryptResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::BackendFailure)?;
        Ok(parsed.data.ciphertext.into_bytes())
    }

    /// @notice Unwraps a Vault `vault:v1:...` ciphertext token back into a 32-byte KEK.
    /// @param wrapped_kek UTF-8 bytes of the Vault ciphertext token.
    /// @return Unwrapped 32-byte `SecretBytes<32>`.
    fn unwrap_kek(&self, wrapped_kek: &[u8]) -> Result<SecretBytes<32>, CryptoError> {
        let ciphertext = std::str::from_utf8(wrapped_kek).map_err(|_| CryptoError::InvalidKey)?;
        let req = VaultDecryptRequest { ciphertext };
        let body = serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?;
        let path = format!("/v1/{}/decrypt/{}", self.mount, self.key_name);
        let resp = http_post_json_with_roots(
            &self.endpoint,
            &path,
            &self.auth_headers(),
            &body,
            &self.extra_roots_der,
        )?;
        if resp.status >= 400 {
            return Err(CryptoError::DecapsulationFailed);
        }
        let mut parsed: VaultDecryptResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::DecapsulationFailed)?;
        let raw_res = base64_decode(&parsed.data.plaintext);
        zeroize::Zeroize::zeroize(&mut parsed.data.plaintext);
        let raw = Zeroizing::new(raw_res?);
        if raw.len() != 32 {
            return Err(CryptoError::InvalidLength {
                context: "vault-transit-unwrapped-kek",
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
