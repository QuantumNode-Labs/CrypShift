//! @title CrypShift KMS & Native PKCS#11 HSM Connectors
//! @author CrypShift Contributors
//! @notice Implements `crypshift_core::KmsWrapPort` for HashiCorp Vault Transit, AWS KMS (live UTC SigV4),
//!         GCP Cloud KMS, Azure Key Vault over native HTTPS (`rustls` TLS 1.2/1.3 + WebPKI roots),
//!         and hardware HSMs over native OASIS PKCS#11 v2.40 C-ABI (`cryptoki`), plus `KmsWrappedVault`
//!         and `save_kem_keyset_with_kms` / `load_kem_keyset_with_kms`.
//! @custom:security Strictly `#![forbid(unsafe_code)]`. All secret material is held in
//!                  `SecretBytes<32>` / `Zeroizing` buffers and wiped on drop.

#![forbid(unsafe_code)]

pub mod aws;
pub mod azure;
pub mod gcp;
mod http;
pub mod pkcs11;
pub mod vault_transit;

pub use aws::AwsKmsAdapter;
pub use azure::AzureKeyVaultAdapter;
pub use gcp::GcpKmsAdapter;
pub use pkcs11::{
    CKM_AES_GCM, CKM_AES_KEY_WRAP_PAD, Pkcs11Config, Pkcs11HsmAdapter, Pkcs11Mechanism,
};
pub use vault_transit::VaultTransitKms;

use crypshift_core::{
    CryptoBackend, CryptoError, KeyCustodyPort, KmsWrapPort, PersistentSealedVault, SecretBytes,
    SecretVec,
};
use crypshift_policy::{KemKeySet, PolicyError};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroize;

const WRAPPED_KEK_ENVELOPE_VERSION: u8 = 1;

#[derive(Serialize, Deserialize)]
struct WrappedKekEnvelope {
    version: u8,
    provider: String,
    wrapped_kek_b64: String,
}

fn stage_atomic_0600_temp_file(target_path: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut tmp_os = target_path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    let mut file = File::create(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(tmp_path)
}

fn write_atomic_0600(target_path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp_path = stage_atomic_0600_temp_file(target_path, bytes)?;
    fs::rename(&tmp_path, target_path)
}

/// @notice `PersistentSealedVault` bound to a remote Cloud KMS or hardware HSM via `KmsWrapPort`.
/// @dev On first creation, generates a random 256-bit vault KEK, wraps it via `KmsWrapPort::wrap_kek`,
///      and persists only the wrapped KEK envelope alongside the encrypted vault file.
///      On subsequent opens, unwraps the KEK remotely through `KmsWrapPort::unwrap_kek`.
#[derive(Debug)]
pub struct KmsWrappedVault {
    vault: PersistentSealedVault,
    envelope_path: PathBuf,
    provider: &'static str,
}

impl KmsWrappedVault {
    /// @notice Opens an existing KMS-backed sealed vault or creates a new one with a fresh
    ///         256-bit KEK wrapped by `kms`.
    /// @param vault_path Path to the encrypted `PersistentSealedVault` file.
    /// @param kms Cloud KMS or PKCS#11 HSM connector implementing `KmsWrapPort`.
    /// @param backend `CryptoBackend` used for local AEAD sealing and random KEK generation.
    /// @return Initialized `KmsWrappedVault` implementing `KeyCustodyPort`.
    pub fn open_or_create_with_kms(
        vault_path: impl AsRef<Path>,
        kms: &dyn KmsWrapPort,
        backend: Arc<dyn CryptoBackend>,
    ) -> Result<Self, CryptoError> {
        let vault_path = vault_path.as_ref();
        let envelope_path = PathBuf::from(format!("{}.kek.kms", vault_path.display()));

        let kek = if envelope_path.exists() {
            let bytes = fs::read(&envelope_path).map_err(|_| CryptoError::BackendFailure)?;
            let env: WrappedKekEnvelope =
                serde_json::from_slice(&bytes).map_err(|_| CryptoError::InvalidKey)?;
            if env.version != WRAPPED_KEK_ENVELOPE_VERSION || env.provider != kms.provider_name() {
                return Err(CryptoError::InvalidKey);
            }
            let wrapped = http::base64_decode(&env.wrapped_kek_b64)?;
            kms.unwrap_kek(&wrapped)?
        } else {
            let mut arr = [0u8; 32];
            getrandom::getrandom(&mut arr).map_err(|_| CryptoError::EntropyFailure)?;
            let fresh_kek = SecretBytes::new(arr);
            arr.zeroize();

            let wrapped = kms.wrap_kek(&fresh_kek)?;
            let env = WrappedKekEnvelope {
                version: WRAPPED_KEK_ENVELOPE_VERSION,
                provider: kms.provider_name().to_string(),
                wrapped_kek_b64: http::base64_encode(&wrapped),
            };
            let json = serde_json::to_vec_pretty(&env).map_err(|_| CryptoError::BackendFailure)?;
            write_atomic_0600(&envelope_path, &json).map_err(|_| CryptoError::BackendFailure)?;
            fresh_kek
        };

        let vault = PersistentSealedVault::open_or_create(vault_path, kek, backend)?;
        Ok(Self {
            vault,
            envelope_path,
            provider: kms.provider_name(),
        })
    }

    /// @notice Returns the path to the `.kek.kms` wrapped KEK envelope file.
    pub fn envelope_path(&self) -> &Path {
        &self.envelope_path
    }

    /// @notice Returns the active `KmsWrapPort` provider name.
    pub fn provider_name(&self) -> &'static str {
        self.provider
    }
}

impl KeyCustodyPort for KmsWrappedVault {
    fn store_secret_key(&mut self, key_id: &str, secret: SecretVec) -> Result<(), CryptoError> {
        self.vault.store_secret_key(key_id, secret)
    }

    fn with_secret_key<R, F>(&self, key_id: &str, op: F) -> Result<R, CryptoError>
    where
        F: FnOnce(&[u8]) -> Result<R, CryptoError>,
    {
        self.vault.with_secret_key(key_id, op)
    }

    fn destroy_key(&mut self, key_id: &str) -> bool {
        self.vault.destroy_key(key_id)
    }
}

/// @notice Persists an encrypted `KemKeySet` to `keyset_path` using a fresh 256-bit KEK wrapped remotely by `kms`.
/// @dev Writes `<keyset_path>` (`"CSKS"` AES-256-GCM sealed keyset) alongside `<keyset_path>.kek.kms`
///      containing only the KMS-wrapped KEK envelope. Plaintext KEK is zeroized immediately on drop.
pub fn save_kem_keyset_with_kms(
    keyset: &KemKeySet,
    keyset_path: impl AsRef<Path>,
    kms: &dyn KmsWrapPort,
    backend: &dyn CryptoBackend,
) -> Result<(), PolicyError> {
    let keyset_path = keyset_path.as_ref();
    let envelope_path = PathBuf::from(format!("{}.kek.kms", keyset_path.display()));

    let mut arr = [0u8; 32];
    getrandom::getrandom(&mut arr).map_err(|_| CryptoError::EntropyFailure)?;
    let fresh_kek = SecretBytes::new(arr);
    arr.zeroize();

    let wrapped = kms.wrap_kek(&fresh_kek)?;
    let env = WrappedKekEnvelope {
        version: WRAPPED_KEK_ENVELOPE_VERSION,
        provider: kms.provider_name().to_string(),
        wrapped_kek_b64: http::base64_encode(&wrapped),
    };
    let json = serde_json::to_vec_pretty(&env)?;

    let staged_env = stage_atomic_0600_temp_file(&envelope_path, &json)?;
    if let Err(e) = keyset.save_sealed(keyset_path, &fresh_kek, backend) {
        let _ = fs::remove_file(&staged_env);
        return Err(e);
    }
    fs::rename(&staged_env, &envelope_path)?;
    Ok(())
}

/// @notice Loads and decrypts a `KemKeySet` from `keyset_path` by unwrapping its KEK remotely through `kms`.
pub fn load_kem_keyset_with_kms(
    keyset_path: impl AsRef<Path>,
    kms: &dyn KmsWrapPort,
    backend: &dyn CryptoBackend,
) -> Result<KemKeySet, PolicyError> {
    let keyset_path = keyset_path.as_ref();
    let envelope_path = PathBuf::from(format!("{}.kek.kms", keyset_path.display()));

    let bytes = fs::read(&envelope_path)?;
    let env: WrappedKekEnvelope = serde_json::from_slice(&bytes)?;
    if env.version != WRAPPED_KEK_ENVELOPE_VERSION || env.provider != kms.provider_name() {
        return Err(PolicyError::Crypto(CryptoError::InvalidKey));
    }
    let wrapped = http::base64_decode(&env.wrapped_kek_b64)?;
    let kek = kms.unwrap_kek(&wrapped)?;
    KemKeySet::load_sealed(keyset_path, &kek, backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_core::{AeadSuite, backends::rustcrypto::RustCryptoBackend};
    use crypshift_policy::PolicyEngine;

    struct LocalAes256GcmKekWrapper {
        master_key: SecretBytes<32>,
        backend: Arc<dyn CryptoBackend>,
    }

    impl KmsWrapPort for LocalAes256GcmKekWrapper {
        fn provider_name(&self) -> &'static str {
            "aes256-gcm-kek-conformance"
        }

        fn wrap_kek(&self, kek: &SecretBytes<32>) -> Result<Vec<u8>, CryptoError> {
            let mut nonce = [0u8; AeadSuite::NONCE_LEN];
            getrandom::getrandom(&mut nonce).map_err(|_| CryptoError::EntropyFailure)?;
            let ct = self.backend.seal(
                AeadSuite::Aes256Gcm,
                &self.master_key,
                &nonce,
                b"kms-envelope-unit-v1",
                kek.as_slice(),
            )?;
            let mut out = Vec::with_capacity(AeadSuite::NONCE_LEN + ct.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            Ok(out)
        }

        fn unwrap_kek(&self, wrapped_kek: &[u8]) -> Result<SecretBytes<32>, CryptoError> {
            if wrapped_kek.len() != AeadSuite::NONCE_LEN + 32 + 16 {
                return Err(CryptoError::DecapsulationFailed);
            }
            let (n_slice, ct) = wrapped_kek.split_at(AeadSuite::NONCE_LEN);
            let mut nonce = [0u8; AeadSuite::NONCE_LEN];
            nonce.copy_from_slice(n_slice);
            let pt = self.backend.open(
                AeadSuite::Aes256Gcm,
                &self.master_key,
                &nonce,
                b"kms-envelope-unit-v1",
                ct,
            )?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(pt.as_slice());
            let secret = SecretBytes::new(arr);
            arr.zeroize();
            Ok(secret)
        }
    }

    #[test]
    fn unit_kms_envelope_0600_permissions_version_and_provider_tamper_rejection() {
        let backend: Arc<dyn CryptoBackend> = Arc::new(RustCryptoBackend);
        let wrapper = LocalAes256GcmKekWrapper {
            master_key: SecretBytes::new([0x5Cu8; 32]),
            backend: Arc::clone(&backend),
        };

        let dir = std::env::temp_dir().join(format!(
            "crypshift_kms_unit_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ks_path = dir.join("keyset.csks");
        let env_path = dir.join("keyset.csks.kek.kms");

        let engine = PolicyEngine::default_hybrid().unwrap();
        let mut ks = KemKeySet::new();
        let kid1 = ks.generate_and_set_primary(&engine).unwrap();
        save_kem_keyset_with_kms(&ks, &ks_path, &wrapper, backend.as_ref()).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ks_mode = fs::metadata(&ks_path).unwrap().permissions().mode() & 0o777;
            let env_mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(ks_mode, 0o600);
            assert_eq!(env_mode, 0o600);
        }

        // Overwrite rotation (new primary key + fresh wrapped KEK) must atomically update both files.
        let kid2 = ks.generate_and_set_primary(&engine).unwrap();
        assert_ne!(kid1, kid2);
        save_kem_keyset_with_kms(&ks, &ks_path, &wrapper, backend.as_ref()).unwrap();
        let loaded = load_kem_keyset_with_kms(&ks_path, &wrapper, backend.as_ref()).unwrap();
        assert_eq!(loaded.primary_key_id(), Some(kid2));

        // Tamper 1: wrong provider in `.kek.kms` must be rejected.
        let orig_json = fs::read_to_string(&env_path).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&orig_json).unwrap();
        v["provider"] = serde_json::json!("aws-kms");
        fs::write(&env_path, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(load_kem_keyset_with_kms(&ks_path, &wrapper, backend.as_ref()).is_err());

        // Tamper 2: unsupported version `99` in `.kek.kms` must be rejected.
        let mut v2: serde_json::Value = serde_json::from_str(&orig_json).unwrap();
        v2["version"] = serde_json::json!(99);
        fs::write(&env_path, serde_json::to_vec(&v2).unwrap()).unwrap();
        assert!(load_kem_keyset_with_kms(&ks_path, &wrapper, backend.as_ref()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
