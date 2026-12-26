//! @title CrypShift Zeroizing and Encrypted-at-Rest Key Custody Adapters
//! @author CrypShift Contributors
//! @notice Provides `InMemoryKeyStore` (zeroized RAM) and `SealedKeyStore` (AES-256-GCM encrypted-at-rest vault).
//! @dev Implements `KeyCustodyPort` so applications can upgrade from plaintext zeroized RAM to encrypted key custody
//!      or future HSM/KMS adapters without changing domain logic.
//! @custom:security `SealedKeyStore` encrypts every secret key under a 256-bit KEK with `AAD = key_id` and
//!                  immediately zeroizes transient decrypted buffers upon closure exit.

use crate::error::CryptoError;
use crate::ports::{CryptoBackend, KeyCustodyPort};
use crate::secret::{SecretBytes, SecretVec};
use crate::suite::AeadSuite;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// @title InMemoryKeyStore
/// @notice Deterministic ordered in-memory key custody container backed by zeroizing `SecretVec` entries.
/// @dev Dropping `InMemoryKeyStore` drops all contained `SecretVec` values, scrubbing all secret bytes in RAM.
#[derive(Debug, Default)]
pub struct InMemoryKeyStore {
    /// @notice Internal map from logical key identifier to zeroizing secret buffer.
    keys: BTreeMap<String, SecretVec>,
}

impl InMemoryKeyStore {
    /// @notice Constructs an empty `InMemoryKeyStore`.
    /// @dev Performs no heap allocations until the first key is stored.
    /// @return Empty `InMemoryKeyStore`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// @notice Returns the count of currently active keys in custody.
    /// @dev O(1) metadata query.
    /// @return Number of stored keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// @notice Checks whether the key store holds zero active keys.
    /// @dev O(1) metadata query.
    /// @return `true` if empty, `false` otherwise.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl KeyCustodyPort for InMemoryKeyStore {
    /// @notice Stores `secret` under `key_id`, zeroizing any previously stored secret for that ID.
    /// @dev Rejects empty `key_id` strings with `CryptoError::InvalidKey`.
    /// @param key_id Non-empty logical key identifier.
    /// @param secret Zeroizing secret key vector.
    /// @return `Ok(())` on store, or `Err(CryptoError::InvalidKey)` if `key_id` is empty.
    fn store_secret_key(&mut self, key_id: &str, secret: SecretVec) -> Result<(), CryptoError> {
        if key_id.is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        self.keys.insert(key_id.to_owned(), secret);
        Ok(())
    }

    /// @notice Invokes `op` with borrowed read-only access to the secret slice stored under `key_id`.
    /// @dev Does not clone or expose `SecretVec` outside the closure scope.
    /// @param key_id Logical key identifier to look up.
    /// @param op Scoped cryptographic callback operating over `&[u8]`.
    /// @return Output of `op`, or `Err(CryptoError::InvalidKey)` when `key_id` is unknown.
    fn with_secret_key<R, F>(&self, key_id: &str, op: F) -> Result<R, CryptoError>
    where
        F: FnOnce(&[u8]) -> Result<R, CryptoError>,
    {
        let secret = self.keys.get(key_id).ok_or(CryptoError::InvalidKey)?;
        op(secret.as_slice())
    }

    /// @notice Removes and immediately zeroizes the key associated with `key_id`.
    /// @dev Dropping the removed `SecretVec` overwrites its heap buffer with zeros.
    /// @param key_id Logical key identifier to purge.
    /// @return `true` if the key existed and was destroyed, `false` otherwise.
    fn destroy_key(&mut self, key_id: &str) -> bool {
        self.keys.remove(key_id).is_some()
    }
}

/// @title SealedEntry
/// @notice Encrypted-at-rest key blob stored inside `SealedKeyStore`.
#[derive(Debug, Clone)]
struct SealedEntry {
    /// @notice Unique 96-bit nonce bound to this sealed entry.
    nonce: [u8; AeadSuite::NONCE_LEN],
    /// @notice `AES-256-GCM` ciphertext + 16-byte authentication tag.
    ciphertext_and_tag: Vec<u8>,
}

/// @title SealedKeyStore
/// @notice Encrypted-at-rest key custody vault protecting secret keys in memory using `AES-256-GCM`
///         under a 256-bit Key Encryption Key (KEK) with `AAD = key_id`.
/// @dev Prevents plaintext secret keys from lingering in process memory between cryptographic operations;
///      transiently decrypts into a `SecretVec` for the duration of `with_secret_key` and wipes immediately on exit.
/// @custom:security Binds `key_id` as AAD to block cross-slot ciphertext relocation attacks.
#[derive(Debug)]
pub struct SealedKeyStore {
    /// @notice 256-bit master Key Encryption Key wrapped in `ZeroizeOnDrop`.
    kek: SecretBytes<32>,
    /// @notice Cryptographic backend executing `AES-256-GCM` seal/open.
    backend: Arc<dyn CryptoBackend>,
    /// @notice Monotonic counter mixed with key_id and KEK commitment to guarantee unique 96-bit nonces.
    nonce_counter: AtomicU64,
    /// @notice Encrypted key entries indexed by logical `key_id`.
    entries: BTreeMap<String, SealedEntry>,
}

impl SealedKeyStore {
    /// @notice Constructs a new `SealedKeyStore` protected by `kek` and backed by `backend`.
    /// @param kek Zeroizing 256-bit Key Encryption Key.
    /// @param backend Hexagonal `CryptoBackend` providing `AeadPort`.
    /// @return Empty `SealedKeyStore`.
    #[must_use]
    pub fn new(kek: SecretBytes<32>, backend: Arc<dyn CryptoBackend>) -> Self {
        Self {
            kek,
            backend,
            nonce_counter: AtomicU64::new(1),
            entries: BTreeMap::new(),
        }
    }

    /// @notice Returns the count of encrypted key entries currently held.
    /// @return Number of stored keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// @notice Checks whether the vault holds zero encrypted keys.
    /// @return `true` if empty, `false` otherwise.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// @notice Derives a strictly unique 96-bit nonce per seal operation from a monotonic counter and `key_id`.
    /// @dev Layout: `[counter_le (8B) || SHA3-256(key_id)[0..4] (4B)]`. Never repeats within a vault lifetime.
    /// @param key_id Logical key identifier being sealed.
    /// @return 12-byte unique AEAD nonce.
    fn next_nonce(&self, key_id: &str) -> [u8; AeadSuite::NONCE_LEN] {
        let ctr = self.nonce_counter.fetch_add(1, Ordering::Relaxed);
        let id_hash = Sha3_256::digest(key_id.as_bytes());
        let mut nonce = [0u8; AeadSuite::NONCE_LEN];
        nonce[..8].copy_from_slice(&ctr.to_le_bytes());
        nonce[8..12].copy_from_slice(&id_hash[..4]);
        nonce
    }
}

impl KeyCustodyPort for SealedKeyStore {
    /// @notice Encrypts `secret` with `AES-256-GCM` (`AAD = key_id`) and stores only ciphertext at rest.
    /// @dev Input `secret` (`SecretVec`) is immediately dropped and zeroized when this function returns.
    /// @param key_id Non-empty logical key identifier.
    /// @param secret Zeroizing secret key material to seal.
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn store_secret_key(&mut self, key_id: &str, secret: SecretVec) -> Result<(), CryptoError> {
        if key_id.is_empty() {
            return Err(CryptoError::InvalidKey);
        }
        let nonce = self.next_nonce(key_id);
        let ciphertext_and_tag = self.backend.seal(
            AeadSuite::Aes256Gcm,
            &self.kek,
            &nonce,
            key_id.as_bytes(),
            secret.as_slice(),
        )?;
        self.entries.insert(
            key_id.to_owned(),
            SealedEntry {
                nonce,
                ciphertext_and_tag,
            },
        );
        // `secret` drops here and is immediately zeroized.
        Ok(())
    }

    /// @notice Transiently decrypts `key_id` into a `SecretVec`, invokes `op`, and zeroizes the plaintext on return.
    /// @dev Rejects unknown `key_id` with `CryptoError::InvalidKey` and KEK/AAD tampering with `DecapsulationFailed`.
    /// @param key_id Logical key identifier to decrypt transiently.
    /// @param op Scoped closure receiving `&[u8]`.
    /// @return Output of `op`, or `Err(CryptoError)`.
    fn with_secret_key<R, F>(&self, key_id: &str, op: F) -> Result<R, CryptoError>
    where
        F: FnOnce(&[u8]) -> Result<R, CryptoError>,
    {
        let entry = self.entries.get(key_id).ok_or(CryptoError::InvalidKey)?;
        let plaintext = self.backend.open(
            AeadSuite::Aes256Gcm,
            &self.kek,
            &entry.nonce,
            key_id.as_bytes(),
            &entry.ciphertext_and_tag,
        )?;
        // `plaintext` (`SecretVec`) is zeroized automatically when `op` finishes or returns an error.
        op(plaintext.as_slice())
    }

    /// @notice Removes the sealed entry associated with `key_id`.
    /// @param key_id Logical key identifier to remove.
    /// @return `true` if an entry existed and was removed, `false` otherwise.
    fn destroy_key(&mut self, key_id: &str) -> bool {
        self.entries.remove(key_id).is_some()
    }
}

/// @title VaultFileRecord
/// @notice On-disk JSON representation of `PersistentSealedVault`.
#[derive(Debug, Serialize, Deserialize)]
struct VaultFileRecord {
    version: u8,
    nonce_counter: u64,
    entries: BTreeMap<String, VaultDiskEntry>,
}

/// @title VaultDiskEntry
/// @notice Individual AEAD-sealed key entry persisted to disk.
#[derive(Debug, Serialize, Deserialize)]
struct VaultDiskEntry {
    nonce: [u8; AeadSuite::NONCE_LEN],
    ciphertext_and_tag: Vec<u8>,
}

/// @title PersistentSealedVault
/// @notice File-backed `AES-256-GCM` encrypted key custody vault persisting sealed keys atomically to disk.
/// @dev Enforces `0600` owner-only permissions on Unix and atomic temp-file rename on every mutation.
/// @custom:security Plaintext secret keys never touch disk; only `AES-256-GCM` ciphertexts bound to `AAD = key_id` are persisted.
#[derive(Debug)]
pub struct PersistentSealedVault {
    path: PathBuf,
    inner: SealedKeyStore,
}

impl PersistentSealedVault {
    /// @notice Opens an existing encrypted vault at `path` or initializes a new empty vault if absent.
    /// @param path Filesystem path for the persistent encrypted vault.
    /// @param kek Zeroizing 256-bit Key Encryption Key protecting the vault.
    /// @param backend Hexagonal `CryptoBackend` providing `AeadPort`.
    /// @return `Ok(PersistentSealedVault)` or `Err(CryptoError)`.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        kek: SecretBytes<32>,
        backend: Arc<dyn CryptoBackend>,
    ) -> Result<Self, CryptoError> {
        let path_buf = path.as_ref().to_path_buf();
        let mut inner = SealedKeyStore::new(kek, backend);

        if path_buf.exists() {
            let raw = std::fs::read(&path_buf).map_err(|_| CryptoError::BackendFailure)?;
            let record: VaultFileRecord =
                serde_json::from_slice(&raw).map_err(|_| CryptoError::InvalidKey)?;
            if record.version != 1 {
                return Err(CryptoError::InvalidKey);
            }
            inner
                .nonce_counter
                .store(record.nonce_counter.max(1), Ordering::Relaxed);
            for (k, v) in record.entries {
                inner.entries.insert(
                    k,
                    SealedEntry {
                        nonce: v.nonce,
                        ciphertext_and_tag: v.ciphertext_and_tag,
                    },
                );
            }
        }

        Ok(Self {
            path: path_buf,
            inner,
        })
    }

    /// @notice Returns the count of encrypted keys in the persistent vault.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// @notice Returns `true` if the vault holds zero encrypted keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// @notice Atomically flushes the encrypted vault state to disk with restrictive permissions.
    fn flush(&self) -> Result<(), CryptoError> {
        let mut entries = BTreeMap::new();
        for (k, v) in &self.inner.entries {
            entries.insert(
                k.clone(),
                VaultDiskEntry {
                    nonce: v.nonce,
                    ciphertext_and_tag: v.ciphertext_and_tag.clone(),
                },
            );
        }
        let record = VaultFileRecord {
            version: 1,
            nonce_counter: self.inner.nonce_counter.load(Ordering::Relaxed),
            entries,
        };
        let encoded = serde_json::to_vec_pretty(&record).map_err(|_| CryptoError::BackendFailure)?;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|_| CryptoError::BackendFailure)?;
            }
        }
        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        {
            use std::io::Write;
            let mut file =
                std::fs::File::create(&tmp_path).map_err(|_| CryptoError::BackendFailure)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = std::fs::Permissions::from_mode(0o600);
                file.set_permissions(perms)
                    .map_err(|_| CryptoError::BackendFailure)?;
            }
            file.write_all(&encoded)
                .map_err(|_| CryptoError::BackendFailure)?;
            file.sync_all().map_err(|_| CryptoError::BackendFailure)?;
        }
        std::fs::rename(&tmp_path, &self.path).map_err(|_| CryptoError::BackendFailure)?;
        Ok(())
    }
}

impl KeyCustodyPort for PersistentSealedVault {
    fn store_secret_key(&mut self, key_id: &str, secret: SecretVec) -> Result<(), CryptoError> {
        self.inner.store_secret_key(key_id, secret)?;
        self.flush()
    }

    fn with_secret_key<R, F>(&self, key_id: &str, op: F) -> Result<R, CryptoError>
    where
        F: FnOnce(&[u8]) -> Result<R, CryptoError>,
    {
        self.inner.with_secret_key(key_id, op)
    }

    fn destroy_key(&mut self, key_id: &str) -> bool {
        let existed = self.inner.destroy_key(key_id);
        if existed {
            let _ = self.flush();
        }
        existed
    }
}
