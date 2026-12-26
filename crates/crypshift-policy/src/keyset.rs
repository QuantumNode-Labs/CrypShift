//! @title CrypShift Multi-Key Lifecycle Container for Zero-Downtime Rollover
//! @author CrypShift Contributors
//! @notice Provides `KemKeySet`, `KeyStatus`, and `KeyMetadata` to manage concurrent Primary, DecryptOnly, and Revoked KEM keys.
//! @dev Enables zero-downtime key and algorithm rotation without breaking decryption of previously sealed envelopes.
//! @custom:security Enforces `#![forbid(unsafe_code)]`. Secret keys are held in `SecretVec` (zeroized on drop and immediately scrubbed on revocation),
//!                  and `Debug` formatting strictly redacts all secret key material.

#![forbid(unsafe_code)]

use crate::engine::PolicyEngine;
use crate::error::PolicyError;
use crate::pem::{decode_base64, encode_base64};
use crate::wire::{KeyId, WireHeader};
use crypshift_core::{AeadSuite, CryptoBackend, CryptoError, KemSuite, SecretBytes, SecretVec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

/// @notice 4-byte ASCII magic header (`"CSKS"`) identifying an encrypted `KemKeySet` blob.
const SEALED_KEYSET_MAGIC: [u8; 4] = *b"CSKS";
/// @notice Wire format version for encrypted `KemKeySet` persistence (`0x01`).
const SEALED_KEYSET_VERSION: u8 = 0x01;
/// @notice Exact header length (`4B magic + 1B version + 12B nonce = 17B`), bound as AEAD AAD.
const SEALED_KEYSET_HEADER_LEN: usize = 4 + 1 + AeadSuite::NONCE_LEN;

#[derive(Serialize, Deserialize)]
struct PersistedKeyEntry {
    key_id_hex: String,
    status: String,
    tagged_pk_b64: String,
    tagged_sk_b64: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct PersistedKeySetPayload {
    version: u8,
    primary_key_id_hex: Option<String>,
    entries: Vec<PersistedKeyEntry>,
}

/// @title KeyStatus
/// @notice Lifecycle state of a key entry inside a `KemKeySet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// @notice Active primary key used to seal all new Version 2 envelopes and accepted for decryption.
    Primary,
    /// @notice Retired key retained during a rollover window strictly for decrypting legacy or in-flight envelopes.
    DecryptOnly,
    /// @notice Permanently revoked key whose secret material has been scrubbed and which is rejected for all operations.
    Revoked,
}

/// @title KeyMetadata
/// @notice Non-sensitive public inventory record describing a single key entry in a `KemKeySet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyMetadata {
    /// @notice Unique 64-bit key identifier embedded in Version 2 envelopes.
    pub key_id: KeyId,
    /// @notice Cryptographic KEM suite associated with this keypair.
    pub suite: KemSuite,
    /// @notice Current lifecycle state (`Primary`, `DecryptOnly`, or `Revoked`).
    pub status: KeyStatus,
}

/// @notice Internal key entry holding wire-tagged public key, optional zeroizing secret key, and lifecycle status.
struct KemKeyEntry {
    suite: KemSuite,
    status: KeyStatus,
    tagged_pk: Vec<u8>,
    tagged_sk: Option<SecretVec>,
}

/// @title KemKeySet
/// @notice Multi-key KEM container governing key rotation, rollover decryption, and cryptographic revocation.
/// @dev Enforces the invariant that at most one key is `KeyStatus::Primary` at any point in time.
///      Revoking a key immediately drops and zeroizes its `SecretVec`.
pub struct KemKeySet {
    entries: BTreeMap<KeyId, KemKeyEntry>,
    primary: Option<KeyId>,
}

impl Default for KemKeySet {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for KemKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeySet")
            .field("primary", &self.primary)
            .field("key_count", &self.entries.len())
            .field("keys", &self.list_keys())
            .finish()
    }
}

impl KemKeySet {
    /// @notice Constructs an empty `KemKeySet` with no primary key.
    /// @return Empty `KemKeySet`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            primary: None,
        }
    }

    /// @notice Returns the total number of tracked keys (including `DecryptOnly` and `Revoked` entries).
    /// @return Number of entries in the keyset.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// @notice Returns `true` if no keys have been registered in this keyset.
    /// @return `true` when empty, `false` otherwise.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// @notice Generates a new KEM keypair under `engine`'s active policy, assigns a fresh `KeyId`,
    ///         demotes any existing `Primary` key to `DecryptOnly`, and promotes the new key to `Primary`.
    /// @param engine Active `PolicyEngine` governing the new key's KEM suite.
    /// @return Newly generated `KeyId` on success, or `Err(PolicyError)`.
    pub fn generate_and_set_primary(
        &mut self,
        engine: &PolicyEngine,
    ) -> Result<KeyId, PolicyError> {
        let (tagged_pk, tagged_sk) = engine.generate_kem_keypair()?;
        let mut key_id = KeyId::generate()?;
        while self.entries.contains_key(&key_id) {
            key_id = KeyId::generate()?;
        }
        self.insert_key(key_id, tagged_pk, tagged_sk, KeyStatus::Primary)?;
        Ok(key_id)
    }

    /// @notice Inserts a `WireHeader`-tagged KEM keypair into the keyset under `key_id` and `status`.
    /// @dev Validates that both `tagged_pk` and `tagged_sk` carry matching `WireHeader` KEM suite tags
    ///      and expected byte lengths. If `status == KeyStatus::Primary`, any previous primary key is
    ///      automatically demoted to `KeyStatus::DecryptOnly`. If `status == KeyStatus::Revoked`,
    ///      the secret key is immediately dropped and zeroized without being retained.
    /// @param key_id Unique 64-bit identifier for this keypair.
    /// @param tagged_pk `WireHeader`-prefixed KEM public key.
    /// @param tagged_sk `WireHeader`-prefixed zeroizing KEM secret key.
    /// @param status Initial lifecycle status for the key.
    /// @return `Ok(())` on success, or `Err(PolicyError)` on malformed key framing.
    pub fn insert_key(
        &mut self,
        key_id: KeyId,
        tagged_pk: Vec<u8>,
        tagged_sk: SecretVec,
        status: KeyStatus,
    ) -> Result<(), PolicyError> {
        let (pk_hdr, raw_pk) = WireHeader::decode(&tagged_pk)?;
        let (sk_hdr, raw_sk) = WireHeader::decode(tagged_sk.as_slice())?;
        if pk_hdr.suite_id != sk_hdr.suite_id {
            return Err(PolicyError::Crypto(CryptoError::InvalidKey));
        }
        let suite = KemSuite::from_wire_id(pk_hdr.suite_id)
            .ok_or(PolicyError::InvalidWireHeader)?;
        if raw_pk.len() != suite.public_key_len() || raw_sk.len() != suite.secret_key_len() {
            return Err(PolicyError::Crypto(CryptoError::InvalidKey));
        }

        if status == KeyStatus::Primary {
            if let Some(prev_id) = self.primary {
                if prev_id != key_id {
                    if let Some(prev) = self.entries.get_mut(&prev_id) {
                        if prev.status == KeyStatus::Primary {
                            prev.status = KeyStatus::DecryptOnly;
                        }
                    }
                }
            }
            self.primary = Some(key_id);
        } else if self.primary == Some(key_id) {
            self.primary = None;
        }

        let stored_sk = if status == KeyStatus::Revoked {
            drop(tagged_sk);
            None
        } else {
            Some(tagged_sk)
        };

        self.entries.insert(
            key_id,
            KemKeyEntry {
                suite,
                status,
                tagged_pk,
                tagged_sk: stored_sk,
            },
        );
        Ok(())
    }

    /// @notice Promotes an existing non-revoked key to `KeyStatus::Primary`, demoting any previous primary key to `DecryptOnly`.
    /// @param key_id Identifier of the key to promote.
    /// @return `Ok(())` on success, `Err(PolicyError::KeyRevoked)` if revoked, or `Err(PolicyError::KeyNotFound)` if absent.
    pub fn promote_primary(&mut self, key_id: KeyId) -> Result<(), PolicyError> {
        let current_status = self
            .entries
            .get(&key_id)
            .ok_or_else(|| PolicyError::KeyNotFound {
                key_id: key_id.to_hex(),
            })?
            .status;

        if current_status == KeyStatus::Revoked {
            return Err(PolicyError::KeyRevoked {
                key_id: key_id.to_hex(),
            });
        }

        if let Some(prev_id) = self.primary {
            if prev_id != key_id {
                if let Some(prev) = self.entries.get_mut(&prev_id) {
                    if prev.status == KeyStatus::Primary {
                        prev.status = KeyStatus::DecryptOnly;
                    }
                }
            }
        }

        if let Some(entry) = self.entries.get_mut(&key_id) {
            entry.status = KeyStatus::Primary;
        }
        self.primary = Some(key_id);
        Ok(())
    }

    /// @notice Demotes an existing non-revoked key to `KeyStatus::DecryptOnly`.
    /// @dev If `key_id` was the active primary key, `primary_key_id()` becomes `None` until another key is promoted.
    /// @param key_id Identifier of the key to demote.
    /// @return `Ok(())` on success, `Err(PolicyError::KeyRevoked)` if revoked, or `Err(PolicyError::KeyNotFound)` if absent.
    pub fn demote_to_decrypt_only(&mut self, key_id: KeyId) -> Result<(), PolicyError> {
        let entry = self
            .entries
            .get_mut(&key_id)
            .ok_or_else(|| PolicyError::KeyNotFound {
                key_id: key_id.to_hex(),
            })?;
        if entry.status == KeyStatus::Revoked {
            return Err(PolicyError::KeyRevoked {
                key_id: key_id.to_hex(),
            });
        }
        entry.status = KeyStatus::DecryptOnly;
        if self.primary == Some(key_id) {
            self.primary = None;
        }
        Ok(())
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret key bytes from memory.
    /// @dev Retains the `KeyId` tombstone with `KeyStatus::Revoked` so incoming envelopes targeting this key
    ///      return `PolicyError::KeyRevoked` instead of `PolicyError::KeyNotFound`.
    /// @param key_id Identifier of the key to revoke.
    /// @return `Ok(())` on success, or `Err(PolicyError::KeyNotFound)` if `key_id` is unknown.
    pub fn revoke(&mut self, key_id: KeyId) -> Result<(), PolicyError> {
        let entry = self
            .entries
            .get_mut(&key_id)
            .ok_or_else(|| PolicyError::KeyNotFound {
                key_id: key_id.to_hex(),
            })?;
        entry.status = KeyStatus::Revoked;
        entry.tagged_sk = None;
        if self.primary == Some(key_id) {
            self.primary = None;
        }
        Ok(())
    }

    /// @notice Returns the `KeyId` of the currently active `Primary` key, if any.
    /// @return `Some(KeyId)` when a primary key is active, `None` otherwise.
    #[must_use]
    pub fn primary_key_id(&self) -> Option<KeyId> {
        self.primary
    }

    /// @notice Returns `(primary_key_id, wire_tagged_public_key)` for the active primary key.
    /// @return Primary key ID and borrowed `WireHeader`-tagged public key slice, or `Err(PolicyError::NoPrimaryKey)`.
    pub fn primary_public_key(&self) -> Result<(KeyId, &[u8]), PolicyError> {
        let id = self.primary.ok_or(PolicyError::NoPrimaryKey)?;
        let entry = self.entries.get(&id).ok_or(PolicyError::NoPrimaryKey)?;
        if entry.status != KeyStatus::Primary {
            return Err(PolicyError::NoPrimaryKey);
        }
        Ok((id, &entry.tagged_pk))
    }

    /// @notice Returns the `WireHeader`-tagged public key for `key_id`, if present.
    /// @param key_id Key identifier to look up.
    /// @return Borrowed public key slice, or `Err(PolicyError::KeyNotFound)`.
    pub fn public_key(&self, key_id: KeyId) -> Result<&[u8], PolicyError> {
        self.entries
            .get(&key_id)
            .map(|e| e.tagged_pk.as_slice())
            .ok_or_else(|| PolicyError::KeyNotFound {
                key_id: key_id.to_hex(),
            })
    }

    /// @notice Returns the current `KeyStatus` of `key_id`, if present.
    /// @param key_id Key identifier to query.
    /// @return `Some(KeyStatus)` if registered, `None` otherwise.
    #[must_use]
    pub fn status(&self, key_id: KeyId) -> Option<KeyStatus> {
        self.entries.get(&key_id).map(|e| e.status)
    }

    /// @notice Returns a deterministic list of `KeyMetadata` entries for auditing and inventory reporting.
    /// @return Vector of non-sensitive key metadata sorted by `KeyId`.
    #[must_use]
    pub fn list_keys(&self) -> Vec<KeyMetadata> {
        self.entries
            .iter()
            .map(|(&key_id, entry)| KeyMetadata {
                key_id,
                suite: entry.suite,
                status: entry.status,
            })
            .collect()
    }

    /// @notice Internal lookup returning the borrowed wire-tagged secret key slice for a non-revoked `key_id`.
    pub(crate) fn secret_key_for_decryption(&self, key_id: KeyId) -> Result<&[u8], PolicyError> {
        let entry = self
            .entries
            .get(&key_id)
            .ok_or_else(|| PolicyError::KeyNotFound {
                key_id: key_id.to_hex(),
            })?;
        if entry.status == KeyStatus::Revoked {
            return Err(PolicyError::KeyRevoked {
                key_id: key_id.to_hex(),
            });
        }
        entry
            .tagged_sk
            .as_ref()
            .map(SecretVec::as_slice)
            .ok_or_else(|| PolicyError::KeyRevoked {
                key_id: key_id.to_hex(),
            })
    }

    /// @notice Internal helper returning non-revoked candidate secret keys matching `suite` (primary first)
    ///         for legacy Version 1 envelopes that do not carry an embedded `KeyId`.
    pub(crate) fn candidate_secret_keys_for_v1(&self, suite: KemSuite) -> Vec<&[u8]> {
        let mut out = Vec::new();
        if let Some(pid) = self.primary {
            if let Some(entry) = self.entries.get(&pid) {
                if entry.status == KeyStatus::Primary && entry.suite == suite {
                    if let Some(sk) = entry.tagged_sk.as_ref() {
                        out.push(sk.as_slice());
                    }
                }
            }
        }
        for (&id, entry) in &self.entries {
            if Some(id) == self.primary {
                continue;
            }
            if entry.status == KeyStatus::DecryptOnly && entry.suite == suite {
                if let Some(sk) = entry.tagged_sk.as_ref() {
                    out.push(sk.as_slice());
                }
            }
        }
        out
    }

    /// @notice Encrypts and authenticates the entire `KemKeySet` (including `Primary`, `DecryptOnly`,
    ///         and `Revoked` tombstones) into an `AES-256-GCM` sealed byte blob protected by `kek`.
    /// @dev Layout: `["CSKS" (4B) || version (1B) || nonce (12B) || aes_256_gcm_ct_and_tag]`.
    ///      The 17-byte header is authenticated as AEAD AAD and transient plaintext JSON is zeroized on drop.
    /// @param kek 256-bit Key Encryption Key wrapped in `SecretBytes<32>`.
    /// @param backend Hexagonal `CryptoBackend` executing `AES-256-GCM`.
    /// @return Sealed binary blob safe for storage in databases, object stores, or disk.
    pub fn to_sealed_bytes(
        &self,
        kek: &SecretBytes<32>,
        backend: &dyn CryptoBackend,
    ) -> Result<Vec<u8>, PolicyError> {
        let mut entries = Vec::with_capacity(self.entries.len());
        for (&kid, entry) in &self.entries {
            let status_str = match entry.status {
                KeyStatus::Primary => "primary",
                KeyStatus::DecryptOnly => "decrypt_only",
                KeyStatus::Revoked => "revoked",
            };
            let tagged_sk_b64 = entry
                .tagged_sk
                .as_ref()
                .map(|sk| encode_base64(sk.as_slice()));
            entries.push(PersistedKeyEntry {
                key_id_hex: kid.to_hex(),
                status: status_str.to_owned(),
                tagged_pk_b64: encode_base64(&entry.tagged_pk),
                tagged_sk_b64,
            });
        }
        let mut payload = PersistedKeySetPayload {
            version: SEALED_KEYSET_VERSION,
            primary_key_id_hex: self.primary.map(|k| k.to_hex()),
            entries,
        };
        let ser_res = serde_json::to_vec(&payload);
        for entry in &mut payload.entries {
            if let Some(ref mut sk_b64) = entry.tagged_sk_b64 {
                zeroize::Zeroize::zeroize(sk_b64);
            }
        }
        let plaintext = Zeroizing::new(ser_res?);

        let mut nonce = [0u8; AeadSuite::NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| CryptoError::EntropyFailure)?;

        let mut header = [0u8; SEALED_KEYSET_HEADER_LEN];
        header[..4].copy_from_slice(&SEALED_KEYSET_MAGIC);
        header[4] = SEALED_KEYSET_VERSION;
        header[5..17].copy_from_slice(&nonce);

        let ct = backend.seal(AeadSuite::Aes256Gcm, kek, &nonce, &header, &plaintext)?;
        let mut out = Vec::with_capacity(SEALED_KEYSET_HEADER_LEN + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// @notice Decrypts, authenticates, and reconstructs a `KemKeySet` from a sealed byte blob produced by `to_sealed_bytes`.
    /// @dev Verifies `"CSKS"` magic, version, AEAD tag, and every key's `WireHeader` framing.
    ///      Transient plaintext JSON is wrapped in `SecretVec` and zeroized immediately on return.
    /// @param sealed Serialized encrypted keyset blob.
    /// @param kek 256-bit Key Encryption Key matching the one used during sealing.
    /// @param backend Hexagonal `CryptoBackend` executing `AES-256-GCM`.
    /// @return Restored `KemKeySet` preserving primary, rollover, and revocation states.
    pub fn from_sealed_bytes(
        sealed: &[u8],
        kek: &SecretBytes<32>,
        backend: &dyn CryptoBackend,
    ) -> Result<Self, PolicyError> {
        if sealed.len() < SEALED_KEYSET_HEADER_LEN + AeadSuite::TAG_LEN {
            return Err(PolicyError::InvalidWireHeader);
        }
        if sealed[..4] != SEALED_KEYSET_MAGIC || sealed[4] != SEALED_KEYSET_VERSION {
            return Err(PolicyError::InvalidWireHeader);
        }
        let header = &sealed[..SEALED_KEYSET_HEADER_LEN];
        let mut nonce = [0u8; AeadSuite::NONCE_LEN];
        nonce.copy_from_slice(&sealed[5..17]);
        let ct = &sealed[SEALED_KEYSET_HEADER_LEN..];

        let plaintext = backend.open(AeadSuite::Aes256Gcm, kek, &nonce, header, ct)?;
        let mut payload: PersistedKeySetPayload = serde_json::from_slice(plaintext.as_slice())?;
        if payload.version != SEALED_KEYSET_VERSION {
            for item in &mut payload.entries {
                if let Some(ref mut sk) = item.tagged_sk_b64 {
                    zeroize::Zeroize::zeroize(sk);
                }
            }
            return Err(PolicyError::InvalidWireHeader);
        }

        let mut ks = Self::new();
        let mut primary_count = 0usize;
        let parse_res = (|| -> Result<(), PolicyError> {
            for item in &mut payload.entries {
                let kid = KeyId::from_hex(&item.key_id_hex)?;
                if ks.entries.contains_key(&kid) {
                    return Err(PolicyError::InvalidWireHeader);
                }
                let status = match item.status.as_str() {
                    "primary" => {
                        primary_count += 1;
                        KeyStatus::Primary
                    }
                    "decrypt_only" => KeyStatus::DecryptOnly,
                    "revoked" => KeyStatus::Revoked,
                    _ => return Err(PolicyError::InvalidWireHeader),
                };
                if primary_count > 1 {
                    return Err(PolicyError::InvalidWireHeader);
                }
                let tagged_pk = decode_base64(&item.tagged_pk_b64)?;
                let (pk_hdr, raw_pk) = WireHeader::decode(&tagged_pk)?;
                let suite = KemSuite::from_wire_id(pk_hdr.suite_id)
                    .ok_or(PolicyError::InvalidWireHeader)?;
                if raw_pk.len() != suite.public_key_len() {
                    return Err(PolicyError::Crypto(CryptoError::InvalidKey));
                }

                let tagged_sk = match (status, item.tagged_sk_b64.as_ref()) {
                    (KeyStatus::Revoked, _) => None,
                    (_, Some(sk_b64)) => {
                        let secret = SecretVec::new(decode_base64(sk_b64)?);
                        let (sk_hdr, raw_sk) = WireHeader::decode(secret.as_slice())?;
                        if sk_hdr.suite_id != pk_hdr.suite_id
                            || raw_sk.len() != suite.secret_key_len()
                        {
                            return Err(PolicyError::Crypto(CryptoError::InvalidKey));
                        }
                        Some(secret)
                    }
                    (_, None) => return Err(PolicyError::Crypto(CryptoError::InvalidKey)),
                };

                ks.entries.insert(
                    kid,
                    KemKeyEntry {
                        suite,
                        status,
                        tagged_pk,
                        tagged_sk,
                    },
                );
            }

            match payload.primary_key_id_hex.as_ref() {
                Some(primary_hex) => {
                    let pid = KeyId::from_hex(primary_hex)?;
                    match ks.entries.get(&pid) {
                        Some(entry) if entry.status == KeyStatus::Primary && primary_count == 1 => {
                            ks.primary = Some(pid);
                        }
                        _ => return Err(PolicyError::InvalidWireHeader),
                    }
                }
                None if primary_count == 0 => {}
                None => return Err(PolicyError::InvalidWireHeader),
            }
            Ok(())
        })();

        for item in &mut payload.entries {
            if let Some(ref mut sk) = item.tagged_sk_b64 {
                zeroize::Zeroize::zeroize(sk);
            }
        }
        parse_res?;
        Ok(ks)
    }

    /// @notice Atomically saves an encrypted `KemKeySet` to disk using a temporary file and rename.
    /// @dev Supports seamless KEK rotation by loading with an old KEK and saving with a new KEK.
    /// @param path Destination filesystem path for the sealed keyset file.
    /// @param kek 256-bit Key Encryption Key wrapped in `SecretBytes<32>`.
    /// @param backend Hexagonal `CryptoBackend` executing `AES-256-GCM`.
    /// @return `Ok(())` on atomic persistence, or `Err(PolicyError)`.
    pub fn save_sealed(
        &self,
        path: impl AsRef<Path>,
        kek: &SecretBytes<32>,
        backend: &dyn CryptoBackend,
    ) -> Result<(), PolicyError> {
        use std::io::Write;
        let path = path.as_ref();
        let sealed = self.to_sealed_bytes(kek, backend)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = std::path::PathBuf::from(tmp_os);
        {
            let mut file = fs::File::create(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&sealed)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// @notice Loads and decrypts a `KemKeySet` previously persisted with `save_sealed`.
    /// @param path Filesystem path to the sealed keyset file.
    /// @param kek 256-bit Key Encryption Key wrapped in `SecretBytes<32>`.
    /// @param backend Hexagonal `CryptoBackend` executing `AES-256-GCM`.
    /// @return Restored `KemKeySet`, or `Err(PolicyError)`.
    pub fn load_sealed(
        path: impl AsRef<Path>,
        kek: &SecretBytes<32>,
        backend: &dyn CryptoBackend,
    ) -> Result<Self, PolicyError> {
        let bytes = fs::read(path)?;
        Self::from_sealed_bytes(&bytes, kek, backend)
    }

    /// @notice Seals this `KemKeySet` into `"CSKS"` bytes using a 32-byte KEK slice and the default active backend.
    /// @dev Copies `kek_bytes` into a zeroizing `SecretBytes<32>` for multi-language FFI/binding callers.
    pub fn to_sealed_bytes_auto(&self, kek_bytes: &[u8]) -> Result<Vec<u8>, PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "kem_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        self.to_sealed_bytes(&kek, backend.as_ref())
    }

    /// @notice Restores a `KemKeySet` from `"CSKS"` bytes using a 32-byte KEK slice and the default active backend.
    pub fn from_sealed_bytes_auto(sealed: &[u8], kek_bytes: &[u8]) -> Result<Self, PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "kem_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        Self::from_sealed_bytes(sealed, &kek, backend.as_ref())
    }

    /// @notice Atomically saves an encrypted `"CSKS"` keyset file (`0600` on Unix) using a 32-byte KEK slice.
    pub fn save_sealed_auto(
        &self,
        path: impl AsRef<Path>,
        kek_bytes: &[u8],
    ) -> Result<(), PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "kem_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        self.save_sealed(path, &kek, backend.as_ref())
    }

    /// @notice Loads and decrypts an encrypted `"CSKS"` keyset file using a 32-byte KEK slice.
    pub fn load_sealed_auto(
        path: impl AsRef<Path>,
        kek_bytes: &[u8],
    ) -> Result<Self, PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "kem_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        Self::load_sealed(path, &kek, backend.as_ref())
    }
}

