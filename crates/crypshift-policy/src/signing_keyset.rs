//! @title CrypShift Multi-Key Signing Lifecycle Container and Public Trust Bundle
//! @author CrypShift Contributors
//! @notice Provides `SigningKeySet`, `SigningKeyStatus`, `PublicTrustBundle`, and `SignatureHeaderV2`
//!         for zero-downtime digital signature rotation, JWKS-style public verification distribution,
//!         and encrypted keyset persistence (`"CSSK"`).
//! @custom:security Enforces `#![forbid(unsafe_code)]`. Secret signing seeds are stored in `SecretVec`,
//!                  immediately zeroized on `revoke()`, and never included in `PublicTrustBundle` or `Debug`.

#![forbid(unsafe_code)]

use crate::engine::PolicyEngine;
use crate::error::PolicyError;
use crate::pem::{decode_base64, encode_base64};
use crate::wire::{KeyId, WireHeader};
use crypshift_core::{AeadSuite, CryptoBackend, CryptoError, SecretBytes, SecretVec, SigSuite};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

/// @notice 4-byte ASCII magic header (`"CSSK"`) identifying an encrypted `SigningKeySet` blob.
const SEALED_SIGNING_KEYSET_MAGIC: [u8; 4] = *b"CSSK";
/// @notice Wire format version for encrypted `SigningKeySet` persistence (`0x01`).
const SEALED_SIGNING_KEYSET_VERSION: u8 = 0x01;
/// @notice Exact header length (`4B magic + 1B version + 12B nonce = 17B`), bound as AEAD AAD.
const SEALED_SIGNING_KEYSET_HEADER_LEN: usize = 4 + 1 + AeadSuite::NONCE_LEN;

/// @title SignatureHeaderV2
/// @notice 12-byte framing header for Version 2 `KeyId`-tagged digital signatures.
/// @dev Layout: `[b'C', b'S', 0x02, sig_suite_id (1B), key_id (8B)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureHeaderV2 {
    /// @notice Signature suite used to generate the signature.
    pub sig_suite: SigSuite,
    /// @notice 64-bit `KeyId` identifying the signing key for O(1) lookup in `PublicTrustBundle` / `SigningKeySet`.
    pub key_id: KeyId,
}

impl SignatureHeaderV2 {
    /// @notice Exact serialized byte length of `SignatureHeaderV2` (`4 + 8 = 12` bytes).
    pub const LEN: usize = 12;

    /// @notice Serializes `SignatureHeaderV2` into a 12-byte stack array.
    #[inline]
    #[must_use]
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = WireHeader::MAGIC[0];
        out[1] = WireHeader::MAGIC[1];
        out[2] = WireHeader::VERSION_V2;
        out[3] = self.sig_suite.wire_id();
        out[4..12].copy_from_slice(self.key_id.as_bytes());
        out
    }

    /// @notice Decodes a 12-byte `SignatureHeaderV2` from the prefix of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), PolicyError> {
        if bytes.len() < Self::LEN {
            return Err(PolicyError::InvalidWireHeader);
        }
        if bytes[0] != WireHeader::MAGIC[0]
            || bytes[1] != WireHeader::MAGIC[1]
            || bytes[2] != WireHeader::VERSION_V2
        {
            return Err(PolicyError::InvalidWireHeader);
        }
        let sig_suite = SigSuite::from_wire_id(bytes[3]).ok_or(PolicyError::InvalidWireHeader)?;
        let mut kid = [0u8; KeyId::LEN];
        kid.copy_from_slice(&bytes[4..12]);
        Ok((
            Self {
                sig_suite,
                key_id: KeyId::from_bytes(kid),
            },
            &bytes[Self::LEN..],
        ))
    }
}

/// @title SigningKeyStatus
/// @notice Lifecycle state of a signing key inside a `SigningKeySet` or `PublicTrustBundle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyStatus {
    /// @notice Active primary signing key used to issue new Version 2 signatures and accepted for verification.
    Primary,
    /// @notice Retired key retained during a rollover window strictly for verifying previously issued signatures.
    VerifyOnly,
    /// @notice Permanently revoked key whose secret seed has been zeroized and which is rejected for verification.
    Revoked,
}

/// @title SigningKeyMetadata
/// @notice Non-sensitive public inventory record describing a single signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SigningKeyMetadata {
    /// @notice Unique 64-bit key identifier embedded in Version 2 signatures.
    pub key_id: KeyId,
    /// @notice Cryptographic `SigSuite` associated with this keypair.
    pub suite: SigSuite,
    /// @notice Current lifecycle status (`Primary`, `VerifyOnly`, or `Revoked`).
    pub status: SigningKeyStatus,
}

/// @title PublicTrustKey
/// @notice Public-only verification key entry distributed inside a `PublicTrustBundle` (JWKS equivalent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicTrustKey {
    /// @notice 16-character lowercase hexadecimal `KeyId`.
    pub key_id: String,
    /// @notice Canonical `SigSuite` identifier string.
    pub suite: String,
    /// @notice Lifecycle status (`primary`, `verify_only`, or `revoked`).
    pub status: SigningKeyStatus,
    /// @notice Base64-encoded `WireHeader`-tagged public verification key.
    pub public_key_b64: String,
}

/// @title PublicTrustBundle
/// @notice Serializable public-only verification keyset (JWKS equivalent) safe to distribute to verifier microservices.
/// @dev Contains zero secret material; preserves `Revoked` tombstones so verifiers reject revoked keys with `PolicyError::KeyRevoked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicTrustBundle {
    /// @notice Bundle schema version (`"1.0"`).
    pub version: String,
    /// @notice Public verification key entries sorted by `KeyId`.
    pub keys: Vec<PublicTrustKey>,
}

impl PublicTrustBundle {
    /// @notice Serializes this `PublicTrustBundle` to pretty-printed JSON.
    pub fn to_json_string(&self) -> Result<String, PolicyError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// @notice Parses a `PublicTrustBundle` from JSON.
    pub fn from_json_str(json: &str) -> Result<Self, PolicyError> {
        let bundle: Self = serde_json::from_str(json)?;
        if bundle.version != "1.0" {
            return Err(PolicyError::UnsupportedSchemaVersion(bundle.version));
        }
        Ok(bundle)
    }

    /// @notice Resolves the `WireHeader`-tagged public verification key for `key_id`, enforcing revocation tombstones.
    pub(crate) fn public_key_for_verification(&self, key_id: KeyId) -> Result<Vec<u8>, PolicyError> {
        let hex = key_id.to_hex();
        let entry = self
            .keys
            .iter()
            .find(|k| k.key_id == hex)
            .ok_or_else(|| PolicyError::KeyNotFound {
                key_id: hex.clone(),
            })?;
        if entry.status == SigningKeyStatus::Revoked {
            return Err(PolicyError::KeyRevoked { key_id: hex });
        }
        decode_base64(&entry.public_key_b64)
    }
}

struct SigningKeyEntry {
    suite: SigSuite,
    status: SigningKeyStatus,
    tagged_pk: Vec<u8>,
    tagged_sk: Option<SecretVec>,
}

#[derive(Serialize, Deserialize)]
struct PersistedSigningEntry {
    key_id_hex: String,
    status: SigningKeyStatus,
    tagged_pk_b64: String,
    tagged_sk_b64: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct PersistedSigningPayload {
    version: u8,
    primary_key_id_hex: Option<String>,
    entries: Vec<PersistedSigningEntry>,
}

/// @title SigningKeySet
/// @notice Multi-key digital signature container governing key rotation, rollover verification,
///         public trust-bundle export, and cryptographic revocation.
pub struct SigningKeySet {
    entries: BTreeMap<KeyId, SigningKeyEntry>,
    primary: Option<KeyId>,
}

impl Default for SigningKeySet {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SigningKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeySet")
            .field("primary", &self.primary)
            .field("key_count", &self.entries.len())
            .field("keys", &self.list_keys())
            .finish()
    }
}

impl SigningKeySet {
    /// @notice Constructs an empty `SigningKeySet`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            primary: None,
        }
    }

    /// @notice Returns the total number of tracked keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// @notice Returns `true` when no signing keys are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// @notice Generates a new signing keypair under `engine`'s active policy, promotes it to `Primary`,
    ///         and demotes any previous primary key to `VerifyOnly`.
    pub fn generate_and_set_primary(
        &mut self,
        engine: &PolicyEngine,
    ) -> Result<KeyId, PolicyError> {
        let (tagged_pk, tagged_sk) = engine.generate_signing_keypair()?;
        let mut key_id = KeyId::generate()?;
        while self.entries.contains_key(&key_id) {
            key_id = KeyId::generate()?;
        }
        self.insert_key(key_id, tagged_pk, tagged_sk, SigningKeyStatus::Primary)?;
        Ok(key_id)
    }

    /// @notice Inserts a `WireHeader`-tagged signing keypair under `key_id` and `status`.
    pub fn insert_key(
        &mut self,
        key_id: KeyId,
        tagged_pk: Vec<u8>,
        tagged_sk: SecretVec,
        status: SigningKeyStatus,
    ) -> Result<(), PolicyError> {
        let (pk_hdr, raw_pk) = WireHeader::decode(&tagged_pk)?;
        let (sk_hdr, raw_sk) = WireHeader::decode(tagged_sk.as_slice())?;
        if pk_hdr.suite_id != sk_hdr.suite_id {
            return Err(PolicyError::Crypto(CryptoError::InvalidKey));
        }
        let suite = SigSuite::from_wire_id(pk_hdr.suite_id)
            .ok_or(PolicyError::InvalidWireHeader)?;
        if raw_pk.len() != suite.public_key_len() || raw_sk.len() != suite.secret_key_len() {
            return Err(PolicyError::Crypto(CryptoError::InvalidKey));
        }

        if status == SigningKeyStatus::Primary {
            if let Some(prev_id) = self.primary {
                if prev_id != key_id {
                    if let Some(prev) = self.entries.get_mut(&prev_id) {
                        if prev.status == SigningKeyStatus::Primary {
                            prev.status = SigningKeyStatus::VerifyOnly;
                        }
                    }
                }
            }
            self.primary = Some(key_id);
        } else if self.primary == Some(key_id) {
            self.primary = None;
        }

        let stored_sk = if status == SigningKeyStatus::Revoked {
            drop(tagged_sk);
            None
        } else {
            Some(tagged_sk)
        };

        self.entries.insert(
            key_id,
            SigningKeyEntry {
                suite,
                status,
                tagged_pk,
                tagged_sk: stored_sk,
            },
        );
        Ok(())
    }

    /// @notice Permanently revokes `key_id` and immediately zeroizes its secret seed in memory.
    pub fn revoke(&mut self, key_id: KeyId) -> Result<(), PolicyError> {
        let entry = self
            .entries
            .get_mut(&key_id)
            .ok_or_else(|| PolicyError::KeyNotFound {
                key_id: key_id.to_hex(),
            })?;
        entry.status = SigningKeyStatus::Revoked;
        entry.tagged_sk = None;
        if self.primary == Some(key_id) {
            self.primary = None;
        }
        Ok(())
    }

    /// @notice Returns the `KeyId` of the active `Primary` signing key, if any.
    #[must_use]
    pub fn primary_key_id(&self) -> Option<KeyId> {
        self.primary
    }

    /// @notice Returns the current `SigningKeyStatus` of `key_id`, if registered.
    #[must_use]
    pub fn status(&self, key_id: KeyId) -> Option<SigningKeyStatus> {
        self.entries.get(&key_id).map(|e| e.status)
    }

    /// @notice Returns a deterministic non-sensitive inventory of all keys in this keyset.
    #[must_use]
    pub fn list_keys(&self) -> Vec<SigningKeyMetadata> {
        self.entries
            .iter()
            .map(|(&key_id, entry)| SigningKeyMetadata {
                key_id,
                suite: entry.suite,
                status: entry.status,
            })
            .collect()
    }

    /// @notice Exports a public-only `PublicTrustBundle` safe for distribution to verifier services.
    #[must_use]
    pub fn export_public_trust_bundle(&self) -> PublicTrustBundle {
        let keys = self
            .entries
            .iter()
            .map(|(&kid, entry)| PublicTrustKey {
                key_id: kid.to_hex(),
                suite: entry.suite.as_str().to_owned(),
                status: entry.status,
                public_key_b64: encode_base64(&entry.tagged_pk),
            })
            .collect();
        PublicTrustBundle {
            version: "1.0".to_owned(),
            keys,
        }
    }

    /// @notice Internal helper returning `(primary_key_id, wire_tagged_secret_key)` for signing.
    pub(crate) fn primary_secret_key(&self) -> Result<(KeyId, &[u8]), PolicyError> {
        let id = self.primary.ok_or(PolicyError::NoPrimaryKey)?;
        let entry = self.entries.get(&id).ok_or(PolicyError::NoPrimaryKey)?;
        if entry.status != SigningKeyStatus::Primary {
            return Err(PolicyError::NoPrimaryKey);
        }
        let sk = entry
            .tagged_sk
            .as_ref()
            .map(SecretVec::as_slice)
            .ok_or(PolicyError::NoPrimaryKey)?;
        Ok((id, sk))
    }

    /// @notice Encrypts and authenticates the `SigningKeySet` into an `AES-256-GCM` `"CSSK"` blob.
    pub fn to_sealed_bytes(
        &self,
        kek: &SecretBytes<32>,
        backend: &dyn CryptoBackend,
    ) -> Result<Vec<u8>, PolicyError> {
        let entries = self
            .entries
            .iter()
            .map(|(&kid, entry)| PersistedSigningEntry {
                key_id_hex: kid.to_hex(),
                status: entry.status,
                tagged_pk_b64: encode_base64(&entry.tagged_pk),
                tagged_sk_b64: entry
                    .tagged_sk
                    .as_ref()
                    .map(|sk| encode_base64(sk.as_slice())),
            })
            .collect();
        let mut payload = PersistedSigningPayload {
            version: SEALED_SIGNING_KEYSET_VERSION,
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

        let mut header = [0u8; SEALED_SIGNING_KEYSET_HEADER_LEN];
        header[..4].copy_from_slice(&SEALED_SIGNING_KEYSET_MAGIC);
        header[4] = SEALED_SIGNING_KEYSET_VERSION;
        header[5..17].copy_from_slice(&nonce);

        let ct = backend.seal(AeadSuite::Aes256Gcm, kek, &nonce, &header, &plaintext)?;
        let mut out = Vec::with_capacity(SEALED_SIGNING_KEYSET_HEADER_LEN + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// @notice Decrypts and reconstructs a `SigningKeySet` from an encrypted `"CSSK"` blob.
    pub fn from_sealed_bytes(
        sealed: &[u8],
        kek: &SecretBytes<32>,
        backend: &dyn CryptoBackend,
    ) -> Result<Self, PolicyError> {
        if sealed.len() < SEALED_SIGNING_KEYSET_HEADER_LEN + AeadSuite::TAG_LEN {
            return Err(PolicyError::InvalidWireHeader);
        }
        if sealed[..4] != SEALED_SIGNING_KEYSET_MAGIC
            || sealed[4] != SEALED_SIGNING_KEYSET_VERSION
        {
            return Err(PolicyError::InvalidWireHeader);
        }
        let header = &sealed[..SEALED_SIGNING_KEYSET_HEADER_LEN];
        let mut nonce = [0u8; AeadSuite::NONCE_LEN];
        nonce.copy_from_slice(&sealed[5..17]);
        let ct = &sealed[SEALED_SIGNING_KEYSET_HEADER_LEN..];

        let plaintext = backend.open(AeadSuite::Aes256Gcm, kek, &nonce, header, ct)?;
        let mut payload: PersistedSigningPayload = serde_json::from_slice(plaintext.as_slice())?;
        if payload.version != SEALED_SIGNING_KEYSET_VERSION {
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
                if item.status == SigningKeyStatus::Primary {
                    primary_count += 1;
                    if primary_count > 1 {
                        return Err(PolicyError::InvalidWireHeader);
                    }
                }
                let tagged_pk = decode_base64(&item.tagged_pk_b64)?;
                let (pk_hdr, raw_pk) = WireHeader::decode(&tagged_pk)?;
                let suite = SigSuite::from_wire_id(pk_hdr.suite_id)
                    .ok_or(PolicyError::InvalidWireHeader)?;
                if raw_pk.len() != suite.public_key_len() {
                    return Err(PolicyError::Crypto(CryptoError::InvalidKey));
                }
                let tagged_sk = match (item.status, item.tagged_sk_b64.as_ref()) {
                    (SigningKeyStatus::Revoked, _) => None,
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
                    SigningKeyEntry {
                        suite,
                        status: item.status,
                        tagged_pk,
                        tagged_sk,
                    },
                );
            }

            match payload.primary_key_id_hex.as_ref() {
                Some(primary_hex) => {
                    let pid = KeyId::from_hex(primary_hex)?;
                    match ks.entries.get(&pid) {
                        Some(entry)
                            if entry.status == SigningKeyStatus::Primary && primary_count == 1 =>
                        {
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

    /// @notice Atomically persists an encrypted `SigningKeySet` to disk with owner-only `0600` permissions on Unix.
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

    /// @notice Loads and decrypts a `SigningKeySet` from disk.
    pub fn load_sealed(
        path: impl AsRef<Path>,
        kek: &SecretBytes<32>,
        backend: &dyn CryptoBackend,
    ) -> Result<Self, PolicyError> {
        let bytes = fs::read(path)?;
        Self::from_sealed_bytes(&bytes, kek, backend)
    }

    /// @notice Seals this `SigningKeySet` into `"CSSK"` bytes using a 32-byte KEK slice and the default active backend.
    pub fn to_sealed_bytes_auto(&self, kek_bytes: &[u8]) -> Result<Vec<u8>, PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "signing_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        self.to_sealed_bytes(&kek, backend.as_ref())
    }

    /// @notice Restores a `SigningKeySet` from `"CSSK"` bytes using a 32-byte KEK slice and the default active backend.
    pub fn from_sealed_bytes_auto(sealed: &[u8], kek_bytes: &[u8]) -> Result<Self, PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "signing_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        Self::from_sealed_bytes(sealed, &kek, backend.as_ref())
    }

    /// @notice Atomically saves an encrypted `"CSSK"` keyset file (`0600` on Unix) using a 32-byte KEK slice.
    pub fn save_sealed_auto(
        &self,
        path: impl AsRef<Path>,
        kek_bytes: &[u8],
    ) -> Result<(), PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "signing_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        self.save_sealed(path, &kek, backend.as_ref())
    }

    /// @notice Loads and decrypts an encrypted `"CSSK"` keyset file using a 32-byte KEK slice.
    pub fn load_sealed_auto(
        path: impl AsRef<Path>,
        kek_bytes: &[u8],
    ) -> Result<Self, PolicyError> {
        let kek = SecretBytes::<32>::try_from_slice(kek_bytes, "signing_keyset.kek")?;
        let backend = crypshift_core::resolve_backend(crypshift_core::BackendKind::Auto)?;
        Self::load_sealed(path, &kek, backend.as_ref())
    }
}

