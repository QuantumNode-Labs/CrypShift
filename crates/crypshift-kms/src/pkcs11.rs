//! @title Native OASIS PKCS#11 v2.40 Hardware HSM Connector
//! @author CrypShift Contributors
//! @notice Implements `KmsWrapPort` directly against hardware HSMs and PKCS#11 v2.40 modules
//!         (Thales Luna, AWS CloudHSM PKCS#11, Entrust nShield, YubiHSM2, SoftHSMv2) via the
//!         audited `cryptoki` C-ABI driver (`C_Initialize`, `C_OpenSession`, `C_Login`,
//!         `C_FindObjects`, `C_GenerateKey`, `C_Encrypt`/`C_Decrypt` `CKM_AES_GCM`, and
//!         `C_WrapKey`/`C_UnwrapKey` `CKM_AES_KEY_WRAP_PAD`).
//! @custom:security Strictly `#![forbid(unsafe_code)]` at the crate boundary. Master wrapping keys
//!                  are provisioned inside the HSM with `CKA_TOKEN = true`, `CKA_PRIVATE = true`,
//!                  `CKA_SENSITIVE = true`, and `CKA_EXTRACTABLE = false`. All PINs and unwrapped
//!                  32-byte KEKs are held in zeroizing memory and redacted from `Debug`.

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as Pkcs11Error, RvError};
use cryptoki::mechanism::{Mechanism, aead::GcmParams};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::{AuthPin, Ulong};
use crypshift_core::{CryptoError, KmsWrapPort, SecretBytes};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use zeroize::{Zeroize, Zeroizing};

/// @notice OASIS PKCS#11 mechanism constant for AES-GCM (`CKM_AES_GCM`).
pub const CKM_AES_GCM: u64 = 0x0000_1087;

/// @notice OASIS PKCS#11 mechanism constant for AES Key Wrap with Padding (`CKM_AES_KEY_WRAP_PAD`, RFC 5649).
pub const CKM_AES_KEY_WRAP_PAD: u64 = 0x0000_210A;

const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const KEK_LEN: usize = 32;

/// @notice Process-wide registry of initialized PKCS#11 shared libraries (`.so` / `.dylib` / `.dll`).
/// @dev OASIS PKCS#11 `C_Initialize` / `C_Finalize` are process-global per loaded module. Caching
///      initialized `Pkcs11` handles behind a mutex prevents premature `C_Finalize` across threads
///      and serializes session login/logout transitions safely across vendor C drivers.
static PKCS11_MODULES: OnceLock<Mutex<BTreeMap<PathBuf, Pkcs11>>> = OnceLock::new();

fn module_registry() -> &'static Mutex<BTreeMap<PathBuf, Pkcs11>> {
    PKCS11_MODULES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn with_pkcs11_module<R, F>(module_path: &Path, op: F) -> Result<R, CryptoError>
where
    F: FnOnce(&Pkcs11) -> Result<R, CryptoError>,
{
    if !module_path.exists() {
        return Err(CryptoError::BackendFailure);
    }
    let canonical = fs::canonicalize(module_path).unwrap_or_else(|_| module_path.to_path_buf());
    let mut guard = module_registry()
        .lock()
        .map_err(|_| CryptoError::BackendFailure)?;

    if !guard.contains_key(&canonical) {
        let client = Pkcs11::new(&canonical).map_err(|_| CryptoError::BackendFailure)?;
        match client.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(_) => return Err(CryptoError::BackendFailure),
        }
        guard.insert(canonical.clone(), client);
    }

    let client = guard.get(&canonical).ok_or(CryptoError::BackendFailure)?;
    op(client)
}

/// @notice Hardware key-wrapping mechanism executed inside the PKCS#11 HSM token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pkcs11Mechanism {
    /// Authenticated `CKM_AES_GCM` (`C_Encrypt` / `C_Decrypt`) with a 96-bit CSPRNG IV,
    /// 128-bit authentication tag, and `(slot, token_label, key_label)` AAD binding.
    AesGcm,
    /// RFC 5649 `CKM_AES_KEY_WRAP_PAD` (`C_WrapKey` / `C_UnwrapKey`) via transient
    /// session-only (`CKA_TOKEN = false`) `CKO_SECRET_KEY` handles.
    AesKeyWrapPad,
}

impl Pkcs11Mechanism {
    /// @notice Returns the numeric OASIS PKCS#11 `CK_MECHANISM_TYPE` identifier.
    pub const fn raw_id(self) -> u64 {
        match self {
            Self::AesGcm => CKM_AES_GCM,
            Self::AesKeyWrapPad => CKM_AES_KEY_WRAP_PAD,
        }
    }
}

/// @notice Configuration identifying a native PKCS#11 HSM shared library, slot, token, and wrapping key.
#[derive(Clone)]
pub struct Pkcs11Config {
    /// Filesystem path to the vendor PKCS#11 module (e.g. `/usr/lib/softhsm/libsofthsm2.so`).
    pub module_path: String,
    /// Optional explicit PKCS#11 slot ID; when `None`, discovers the initialized slot matching `token_label`.
    pub slot_id: Option<u64>,
    /// PKCS#11 token label (`CK_TOKEN_INFO.label`).
    pub token_label: String,
    /// Master wrapping key `CKA_LABEL` stored inside the HSM token.
    pub key_label: String,
    /// PKCS#11 `CKU_USER` PIN (zeroized on drop and redacted in `Debug`).
    pub user_pin: Zeroizing<String>,
    /// Wrapping mechanism executed on the HSM (`AesGcm` by default).
    pub mechanism: Pkcs11Mechanism,
}

impl std::fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("module_path", &self.module_path)
            .field("slot_id", &self.slot_id)
            .field("token_label", &self.token_label)
            .field("key_label", &self.key_label)
            .field("user_pin", &"[REDACTED]")
            .field("mechanism", &self.mechanism)
            .finish()
    }
}

impl Pkcs11Config {
    /// @notice Builds a native PKCS#11 HSM configuration defaulting to `Pkcs11Mechanism::AesGcm`.
    /// @param module_path Filesystem path to vendor PKCS#11 `.so` / `.dylib` / `.dll`.
    /// @param slot_id Optional explicit HSM slot ID (`None` resolves by `token_label`).
    /// @param token_label HSM token label string.
    /// @param key_label Master wrapping key `CKA_LABEL`.
    /// @param user_pin PKCS#11 `CKU_USER` PIN.
    pub fn new(
        module_path: impl Into<String>,
        slot_id: Option<u64>,
        token_label: impl Into<String>,
        key_label: impl Into<String>,
        user_pin: impl Into<String>,
    ) -> Self {
        Self {
            module_path: module_path.into(),
            slot_id,
            token_label: token_label.into(),
            key_label: key_label.into(),
            user_pin: Zeroizing::new(user_pin.into()),
            mechanism: Pkcs11Mechanism::AesGcm,
        }
    }

    /// @notice Overrides the PKCS#11 wrapping mechanism (`AesGcm` or `AesKeyWrapPad`).
    pub fn with_mechanism(mut self, mechanism: Pkcs11Mechanism) -> Self {
        self.mechanism = mechanism;
        self
    }
}

/// @notice Native OASIS PKCS#11 v2.40 HSM adapter implementing `KmsWrapPort`.
#[derive(Clone)]
pub struct Pkcs11HsmAdapter {
    config: Pkcs11Config,
}

impl std::fmt::Debug for Pkcs11HsmAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11HsmAdapter")
            .field("config", &self.config)
            .finish()
    }
}

impl Pkcs11HsmAdapter {
    /// @notice Constructs a native PKCS#11 HSM adapter backed by a real PKCS#11 C-ABI shared module.
    pub fn new(config: Pkcs11Config) -> Self {
        Self { config }
    }

    /// @notice Constructs a `Pkcs11HsmAdapter` from environment variables:
    ///         `CRYPSHIFT_PKCS11_MODULE`, `CRYPSHIFT_PKCS11_TOKEN_LABEL`,
    ///         `CRYPSHIFT_PKCS11_KEY_LABEL`, `CRYPSHIFT_PKCS11_USER_PIN`,
    ///         and optional `CRYPSHIFT_PKCS11_SLOT_ID` / `CRYPSHIFT_PKCS11_MECHANISM`
    ///         (`"aes-gcm"` or `"aes-key-wrap-pad"`).
    pub fn from_env() -> Result<Self, CryptoError> {
        let module_path =
            std::env::var("CRYPSHIFT_PKCS11_MODULE").map_err(|_| CryptoError::InvalidKey)?;
        let token_label =
            std::env::var("CRYPSHIFT_PKCS11_TOKEN_LABEL").map_err(|_| CryptoError::InvalidKey)?;
        let key_label =
            std::env::var("CRYPSHIFT_PKCS11_KEY_LABEL").map_err(|_| CryptoError::InvalidKey)?;
        let user_pin = Zeroizing::new(
            std::env::var("CRYPSHIFT_PKCS11_USER_PIN").map_err(|_| CryptoError::InvalidKey)?,
        );
        let slot_id = match std::env::var("CRYPSHIFT_PKCS11_SLOT_ID") {
            Ok(s) if !s.trim().is_empty() => {
                Some(s.trim().parse::<u64>().map_err(|_| CryptoError::InvalidKey)?)
            }
            _ => None,
        };
        let mechanism = match std::env::var("CRYPSHIFT_PKCS11_MECHANISM") {
            Ok(m) if m.eq_ignore_ascii_case("aes-key-wrap-pad") => Pkcs11Mechanism::AesKeyWrapPad,
            Ok(m) if m.eq_ignore_ascii_case("aes-gcm") || m.trim().is_empty() => {
                Pkcs11Mechanism::AesGcm
            }
            Ok(_) => return Err(CryptoError::InvalidKey),
            Err(_) => Pkcs11Mechanism::AesGcm,
        };
        if module_path.trim().is_empty()
            || token_label.trim().is_empty()
            || key_label.trim().is_empty()
        {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self::new(
            Pkcs11Config::new(
                module_path,
                slot_id,
                token_label,
                key_label,
                user_pin.as_str(),
            )
            .with_mechanism(mechanism),
        ))
    }

    /// @notice Returns the redacted PKCS#11 configuration reference.
    pub fn config(&self) -> &Pkcs11Config {
        &self.config
    }

    /// @notice Initializes an uninitialized PKCS#11 HSM slot (`C_InitToken` + `C_InitPIN`) via
    ///         pure OASIS PKCS#11 C-ABI and returns the resulting active slot ID.
    /// @param module_path Path to the PKCS#11 shared library (`.so` / `.dylib` / `.dll`).
    /// @param slot_id Optional explicit target slot ID; when `None`, selects an uninitialized slot.
    /// @param token_label Token label (`<= 32` UTF-8 bytes per PKCS#11 `CK_TOKEN_INFO`).
    /// @param so_pin Security Officer (`CKU_SO`) PIN.
    /// @param user_pin Normal user (`CKU_USER`) PIN to initialize on the token.
    pub fn initialize_blank_token(
        module_path: impl AsRef<Path>,
        slot_id: Option<u64>,
        token_label: &str,
        so_pin: &str,
        user_pin: &str,
    ) -> Result<u64, CryptoError> {
        if token_label.is_empty()
            || token_label.len() > 32
            || so_pin.is_empty()
            || user_pin.is_empty()
        {
            return Err(CryptoError::InvalidKey);
        }
        with_pkcs11_module(module_path.as_ref(), |client| {
            let target_slot = if let Some(id) = slot_id {
                Slot::try_from(id).map_err(|_| CryptoError::InvalidKey)?
            } else {
                let slots = client
                    .get_slots_with_token()
                    .or_else(|_| client.get_all_slots())
                    .map_err(|_| CryptoError::BackendFailure)?;
                let mut chosen = None;
                for s in &slots {
                    if let Ok(info) = client.get_token_info(*s) {
                        if !info.token_initialized() || info.label() == token_label {
                            chosen = Some(*s);
                            break;
                        }
                    }
                }
                chosen
                    .or_else(|| slots.first().copied())
                    .ok_or(CryptoError::BackendFailure)?
            };

            let so_auth = AuthPin::new(so_pin.into());
            let user_auth = AuthPin::new(user_pin.into());
            client
                .init_token(target_slot, &so_auth, token_label)
                .map_err(|_| CryptoError::BackendFailure)?;

            // Re-resolve by token label because HSMs such as SoftHSMv2 reassign slot IDs upon C_InitToken.
            let active_slot = resolve_slot(client, None, token_label)?;
            let session = client
                .open_rw_session(active_slot)
                .map_err(|_| CryptoError::BackendFailure)?;
            login_session(&session, UserType::So, &so_auth)?;
            let pin_res = session
                .init_pin(&user_auth)
                .map_err(|_| CryptoError::BackendFailure);
            let _ = session.logout();
            pin_res?;
            Ok(active_slot.id())
        })
    }

    /// @notice Generates a hardware/token-resident, non-extractable 256-bit AES master wrapping key
    ///         (`CKO_SECRET_KEY`, `CKK_AES`, `CKA_SENSITIVE = true`, `CKA_EXTRACTABLE = false`) inside
    ///         the HSM token if no key with `key_label` exists yet.
    /// @return `Ok(true)` if a new master key was generated inside the HSM, or `Ok(false)` if it already existed.
    pub fn provision_aes256_wrapping_key(&self) -> Result<bool, CryptoError> {
        with_pkcs11_module(Path::new(&self.config.module_path), |client| {
            let slot = resolve_slot(client, self.config.slot_id, &self.config.token_label)?;
            let session = client
                .open_rw_session(slot)
                .map_err(|_| CryptoError::BackendFailure)?;
            let user_auth = AuthPin::new(self.config.user_pin.as_str().into());
            login_session(&session, UserType::User, &user_auth)?;

            let result = (|| -> Result<bool, CryptoError> {
                let existing = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::SECRET_KEY),
                        Attribute::KeyType(KeyType::AES),
                        Attribute::Label(self.config.key_label.as_bytes().to_vec()),
                    ])
                    .map_err(|_| CryptoError::BackendFailure)?;
                if !existing.is_empty() {
                    return Ok(false);
                }

                let template = [
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sensitive(true),
                    Attribute::Extractable(false),
                    Attribute::Encrypt(true),
                    Attribute::Decrypt(true),
                    Attribute::Wrap(true),
                    Attribute::Unwrap(true),
                    Attribute::ValueLen(Ulong::new(KEK_LEN as u64)),
                    Attribute::Label(self.config.key_label.as_bytes().to_vec()),
                ];
                session
                    .generate_key(&Mechanism::AesKeyGen, &template)
                    .map_err(|_| CryptoError::BackendFailure)?;
                Ok(true)
            })();

            let _ = session.logout();
            result
        })
    }

    fn token_aad(&self, resolved_slot_id: u64) -> Vec<u8> {
        format!(
            "pkcs11-v1|slot={resolved_slot_id}|token={}|label={}|mech={:#x}",
            self.config.token_label,
            self.config.key_label,
            self.config.mechanism.raw_id()
        )
        .into_bytes()
    }
}

fn resolve_slot(
    client: &Pkcs11,
    explicit_slot: Option<u64>,
    expected_token_label: &str,
) -> Result<Slot, CryptoError> {
    if let Some(id) = explicit_slot {
        let slot = Slot::try_from(id).map_err(|_| CryptoError::InvalidKey)?;
        let info = client
            .get_token_info(slot)
            .map_err(|_| CryptoError::InvalidKey)?;
        if !info.token_initialized() {
            return Err(CryptoError::InvalidKey);
        }
        if !expected_token_label.is_empty() && info.label() != expected_token_label {
            return Err(CryptoError::InvalidKey);
        }
        return Ok(slot);
    }

    if expected_token_label.is_empty() {
        return Err(CryptoError::InvalidKey);
    }
    let slots = client
        .get_slots_with_initialized_token()
        .map_err(|_| CryptoError::BackendFailure)?;
    for slot in slots {
        if let Ok(info) = client.get_token_info(slot) {
            if info.label() == expected_token_label {
                return Ok(slot);
            }
        }
    }
    Err(CryptoError::InvalidKey)
}

fn login_session(session: &Session, user_type: UserType, pin: &AuthPin) -> Result<(), CryptoError> {
    match session.login(user_type, Some(pin)) {
        Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(()),
        Err(_) => Err(CryptoError::InvalidKey),
    }
}

fn find_unique_wrapping_key(session: &Session, key_label: &str) -> Result<ObjectHandle, CryptoError> {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::Label(key_label.as_bytes().to_vec()),
        ])
        .map_err(|_| CryptoError::BackendFailure)?;
    if handles.len() != 1 {
        return Err(CryptoError::InvalidKey);
    }
    Ok(handles[0])
}

impl KmsWrapPort for Pkcs11HsmAdapter {
    /// @notice Returns the provider identifier `"pkcs11-hsm"`.
    fn provider_name(&self) -> &'static str {
        "pkcs11-hsm"
    }

    /// @notice Wraps a 32-byte KEK inside the hardware/PKCS#11 HSM token using `CKM_AES_GCM` or `CKM_AES_KEY_WRAP_PAD`.
    fn wrap_kek(&self, kek: &SecretBytes<32>) -> Result<Vec<u8>, CryptoError> {
        with_pkcs11_module(Path::new(&self.config.module_path), |client| {
            let slot = resolve_slot(client, self.config.slot_id, &self.config.token_label)?;
            let session = client
                .open_rw_session(slot)
                .map_err(|_| CryptoError::BackendFailure)?;
            let user_auth = AuthPin::new(self.config.user_pin.as_str().into());
            login_session(&session, UserType::User, &user_auth)?;

            let result = (|| -> Result<Vec<u8>, CryptoError> {
                let wrapping_key = find_unique_wrapping_key(&session, &self.config.key_label)?;
                match self.config.mechanism {
                    Pkcs11Mechanism::AesGcm => {
                        let mut iv = [0u8; GCM_IV_LEN];
                        getrandom::getrandom(&mut iv).map_err(|_| CryptoError::EntropyFailure)?;
                        let aad = self.token_aad(slot.id());
                        let gcm = GcmParams::new(&mut iv, &aad, Ulong::new((GCM_TAG_LEN * 8) as u64))
                            .map_err(|_| CryptoError::BackendFailure)?;
                        let ct_and_tag = session
                            .encrypt(&Mechanism::AesGcm(gcm), wrapping_key, kek.as_slice())
                            .map_err(|_| CryptoError::BackendFailure)?;
                        let mut out = Vec::with_capacity(GCM_IV_LEN + ct_and_tag.len());
                        out.extend_from_slice(&iv);
                        out.extend_from_slice(&ct_and_tag);
                        Ok(out)
                    }
                    Pkcs11Mechanism::AesKeyWrapPad => {
                        let mut raw_val = kek.as_slice().to_vec();
                        let temp_template = [
                            Attribute::Class(ObjectClass::SECRET_KEY),
                            Attribute::KeyType(KeyType::AES),
                            Attribute::Token(false),
                            Attribute::Private(true),
                            Attribute::Extractable(true),
                            Attribute::Value(raw_val.clone()),
                        ];
                        raw_val.zeroize();
                        let temp_obj = session
                            .create_object(&temp_template)
                            .map_err(|_| CryptoError::BackendFailure)?;
                        let wrapped_res = session
                            .wrap_key(&Mechanism::AesKeyWrapPad, wrapping_key, temp_obj)
                            .map_err(|_| CryptoError::BackendFailure);
                        let _ = session.destroy_object(temp_obj);
                        wrapped_res
                    }
                }
            })();

            let _ = session.logout();
            result
        })
    }

    /// @notice Unwraps a wrapped KEK inside the hardware/PKCS#11 HSM token back into `SecretBytes<32>`.
    fn unwrap_kek(&self, wrapped_kek: &[u8]) -> Result<SecretBytes<32>, CryptoError> {
        let raw_kek: Zeroizing<Vec<u8>> =
            with_pkcs11_module(Path::new(&self.config.module_path), |client| {
                let slot = resolve_slot(client, self.config.slot_id, &self.config.token_label)?;
                let session = client
                    .open_rw_session(slot)
                    .map_err(|_| CryptoError::DecapsulationFailed)?;
                let user_auth = AuthPin::new(self.config.user_pin.as_str().into());
                login_session(&session, UserType::User, &user_auth)
                    .map_err(|_| CryptoError::DecapsulationFailed)?;

                let result = (|| -> Result<Zeroizing<Vec<u8>>, CryptoError> {
                    let wrapping_key = find_unique_wrapping_key(&session, &self.config.key_label)
                        .map_err(|_| CryptoError::DecapsulationFailed)?;
                    match self.config.mechanism {
                        Pkcs11Mechanism::AesGcm => {
                            let expected_len = GCM_IV_LEN + KEK_LEN + GCM_TAG_LEN;
                            if wrapped_kek.len() != expected_len {
                                return Err(CryptoError::InvalidLength {
                                    context: "pkcs11-aes-gcm-wrapped-kek",
                                    expected: expected_len,
                                    actual: wrapped_kek.len(),
                                });
                            }
                            let (iv_slice, ct_and_tag) = wrapped_kek.split_at(GCM_IV_LEN);
                            let mut iv = [0u8; GCM_IV_LEN];
                            iv.copy_from_slice(iv_slice);
                            let aad = self.token_aad(slot.id());
                            let gcm =
                                GcmParams::new(&mut iv, &aad, Ulong::new((GCM_TAG_LEN * 8) as u64))
                                    .map_err(|_| CryptoError::DecapsulationFailed)?;
                            let pt = session
                                .decrypt(&Mechanism::AesGcm(gcm), wrapping_key, ct_and_tag)
                                .map_err(|_| CryptoError::DecapsulationFailed)?;
                            Ok(Zeroizing::new(pt))
                        }
                        Pkcs11Mechanism::AesKeyWrapPad => {
                            if wrapped_kek.len() < KEK_LEN + 8 {
                                return Err(CryptoError::InvalidLength {
                                    context: "pkcs11-aes-kwp-wrapped-kek",
                                    expected: KEK_LEN + 8,
                                    actual: wrapped_kek.len(),
                                });
                            }
                            let unwrap_template = [
                                Attribute::Class(ObjectClass::SECRET_KEY),
                                Attribute::KeyType(KeyType::AES),
                                Attribute::Token(false),
                                Attribute::Private(true),
                                Attribute::Sensitive(false),
                                Attribute::Extractable(true),
                            ];
                            let temp_obj = session
                                .unwrap_key(
                                    &Mechanism::AesKeyWrapPad,
                                    wrapping_key,
                                    wrapped_kek,
                                    &unwrap_template,
                                )
                                .map_err(|_| CryptoError::DecapsulationFailed)?;
                            let attrs_res =
                                session.get_attributes(temp_obj, &[AttributeType::Value]);
                            let _ = session.destroy_object(temp_obj);
                            let mut attrs =
                                attrs_res.map_err(|_| CryptoError::DecapsulationFailed)?;
                            match attrs.pop() {
                                Some(Attribute::Value(mut val)) => {
                                    let out = Zeroizing::new(val.clone());
                                    val.zeroize();
                                    Ok(out)
                                }
                                _ => Err(CryptoError::DecapsulationFailed),
                            }
                        }
                    }
                })();

                let _ = session.logout();
                result
            })?;

        if raw_kek.len() != KEK_LEN {
            return Err(CryptoError::InvalidLength {
                context: "pkcs11-unwrapped-kek",
                expected: KEK_LEN,
                actual: raw_kek.len(),
            });
        }
        let mut arr = [0u8; KEK_LEN];
        arr.copy_from_slice(&raw_kek);
        let secret = SecretBytes::new(arr);
        arr.zeroize();
        Ok(secret)
    }
}
