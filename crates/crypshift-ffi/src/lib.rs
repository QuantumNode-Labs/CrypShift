//! @title CrypShift C-ABI Foreign Function Interface Adapter
//! @author CrypShift Contributors
//! @notice Exposes panic-safe `extern "C"` bindings for C, C++, and Go (`cgo`) native runtimes.
//! @dev Isolates all `unsafe` raw pointer conversions in the workspace to this single inbound hexagonal adapter.
//! @custom:security Wraps every FFI entrypoint in `catch_unwind` and mandates zeroizing deallocation via `crypshift_buffer_free_zeroize`.

use core::ffi::c_char;
use crypshift_core::{LegacyRsaOaepAlgorithm, LegacySignatureAlgorithm};
use crypshift_policy::{
    KemKeySet, KeyId, MigrationMetricsObserver, PolicyEngine, PolicyError, PublicTrustBundle,
    SignedPolicyBundle, SigningKeySet, TokenValidationOptions, ValidatedPolicy,
};
use std::ffi::CStr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use zeroize::Zeroize;

/// @title CrypShiftEngine
/// @notice Opaque C-ABI handle wrapping a thread-safe `PolicyEngine` and its runtime migration telemetry observer.
/// @dev Allocated on the Rust heap via `Box::into_raw` and reclaimed exclusively by `crypshift_engine_free`.
#[derive(Debug)]
pub struct CrypShiftEngine {
    /// @notice Underlying policy-governed cryptographic engine.
    inner: PolicyEngine,
    /// @notice Thread-safe runtime migration metrics observer.
    metrics: Arc<MigrationMetricsObserver>,
}

fn build_ffi_engine(inner: PolicyEngine) -> Result<CrypShiftEngine, PolicyError> {
    let metrics = Arc::new(MigrationMetricsObserver::new());
    inner.set_observer(Some(metrics.clone()))?;
    Ok(CrypShiftEngine { inner, metrics })
}

/// @title CrypShiftKemKeySet
/// @notice Opaque C-ABI handle wrapping a multi-key `KemKeySet` for zero-downtime key rotation and migration.
/// @dev Allocated via `crypshift_kem_keyset_new` and reclaimed exclusively by `crypshift_kem_keyset_free`.
#[derive(Debug)]
pub struct CrypShiftKemKeySet {
    /// @notice Underlying multi-key KEM container.
    inner: KemKeySet,
}

/// @title CrypShiftSigningKeySet
/// @notice Opaque C-ABI handle wrapping a multi-key `SigningKeySet` for zero-downtime signature rotation.
#[derive(Debug)]
pub struct CrypShiftSigningKeySet {
    /// @notice Underlying multi-key signing container.
    inner: SigningKeySet,
}

/// @title CrypShiftBuffer
/// @notice C-compatible (`#[repr(C)]`) owned byte buffer descriptor returned across the FFI boundary.
/// @dev Must be deallocated via `crypshift_buffer_free_zeroize` so Rust reconstructs and scrubs the `Vec<u8>`.
#[repr(C)]
#[derive(Debug)]
pub struct CrypShiftBuffer {
    /// @notice Raw pointer to heap-allocated buffer bytes.
    pub ptr: *mut u8,
    /// @notice Initialized payload length in bytes.
    pub len: usize,
    /// @notice Total heap capacity in bytes owned by the Rust allocator.
    pub cap: usize,
}

impl CrypShiftBuffer {
    /// @notice Transfers ownership of a Rust `Vec<u8>` into a C-ABI `CrypShiftBuffer` without copying.
    /// @param v Owned byte vector to leak across FFI until `crypshift_buffer_free_zeroize` is called.
    /// @return Populated `CrypShiftBuffer` struct.
    fn from_vec(mut v: Vec<u8>) -> Self {
        let len = v.len();
        let cap = v.capacity();
        let ptr = v.as_mut_ptr();
        core::mem::forget(v);
        Self { ptr, len, cap }
    }
}

/// @title CrypShiftStatus
/// @notice C-compatible (`#[repr(C)]`) status codes returned by all FFI operations.
/// @dev Matches `CrypShiftStatus` in `include/crypshift.h` 1-to-1.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrypShiftStatus {
    /// @notice Operation completed successfully.
    Ok = 0,
    /// @notice Required pointer parameter was NULL.
    NullPointer = 1,
    /// @notice Policy document failed syntax, schema version, or I/O parsing.
    InvalidPolicy = 2,
    /// @notice Policy violated Shift-Left security rules or wire payload used a disallowed suite.
    PolicyViolation = 3,
    /// @notice Cryptographic key validation, decapsulation, AEAD tag check, or signature verification failed.
    CryptoFailure = 4,
    /// @notice C string argument contained invalid UTF-8 bytes.
    InvalidUtf8 = 5,
    /// @notice Unexpected panic was intercepted at the FFI boundary without unwinding into C.
    InternalPanic = 99,
}

/// @notice Maps a Rust `PolicyError` into a deterministic C-ABI `CrypShiftStatus`.
/// @param err Domain or policy error emitted by `crypshift_policy`.
/// @return Corresponding `CrypShiftStatus` discriminant.
fn map_policy_error(err: PolicyError) -> CrypShiftStatus {
    match err {
        PolicyError::JsonParse(_)
        | PolicyError::YamlParse(_)
        | PolicyError::Io(_)
        | PolicyError::UnsupportedSchemaVersion(_)
        | PolicyError::EmptyPolicyId
        | PolicyError::InvalidNistLevel(_) => CrypShiftStatus::InvalidPolicy,
        PolicyError::HybridRequiredViolation { .. }
        | PolicyError::InsufficientNistLevel { .. }
        | PolicyError::ActiveSuiteNotAllowed { .. }
        | PolicyError::SuiteDisallowedByPolicy { .. }
        | PolicyError::AntiRollbackViolation { .. }
        | PolicyError::BundleExpired { .. }
        | PolicyError::BundleNotYetValid { .. }
        | PolicyError::TokenClaimValidationFailed(_)
        | PolicyError::KeyRevoked { .. } => CrypShiftStatus::PolicyViolation,
        PolicyError::InvalidWireHeader
        | PolicyError::KeyNotFound { .. }
        | PolicyError::NoPrimaryKey
        | PolicyError::InvalidKeyId
        | PolicyError::Crypto(_) => CrypShiftStatus::CryptoFailure,
    }
}

/// @notice Executes an FFI closure inside `std::panic::catch_unwind` to prevent UB from cross-FFI unwinding.
/// @param f Closure returning `CrypShiftStatus`.
/// @return Closure status on normal completion, or `CrypShiftStatus::InternalPanic` if a panic occurred.
#[inline]
fn ffi_guard<F: FnOnce() -> CrypShiftStatus>(f: F) -> CrypShiftStatus {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status,
        Err(_) => CrypShiftStatus::InternalPanic,
    }
}

/// @notice Safely constructs a borrowed byte slice from raw C pointer and length arguments.
/// @dev Rejects null pointers unless `len == 0` and `allow_null_if_empty` is `true`.
/// @param ptr Raw byte pointer passed by the C caller.
/// @param len Byte count of the referenced buffer.
/// @param allow_null_if_empty Whether `(NULL, 0)` is accepted as `&[]` (e.g. empty message or empty AAD).
/// @return Borrowed slice `Ok(&[u8])` or `Err(CrypShiftStatus::NullPointer)`.
/// @custom:safety Caller must ensure `ptr` points to `len` readable initialized bytes when non-null.
unsafe fn slice_from_raw<'a>(
    ptr: *const u8,
    len: usize,
    allow_null_if_empty: bool,
) -> Result<&'a [u8], CrypShiftStatus> {
    if len == 0 && allow_null_if_empty {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(CrypShiftStatus::NullPointer);
    }
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// @notice Allocates a `CrypShiftEngine` initialized with the default NIST Category 3 Hybrid policy.
/// @dev Writes the newly allocated opaque pointer into `*out_engine`.
/// @param out_engine Non-null writable pointer to `*mut CrypShiftEngine`.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety `out_engine` must be a valid aligned writable pointer.
///
/// # Safety
/// `out_engine` must be NULL or a valid aligned writable pointer.
#[no_mangle]
pub unsafe extern "C" fn crypshift_engine_new_default(
    out_engine: *mut *mut CrypShiftEngine,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if out_engine.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        match PolicyEngine::default_hybrid().and_then(build_ffi_engine) {
            Ok(eng) => {
                let boxed = Box::new(eng);
                unsafe { *out_engine = Box::into_raw(boxed) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Allocates a `CrypShiftEngine` from a null-terminated UTF-8 YAML policy string.
/// @dev Validates all Shift-Left policy rules prior to allocating the handle.
/// @param yaml_cstr Null-terminated UTF-8 C string containing YAML policy configuration.
/// @param out_engine Non-null writable pointer to `*mut CrypShiftEngine`.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety `yaml_cstr` must be a valid NUL-terminated string and `out_engine` must be writable.
///
/// # Safety
/// `yaml_cstr` must be NULL or a valid NUL-terminated C string, and `out_engine` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn crypshift_engine_from_yaml(
    yaml_cstr: *const c_char,
    out_engine: *mut *mut CrypShiftEngine,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if yaml_cstr.is_null() || out_engine.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(yaml_str) = unsafe { CStr::from_ptr(yaml_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        match PolicyEngine::from_yaml_str(yaml_str).and_then(build_ffi_engine) {
            Ok(eng) => {
                unsafe { *out_engine = Box::into_raw(Box::new(eng)) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Allocates a `CrypShiftEngine` from a null-terminated UTF-8 JSON policy string.
/// @dev Validates all Shift-Left policy rules prior to allocating the handle.
/// @param json_cstr Null-terminated UTF-8 C string containing JSON policy configuration.
/// @param out_engine Non-null writable pointer to `*mut CrypShiftEngine`.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety `json_cstr` must be a valid NUL-terminated string and `out_engine` must be writable.
///
/// # Safety
/// `json_cstr` must be NULL or a valid NUL-terminated C string, and `out_engine` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn crypshift_engine_from_json(
    json_cstr: *const c_char,
    out_engine: *mut *mut CrypShiftEngine,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if json_cstr.is_null() || out_engine.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(json_str) = unsafe { CStr::from_ptr(json_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        match PolicyEngine::from_json_str(json_str).and_then(build_ffi_engine) {
            Ok(eng) => {
                unsafe { *out_engine = Box::into_raw(Box::new(eng)) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Atomically hot-reloads a YAML policy into an existing `CrypShiftEngine`.
/// @dev Leaves the previously active policy untouched if the new YAML fails Shift-Left validation.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param yaml_cstr Null-terminated UTF-8 C string containing the replacement YAML policy.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety `engine` must reference a live `CrypShiftEngine` and `yaml_cstr` must be NUL-terminated.
///
/// # Safety
/// `engine` must be NULL or point to a live `CrypShiftEngine`, and `yaml_cstr` must be NULL or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn crypshift_engine_reload_yaml(
    engine: *const CrypShiftEngine,
    yaml_cstr: *const c_char,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if yaml_cstr.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(yaml_str) = unsafe { CStr::from_ptr(yaml_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        match ValidatedPolicy::from_yaml_str(yaml_str).and_then(|p| eng.inner.reload_policy(p)) {
            Ok(()) => CrypShiftStatus::Ok,
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Deallocates a `CrypShiftEngine` handle.
/// @dev Safe no-op when `engine` is NULL.
/// @param engine Handle returned by `crypshift_engine_*` constructors.
/// @custom:safety `engine` must be NULL or a uniquely owned live handle not previously freed.
///
/// # Safety
/// `engine` must be NULL or a uniquely owned handle allocated by a `crypshift_engine_*` constructor.
#[no_mangle]
pub unsafe extern "C" fn crypshift_engine_free(engine: *mut CrypShiftEngine) {
    let _ = ffi_guard(|| {
        if !engine.is_null() {
            drop(unsafe { Box::from_raw(engine) });
        }
        CrypShiftStatus::Ok
    });
}

/// @notice Generates a `WireHeader`-tagged hybrid KEM keypair under the engine's active policy.
/// @dev Caller must release both `out_pk` and `out_sk` via `crypshift_buffer_free_zeroize`.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param out_pk Non-null writable `CrypShiftBuffer` receiving the tagged public key.
/// @param out_sk Non-null writable `CrypShiftBuffer` receiving the tagged secret key.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety `engine`, `out_pk`, and `out_sk` must be valid non-null pointers.
///
/// # Safety
/// `engine` must be NULL or a live `CrypShiftEngine`; `out_pk` and `out_sk` must be NULL or writable buffers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_keygen(
    engine: *const CrypShiftEngine,
    out_pk: *mut CrypShiftBuffer,
    out_sk: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_pk.is_null() || out_sk.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        match eng.inner.generate_kem_keypair() {
            Ok((pk, sk)) => {
                let sk_vec = sk.as_slice().to_vec();
                unsafe {
                    *out_pk = CrypShiftBuffer::from_vec(pk);
                    *out_sk = CrypShiftBuffer::from_vec(sk_vec);
                }
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Encapsulates a 32-byte shared secret to a recipient's tagged KEM public key.
/// @dev Caller must release `out_ct` and scrub `out_ss` via `crypshift_buffer_free_zeroize`.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param pk_ptr Pointer to recipient `WireHeader`-tagged public key bytes.
/// @param pk_len Byte length of the recipient public key.
/// @param out_ct Non-null writable `CrypShiftBuffer` receiving the tagged ciphertext.
/// @param out_ss Non-null writable `CrypShiftBuffer` receiving the 32-byte shared secret.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety Pointer arguments must be valid for their declared byte lengths.
///
/// # Safety
/// `engine`, `pk_ptr` (for `pk_len` bytes), `out_ct`, and `out_ss` must be NULL or valid aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_encapsulate(
    engine: *const CrypShiftEngine,
    pk_ptr: *const u8,
    pk_len: usize,
    out_ct: *mut CrypShiftBuffer,
    out_ss: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_ct.is_null() || out_ss.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let pk = match unsafe { slice_from_raw(pk_ptr, pk_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match eng.inner.encapsulate(pk) {
            Ok((ct, ss)) => {
                let ss_vec = ss.as_slice().to_vec();
                unsafe {
                    *out_ct = CrypShiftBuffer::from_vec(ct);
                    *out_ss = CrypShiftBuffer::from_vec(ss_vec);
                }
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Decapsulates a tagged KEM ciphertext using the recipient's tagged secret key.
/// @dev Caller must scrub `out_ss` via `crypshift_buffer_free_zeroize` after key derivation.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param sk_ptr Pointer to recipient `WireHeader`-tagged secret key bytes.
/// @param sk_len Byte length of the recipient secret key.
/// @param ct_ptr Pointer to `WireHeader`-tagged KEM ciphertext bytes.
/// @param ct_len Byte length of the KEM ciphertext.
/// @param out_ss Non-null writable `CrypShiftBuffer` receiving the 32-byte shared secret.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety Pointer arguments must be valid for their declared byte lengths.
///
/// # Safety
/// `engine`, `sk_ptr` (for `sk_len` bytes), `ct_ptr` (for `ct_len` bytes), and `out_ss` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_decapsulate(
    engine: *const CrypShiftEngine,
    sk_ptr: *const u8,
    sk_len: usize,
    ct_ptr: *const u8,
    ct_len: usize,
    out_ss: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_ss.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let sk = match unsafe { slice_from_raw(sk_ptr, sk_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ct = match unsafe { slice_from_raw(ct_ptr, ct_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match eng.inner.decapsulate(sk, ct) {
            Ok(ss) => {
                let ss_vec = ss.as_slice().to_vec();
                unsafe { *out_ss = CrypShiftBuffer::from_vec(ss_vec) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Generates a `WireHeader`-tagged hybrid signing keypair under the engine's active policy.
/// @dev Caller must scrub `out_sk` and release `out_pk` via `crypshift_buffer_free_zeroize`.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param out_pk Non-null writable `CrypShiftBuffer` receiving the tagged public verification key.
/// @param out_sk Non-null writable `CrypShiftBuffer` receiving the tagged secret signing seed.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety `engine`, `out_pk`, and `out_sk` must be valid non-null pointers.
///
/// # Safety
/// `engine` must be NULL or a live `CrypShiftEngine`; `out_pk` and `out_sk` must be NULL or writable buffers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_sig_keygen(
    engine: *const CrypShiftEngine,
    out_pk: *mut CrypShiftBuffer,
    out_sk: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_pk.is_null() || out_sk.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        match eng.inner.generate_signing_keypair() {
            Ok((pk, sk)) => {
                let sk_vec = sk.as_slice().to_vec();
                unsafe {
                    *out_pk = CrypShiftBuffer::from_vec(pk);
                    *out_sk = CrypShiftBuffer::from_vec(sk_vec);
                }
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Signs `msg` using a `WireHeader`-tagged secret signing key.
/// @dev Emits a `WireHeader`-prefixed hybrid signature into `out_sig`.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param sk_ptr Pointer to `WireHeader`-tagged secret signing key bytes.
/// @param sk_len Byte length of the secret signing key.
/// @param msg_ptr Pointer to message payload bytes (may be NULL iff `msg_len == 0`).
/// @param msg_len Byte length of the message payload.
/// @param out_sig Non-null writable `CrypShiftBuffer` receiving the tagged signature.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety Pointer arguments must be valid for their declared byte lengths.
///
/// # Safety
/// `engine`, `sk_ptr` (`sk_len` bytes), `msg_ptr` (`msg_len` bytes), and `out_sig` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_sign(
    engine: *const CrypShiftEngine,
    sk_ptr: *const u8,
    sk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    out_sig: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_sig.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let sk = match unsafe { slice_from_raw(sk_ptr, sk_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let msg = match unsafe { slice_from_raw(msg_ptr, msg_len, true) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match eng.inner.sign(sk, msg) {
            Ok(sig) => {
                unsafe { *out_sig = CrypShiftBuffer::from_vec(sig) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Verifies `sig` over `msg` against `pk` and the active policy's allowed verification suites.
/// @dev Returns `CrypShiftStatus::Ok` iff the suite is policy-allowed and both classical and PQC signatures pass.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param pk_ptr Pointer to `WireHeader`-tagged public verification key bytes.
/// @param pk_len Byte length of the public verification key.
/// @param msg_ptr Pointer to message payload bytes (may be NULL iff `msg_len == 0`).
/// @param msg_len Byte length of the message payload.
/// @param sig_ptr Pointer to `WireHeader`-tagged signature bytes.
/// @param sig_len Byte length of the signature.
/// @return `CrypShiftStatus::Ok` on valid verification, or `PolicyViolation` / `CryptoFailure`.
/// @custom:safety Pointer arguments must be valid for their declared byte lengths.
///
/// # Safety
/// `engine`, `pk_ptr` (`pk_len` bytes), `msg_ptr` (`msg_len` bytes), and `sig_ptr` (`sig_len` bytes) must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_verify(
    engine: *const CrypShiftEngine,
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        let pk = match unsafe { slice_from_raw(pk_ptr, pk_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let msg = match unsafe { slice_from_raw(msg_ptr, msg_len, true) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let sig = match unsafe { slice_from_raw(sig_ptr, sig_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match eng.inner.verify(pk, msg, sig) {
            Ok(_) => CrypShiftStatus::Ok,
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Seals plaintext inside a Hybrid Post-Quantum AEAD Envelope (`KEM + HKDF-SHA384 + AEAD`).
/// @dev Writes the complete serialized envelope into `out_envelope`.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param pk_ptr Pointer to recipient `WireHeader`-tagged KEM public key bytes.
/// @param pk_len Byte length of the recipient public key.
/// @param aad_ptr Pointer to associated data bytes (may be NULL iff `aad_len == 0`).
/// @param aad_len Byte length of associated data.
/// @param pt_ptr Pointer to plaintext bytes (may be NULL iff `pt_len == 0`).
/// @param pt_len Byte length of plaintext.
/// @param out_envelope Non-null writable `CrypShiftBuffer` receiving the envelope bytes.
/// @return `CrypShiftStatus::Ok` on success, or an error status code.
/// @custom:safety Pointer arguments must be valid for their declared byte lengths.
///
/// # Safety
/// `engine`, input byte pointers for their declared lengths, and `out_envelope` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_seal_envelope(
    engine: *const CrypShiftEngine,
    pk_ptr: *const u8,
    pk_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    out_envelope: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_envelope.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let pk = match unsafe { slice_from_raw(pk_ptr, pk_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let aad = match unsafe { slice_from_raw(aad_ptr, aad_len, true) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let pt = match unsafe { slice_from_raw(pt_ptr, pt_len, true) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match eng.inner.seal_envelope(pk, aad, pt) {
            Ok(env) => {
                unsafe { *out_envelope = CrypShiftBuffer::from_vec(env) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Opens and authenticates a Hybrid Post-Quantum AEAD Envelope.
/// @dev Caller must scrub `out_plaintext` via `crypshift_buffer_free_zeroize` after processing.
/// @param engine Active `CrypShiftEngine` pointer.
/// @param sk_ptr Pointer to recipient `WireHeader`-tagged KEM secret key bytes.
/// @param sk_len Byte length of the recipient secret key.
/// @param aad_ptr Pointer to associated data bytes (may be NULL iff `aad_len == 0`).
/// @param aad_len Byte length of associated data.
/// @param env_ptr Pointer to serialized envelope bytes.
/// @param env_len Byte length of the serialized envelope.
/// @param out_plaintext Non-null writable `CrypShiftBuffer` receiving authenticated plaintext.
/// @return `CrypShiftStatus::Ok` on authentic decryption, or an error status code.
/// @custom:safety Pointer arguments must be valid for their declared byte lengths.
///
/// # Safety
/// `engine`, input byte pointers for their declared lengths, and `out_plaintext` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_open_envelope(
    engine: *const CrypShiftEngine,
    sk_ptr: *const u8,
    sk_len: usize,
    aad_ptr: *const u8,
    aad_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    out_plaintext: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_plaintext.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let sk = match unsafe { slice_from_raw(sk_ptr, sk_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let aad = match unsafe { slice_from_raw(aad_ptr, aad_len, true) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let env = match unsafe { slice_from_raw(env_ptr, env_len, false) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match eng.inner.open_envelope(sk, aad, env) {
            Ok(pt) => {
                let pt_vec = pt.as_slice().to_vec();
                unsafe { *out_plaintext = CrypShiftBuffer::from_vec(pt_vec) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Zeroizes all initialized bytes of `buf`, frees its Rust heap allocation, and clears its fields.
/// @dev Safe idempotent no-op when `buf` is NULL or `buf->ptr` is already NULL.
/// @param buf Mutable pointer to a `CrypShiftBuffer` returned by a CrypShift FFI call.
/// @custom:safety `buf` must be NULL or point to a `CrypShiftBuffer` allocated by this library.
///
/// # Safety
/// `buf` must be NULL or point to a `CrypShiftBuffer` previously populated by this library and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn crypshift_buffer_free_zeroize(buf: *mut CrypShiftBuffer) {
    let _ = ffi_guard(|| {
        let Some(b) = (unsafe { buf.as_mut() }) else {
            return CrypShiftStatus::Ok;
        };
        if !b.ptr.is_null() && b.cap > 0 {
            let mut vec = unsafe { Vec::from_raw_parts(b.ptr, b.len, b.cap) };
            vec.zeroize();
            drop(vec);
        }
        b.ptr = core::ptr::null_mut();
        b.len = 0;
        b.cap = 0;
        CrypShiftStatus::Ok
    });
}

/// @notice Allocates an empty `CrypShiftKemKeySet` handle on the Rust heap.
/// @param out_keyset Writable non-null pointer receiving the allocated handle.
/// @return `CrypShiftStatus::Ok` on success, or `CrypShiftStatus::NullPointer`.
/// @custom:safety `out_keyset` must be NULL or a valid writable pointer.
///
/// # Safety
/// `out_keyset` must be NULL or a valid aligned writable pointer.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_keyset_new(
    out_keyset: *mut *mut CrypShiftKemKeySet,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if out_keyset.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let boxed = Box::new(CrypShiftKemKeySet {
            inner: KemKeySet::new(),
        });
        // SAFETY: `out_keyset` is validated non-null above.
        unsafe {
            *out_keyset = Box::into_raw(boxed);
        }
        CrypShiftStatus::Ok
    })
}

/// @notice Releases a `CrypShiftKemKeySet` handle, zeroizing all secret key bytes in memory.
/// @dev Passing NULL is a safe no-op.
/// @param keyset Handle allocated by `crypshift_kem_keyset_new`.
/// @custom:safety `keyset` must be NULL or a uniquely owned handle allocated by `crypshift_kem_keyset_new`.
///
/// # Safety
/// `keyset` must be NULL or a uniquely owned live handle returned by `crypshift_kem_keyset_new`.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_keyset_free(keyset: *mut CrypShiftKemKeySet) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !keyset.is_null() {
            // SAFETY: `keyset` was created via `Box::into_raw` in `crypshift_kem_keyset_new`.
            unsafe {
                drop(Box::from_raw(keyset));
            }
        }
    }));
}

/// @notice Generates a new KEM keypair under `engine`'s active policy, promotes it to Primary,
///         demotes any previous Primary key to DecryptOnly, and writes its 16-byte ASCII hex `KeyId`.
/// @custom:safety `keyset`, `engine`, and `out_key_id_hex` must be NULL or valid aligned pointers.
///
/// # Safety
/// `keyset` must be NULL or an exclusively borrowed `CrypShiftKemKeySet`, `engine` must be NULL or a live
/// `CrypShiftEngine`, and `out_key_id_hex` must be NULL or a writable `CrypShiftBuffer`.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_keyset_generate_primary(
    keyset: *mut CrypShiftKemKeySet,
    engine: *const CrypShiftEngine,
    out_key_id_hex: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if keyset.is_null() || engine.is_null() || out_key_id_hex.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        // SAFETY: Pointers are validated non-null above; caller guarantees exclusive mutable access to `keyset`.
        let ks = unsafe { &mut (*keyset).inner };
        let eng = unsafe { &(*engine).inner };
        match ks.generate_and_set_primary(eng) {
            Ok(kid) => {
                // SAFETY: `out_key_id_hex` is validated non-null above.
                unsafe {
                    *out_key_id_hex = CrypShiftBuffer::from_vec(kid.to_hex().into_bytes());
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Permanently revokes `key_id_hex` inside `keyset` and immediately zeroizes its secret bytes.
/// @custom:safety `keyset` and `key_id_hex` must be NULL or valid pointers.
///
/// # Safety
/// `keyset` must be NULL or an exclusively borrowed `CrypShiftKemKeySet`, and `key_id_hex` must be NULL or
/// a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_keyset_revoke(
    keyset: *mut CrypShiftKemKeySet,
    key_id_hex: *const c_char,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if keyset.is_null() || key_id_hex.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        // SAFETY: `key_id_hex` is validated non-null and expected to be a valid C string.
        let hex_str = match unsafe { CStr::from_ptr(key_id_hex) }.to_str() {
            Ok(s) => s,
            Err(_) => return CrypShiftStatus::InvalidUtf8,
        };
        let kid = match KeyId::from_hex(hex_str) {
            Ok(k) => k,
            Err(err) => return map_policy_error(err),
        };
        // SAFETY: `keyset` is validated non-null above.
        let ks = unsafe { &mut (*keyset).inner };
        match ks.revoke(kid) {
            Ok(()) => CrypShiftStatus::Ok,
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Evaluates whether `envelope` needs migration under `engine`'s active policy and optional `keyset`.
/// @custom:safety Pointer arguments must be NULL or valid for their declared lengths.
///
/// # Safety
/// `engine`, optional `keyset`, `env_ptr` (`env_len` bytes), and `out_needs_migration` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_needs_migration(
    engine: *const CrypShiftEngine,
    keyset: *const CrypShiftKemKeySet,
    env_ptr: *const u8,
    env_len: usize,
    out_needs_migration: *mut u8,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null() || out_needs_migration.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let env = match unsafe { slice_from_raw(env_ptr, env_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        // SAFETY: `engine` is validated non-null; `keyset` is optional.
        let eng = unsafe { &(*engine).inner };
        let ks = if keyset.is_null() {
            None
        } else {
            Some(unsafe { &(*keyset).inner })
        };
        match eng.needs_migration(env, ks) {
            Ok(flag) => {
                // SAFETY: `out_needs_migration` is validated non-null above.
                unsafe {
                    *out_needs_migration = u8::from(flag);
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Seals `plaintext` into a Version 2 `KeyId`-tagged envelope using `keyset`'s active Primary key.
/// @custom:safety Pointer arguments must be NULL or valid for their declared lengths.
///
/// # Safety
/// `engine`, `keyset`, input byte slices for their declared lengths, and `out_envelope` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_seal_envelope_with_keyset(
    engine: *const CrypShiftEngine,
    keyset: *const CrypShiftKemKeySet,
    aad_ptr: *const u8,
    aad_len: usize,
    pt_ptr: *const u8,
    pt_len: usize,
    out_envelope: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null() || keyset.is_null() || out_envelope.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let aad = match unsafe { slice_from_raw(aad_ptr, aad_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let pt = match unsafe { slice_from_raw(pt_ptr, pt_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let eng = unsafe { &(*engine).inner };
        let ks = unsafe { &(*keyset).inner };
        match eng.seal_envelope_with_keyset(ks, aad, pt) {
            Ok(env) => {
                unsafe {
                    *out_envelope = CrypShiftBuffer::from_vec(env);
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Opens a Version 1 or Version 2 envelope by resolving its recipient key from `keyset`.
/// @custom:safety Pointer arguments must be NULL or valid for their declared lengths.
///
/// # Safety
/// `engine`, `keyset`, input byte slices for their declared lengths, and `out_plaintext` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_open_envelope_with_keyset(
    engine: *const CrypShiftEngine,
    keyset: *const CrypShiftKemKeySet,
    aad_ptr: *const u8,
    aad_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    out_plaintext: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null() || keyset.is_null() || out_plaintext.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let aad = match unsafe { slice_from_raw(aad_ptr, aad_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let env = match unsafe { slice_from_raw(env_ptr, env_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let eng = unsafe { &(*engine).inner };
        let ks = unsafe { &(*keyset).inner };
        match eng.open_envelope_with_keyset(ks, aad, env) {
            Ok(pt) => {
                unsafe {
                    *out_plaintext = CrypShiftBuffer::from_vec(pt.as_slice().to_vec());
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Idempotently migrates an envelope to the active policy suite and `keyset`'s Primary key.
/// @custom:safety Pointer arguments must be NULL or valid for their declared lengths.
///
/// # Safety
/// `engine`, `keyset`, input byte slices for their declared lengths, `out_envelope`, and `out_migrated`
/// must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_re_seal_envelope(
    engine: *const CrypShiftEngine,
    keyset: *const CrypShiftKemKeySet,
    aad_ptr: *const u8,
    aad_len: usize,
    env_ptr: *const u8,
    env_len: usize,
    out_envelope: *mut CrypShiftBuffer,
    out_migrated: *mut u8,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null()
            || keyset.is_null()
            || out_envelope.is_null()
            || out_migrated.is_null()
        {
            return CrypShiftStatus::NullPointer;
        }
        let aad = match unsafe { slice_from_raw(aad_ptr, aad_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let env = match unsafe { slice_from_raw(env_ptr, env_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let eng = unsafe { &(*engine).inner };
        let ks = unsafe { &(*keyset).inner };
        match eng.re_seal_envelope(ks, aad, env) {
            Ok((out, migrated)) => {
                unsafe {
                    *out_envelope = CrypShiftBuffer::from_vec(out);
                    *out_migrated = u8::from(migrated);
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Encrypts a `CrypShiftKemKeySet` into `"CSKS"` AES-256-GCM bytes using a 32-byte KEK.
///
/// # Safety
/// `keyset`, `kek_ptr` (`kek_len` bytes), and `out_sealed` must be NULL or valid aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_keyset_to_sealed_bytes(
    keyset: *const CrypShiftKemKeySet,
    kek_ptr: *const u8,
    kek_len: usize,
    out_sealed: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if keyset.is_null() || out_sealed.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let kek = match unsafe { slice_from_raw(kek_ptr, kek_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let ks = unsafe { &(*keyset).inner };
        match ks.to_sealed_bytes_auto(kek) {
            Ok(sealed) => {
                unsafe {
                    *out_sealed = CrypShiftBuffer::from_vec(sealed);
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Restores a `CrypShiftKemKeySet` from `"CSKS"` AES-256-GCM bytes using a 32-byte KEK.
///
/// # Safety
/// `sealed_ptr` (`sealed_len` bytes), `kek_ptr` (`kek_len` bytes), and `out_keyset` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_kem_keyset_from_sealed_bytes(
    sealed_ptr: *const u8,
    sealed_len: usize,
    kek_ptr: *const u8,
    kek_len: usize,
    out_keyset: *mut *mut CrypShiftKemKeySet,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if out_keyset.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let sealed = match unsafe { slice_from_raw(sealed_ptr, sealed_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let kek = match unsafe { slice_from_raw(kek_ptr, kek_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        match KemKeySet::from_sealed_bytes_auto(sealed, kek) {
            Ok(inner) => {
                unsafe {
                    *out_keyset = Box::into_raw(Box::new(CrypShiftKemKeySet { inner }));
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Allocates an empty `CrypShiftSigningKeySet` handle on the Rust heap.
///
/// # Safety
/// `out_keyset` must be NULL or a valid aligned writable pointer.
#[no_mangle]
pub unsafe extern "C" fn crypshift_signing_keyset_new(
    out_keyset: *mut *mut CrypShiftSigningKeySet,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if out_keyset.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        unsafe {
            *out_keyset = Box::into_raw(Box::new(CrypShiftSigningKeySet {
                inner: SigningKeySet::new(),
            }));
        }
        CrypShiftStatus::Ok
    })
}

/// @notice Releases a `CrypShiftSigningKeySet` handle, zeroizing all secret signing seeds in RAM.
///
/// # Safety
/// `keyset` must be NULL or a uniquely owned live handle returned by `crypshift_signing_keyset_new`.
#[no_mangle]
pub unsafe extern "C" fn crypshift_signing_keyset_free(keyset: *mut CrypShiftSigningKeySet) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !keyset.is_null() {
            unsafe {
                drop(Box::from_raw(keyset));
            }
        }
    }));
}

/// @notice Generates a new signing keypair under `engine`'s active policy and promotes it to Primary.
///
/// # Safety
/// `keyset`, `engine`, and `out_key_id_hex` must be NULL or valid aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_signing_keyset_generate_primary(
    keyset: *mut CrypShiftSigningKeySet,
    engine: *const CrypShiftEngine,
    out_key_id_hex: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if keyset.is_null() || engine.is_null() || out_key_id_hex.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let ks = unsafe { &mut (*keyset).inner };
        let eng = unsafe { &(*engine).inner };
        match ks.generate_and_set_primary(eng) {
            Ok(kid) => {
                unsafe {
                    *out_key_id_hex = CrypShiftBuffer::from_vec(kid.to_hex().into_bytes());
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Permanently revokes `key_id_hex` inside `keyset` and immediately zeroizes its secret seed.
///
/// # Safety
/// `keyset` and `key_id_hex` (NUL-terminated C string) must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_signing_keyset_revoke(
    keyset: *mut CrypShiftSigningKeySet,
    key_id_hex: *const c_char,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if keyset.is_null() || key_id_hex.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(hex_str) = unsafe { CStr::from_ptr(key_id_hex) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        let kid = match KeyId::from_hex(hex_str) {
            Ok(k) => k,
            Err(err) => return map_policy_error(err),
        };
        let ks = unsafe { &mut (*keyset).inner };
        match ks.revoke(kid) {
            Ok(()) => CrypShiftStatus::Ok,
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Exports a public-only UTF-8 JSON `PublicTrustBundle` from `keyset`.
///
/// # Safety
/// `keyset` and `out_json` must be NULL or valid aligned pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_signing_keyset_export_trust_bundle_json(
    keyset: *const CrypShiftSigningKeySet,
    out_json: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if keyset.is_null() || out_json.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let ks = unsafe { &(*keyset).inner };
        match ks.export_public_trust_bundle().to_json_string() {
            Ok(json) => {
                unsafe {
                    *out_json = CrypShiftBuffer::from_vec(json.into_bytes());
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Encrypts a `CrypShiftSigningKeySet` into `"CSSK"` AES-256-GCM bytes using a 32-byte KEK.
///
/// # Safety
/// `keyset`, `kek_ptr` (`kek_len` bytes), and `out_sealed` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_signing_keyset_to_sealed_bytes(
    keyset: *const CrypShiftSigningKeySet,
    kek_ptr: *const u8,
    kek_len: usize,
    out_sealed: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if keyset.is_null() || out_sealed.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let kek = match unsafe { slice_from_raw(kek_ptr, kek_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let ks = unsafe { &(*keyset).inner };
        match ks.to_sealed_bytes_auto(kek) {
            Ok(sealed) => {
                unsafe {
                    *out_sealed = CrypShiftBuffer::from_vec(sealed);
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Restores a `CrypShiftSigningKeySet` from `"CSSK"` AES-256-GCM bytes using a 32-byte KEK.
///
/// # Safety
/// `sealed_ptr` (`sealed_len` bytes), `kek_ptr` (`kek_len` bytes), and `out_keyset` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_signing_keyset_from_sealed_bytes(
    sealed_ptr: *const u8,
    sealed_len: usize,
    kek_ptr: *const u8,
    kek_len: usize,
    out_keyset: *mut *mut CrypShiftSigningKeySet,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if out_keyset.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let sealed = match unsafe { slice_from_raw(sealed_ptr, sealed_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let kek = match unsafe { slice_from_raw(kek_ptr, kek_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        match SigningKeySet::from_sealed_bytes_auto(sealed, kek) {
            Ok(inner) => {
                unsafe {
                    *out_keyset = Box::into_raw(Box::new(CrypShiftSigningKeySet { inner }));
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Signs `msg` using `keyset`'s active Primary key, emitting a Version 2 `KeyId`-tagged signature.
///
/// # Safety
/// `engine`, `keyset`, `msg_ptr` (`msg_len` bytes), and `out_sig` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_sign_with_keyset(
    engine: *const CrypShiftEngine,
    keyset: *const CrypShiftSigningKeySet,
    msg_ptr: *const u8,
    msg_len: usize,
    out_sig: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null() || keyset.is_null() || out_sig.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let msg = match unsafe { slice_from_raw(msg_ptr, msg_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let eng = unsafe { &(*engine).inner };
        let ks = unsafe { &(*keyset).inner };
        match eng.sign_with_keyset(ks, msg) {
            Ok(sig) => {
                unsafe {
                    *out_sig = CrypShiftBuffer::from_vec(sig);
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Verifies a Version 2 signature against a NUL-terminated JSON `PublicTrustBundle`.
///
/// # Safety
/// `engine`, `trust_bundle_json_cstr`, `msg_ptr` (`msg_len`), and `sig_ptr` (`sig_len`) must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_verify_with_trust_bundle(
    engine: *const CrypShiftEngine,
    trust_bundle_json_cstr: *const c_char,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null() || trust_bundle_json_cstr.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(bundle_str) = unsafe { CStr::from_ptr(trust_bundle_json_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        let msg = match unsafe { slice_from_raw(msg_ptr, msg_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let sig = match unsafe { slice_from_raw(sig_ptr, sig_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let eng = unsafe { &(*engine).inner };
        let bundle = match PublicTrustBundle::from_json_str(bundle_str) {
            Ok(b) => b,
            Err(err) => return map_policy_error(err),
        };
        match eng.verify_with_trust_bundle(&bundle, msg, sig) {
            Ok(_) => CrypShiftStatus::Ok,
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Unwraps a legacy RSA-OAEP ciphertext in zeroized RAM and re-seals into a Version 2 PQC envelope.
///
/// # Safety
/// All pointer arguments must be NULL or valid for their declared byte lengths / NUL termination.
#[no_mangle]
pub unsafe extern "C" fn crypshift_re_seal_from_legacy_rsa_oaep(
    engine: *const CrypShiftEngine,
    alg_cstr: *const c_char,
    pkcs8_sk_ptr: *const u8,
    pkcs8_sk_len: usize,
    label_ptr: *const u8,
    label_len: usize,
    ct_ptr: *const u8,
    ct_len: usize,
    target_keyset: *const CrypShiftKemKeySet,
    aad_ptr: *const u8,
    aad_len: usize,
    out_envelope: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null() || alg_cstr.is_null() || target_keyset.is_null() || out_envelope.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(alg_str) = unsafe { CStr::from_ptr(alg_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        let Some(alg) = LegacyRsaOaepAlgorithm::parse(alg_str) else {
            return CrypShiftStatus::PolicyViolation;
        };
        let sk = match unsafe { slice_from_raw(pkcs8_sk_ptr, pkcs8_sk_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let label = if label_ptr.is_null() && label_len == 0 {
            None
        } else {
            match unsafe { slice_from_raw(label_ptr, label_len, true) } {
                Ok(s) => Some(s),
                Err(st) => return st,
            }
        };
        let ct = match unsafe { slice_from_raw(ct_ptr, ct_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let aad = match unsafe { slice_from_raw(aad_ptr, aad_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let eng = unsafe { &(*engine).inner };
        let ks = unsafe { &(*target_keyset).inner };
        match eng.re_seal_from_legacy_rsa_oaep(alg, sk, label, ct, ks, aad) {
            Ok(env) => {
                unsafe {
                    *out_envelope = CrypShiftBuffer::from_vec(env);
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Issues a 3-part URL-safe compact PQC token (`CS-PQC+JWT`) signed by `keyset`'s active Primary key.
/// @custom:safety Pointer arguments must be NULL or valid for their declared lengths.
///
/// # Safety
/// `engine`, `keyset`, `payload_ptr` (`payload_len` bytes), and `out_token_utf8` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_issue_token_with_keyset(
    engine: *const CrypShiftEngine,
    keyset: *const CrypShiftSigningKeySet,
    payload_ptr: *const u8,
    payload_len: usize,
    out_token_utf8: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null() || keyset.is_null() || out_token_utf8.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let payload = match unsafe { slice_from_raw(payload_ptr, payload_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let eng = unsafe { &(*engine).inner };
        let ks = unsafe { &(*keyset).inner };
        match eng.issue_token_with_keyset(ks, payload) {
            Ok(tok) => {
                unsafe {
                    *out_token_utf8 = CrypShiftBuffer::from_vec(tok.into_bytes());
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Verifies a 3-part compact PQC token against a JSON `PublicTrustBundle` and optional claim constraints.
/// @custom:safety Pointer arguments must be NULL or valid NUL-terminated C strings / writable buffer pointers.
///
/// # Safety
/// `engine`, `trust_bundle_json_cstr`, `token_cstr`, optional `expected_issuer_cstr`, optional `expected_audience_cstr`,
/// and `out_payload` must be NULL or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn crypshift_verify_token_with_trust_bundle(
    engine: *const CrypShiftEngine,
    trust_bundle_json_cstr: *const c_char,
    token_cstr: *const c_char,
    has_now_unix: u8,
    now_unix: u64,
    expected_issuer_cstr: *const c_char,
    expected_audience_cstr: *const c_char,
    out_payload: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    // SAFETY: Forwards exact caller pointers to `_ex` with `clock_skew_secs = 0` and NULL optional metadata outputs.
    unsafe {
        crypshift_verify_token_with_trust_bundle_ex(
            engine,
            trust_bundle_json_cstr,
            token_cstr,
            has_now_unix,
            now_unix,
            0,
            expected_issuer_cstr,
            expected_audience_cstr,
            out_payload,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// @notice Extended 3-part compact PQC token verification supporting `clock_skew_secs` and optional
///         `out_suite_utf8` / `out_key_id_utf8` buffers while keeping `crypshift_verify_token_with_trust_bundle` ABI-stable.
/// @custom:safety Pointer arguments must be NULL or valid NUL-terminated C strings / writable buffer pointers.
///
/// # Safety
/// `engine`, `trust_bundle_json_cstr`, `token_cstr`, and `out_payload` must be NULL or valid pointers;
/// `expected_issuer_cstr`, `expected_audience_cstr`, `out_suite_utf8`, and `out_key_id_utf8` may be NULL or valid pointers.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn crypshift_verify_token_with_trust_bundle_ex(
    engine: *const CrypShiftEngine,
    trust_bundle_json_cstr: *const c_char,
    token_cstr: *const c_char,
    has_now_unix: u8,
    now_unix: u64,
    clock_skew_secs: u64,
    expected_issuer_cstr: *const c_char,
    expected_audience_cstr: *const c_char,
    out_payload: *mut CrypShiftBuffer,
    out_suite_utf8: *mut CrypShiftBuffer,
    out_key_id_utf8: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if engine.is_null()
            || trust_bundle_json_cstr.is_null()
            || token_cstr.is_null()
            || out_payload.is_null()
        {
            return CrypShiftStatus::NullPointer;
        }
        let tb_str = match unsafe { CStr::from_ptr(trust_bundle_json_cstr) }.to_str() {
            Ok(s) => s,
            Err(_) => return CrypShiftStatus::InvalidUtf8,
        };
        let tok_str = match unsafe { CStr::from_ptr(token_cstr) }.to_str() {
            Ok(s) => s,
            Err(_) => return CrypShiftStatus::InvalidUtf8,
        };
        let iss_opt = if expected_issuer_cstr.is_null() {
            None
        } else {
            match unsafe { CStr::from_ptr(expected_issuer_cstr) }.to_str() {
                Ok(s) => Some(s),
                Err(_) => return CrypShiftStatus::InvalidUtf8,
            }
        };
        let aud_opt = if expected_audience_cstr.is_null() {
            None
        } else {
            match unsafe { CStr::from_ptr(expected_audience_cstr) }.to_str() {
                Ok(s) => Some(s),
                Err(_) => return CrypShiftStatus::InvalidUtf8,
            }
        };
        let bundle = match PublicTrustBundle::from_json_str(tb_str) {
            Ok(b) => b,
            Err(err) => return map_policy_error(err),
        };
        let mut opts = TokenValidationOptions::new().with_clock_skew(clock_skew_secs);
        if has_now_unix != 0 {
            opts = opts.with_now(now_unix);
        }
        if let Some(iss) = iss_opt {
            opts = opts.with_issuer(iss);
        }
        if let Some(aud) = aud_opt {
            opts = opts.with_audience(aud);
        }
        let eng = unsafe { &(*engine).inner };
        match eng.verify_token_with_trust_bundle(&bundle, tok_str, &opts) {
            Ok(verified) => {
                unsafe {
                    *out_payload = CrypShiftBuffer::from_vec(verified.payload);
                    if !out_suite_utf8.is_null() {
                        *out_suite_utf8 =
                            CrypShiftBuffer::from_vec(verified.suite.as_str().as_bytes().to_vec());
                    }
                    if !out_key_id_utf8.is_null() {
                        let kid_bytes = verified.header.kid.unwrap_or_default().into_bytes();
                        *out_key_id_utf8 = CrypShiftBuffer::from_vec(kid_bytes);
                    }
                }
                CrypShiftStatus::Ok
            }
            Err(err) => map_policy_error(err),
        }
    })
}

/// @notice Exports a UTF-8 JSON snapshot of live PQC vs legacy runtime migration metrics for `engine`.
///
/// # Safety
/// `engine` must be NULL or point to a live `CrypShiftEngine`; `out_json_utf8` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn crypshift_engine_metrics_json(
    engine: *const CrypShiftEngine,
    out_json_utf8: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if out_json_utf8.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        match eng.metrics.snapshot_json() {
            Ok(json) => {
                unsafe { *out_json_utf8 = CrypShiftBuffer::from_vec(json.into_bytes()) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Inspects a Version 1 or Version 2 envelope without decrypting or touching secret keys,
///         emitting canonical JSON metadata (`version`, `kem_suite`, `aead_suite`, `key_id`).
///
/// # Safety
/// `env_ptr` must reference `env_len` readable bytes; `out_json_utf8` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn crypshift_inspect_envelope(
    env_ptr: *const u8,
    env_len: usize,
    out_json_utf8: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        if out_json_utf8.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let env = match unsafe { slice_from_raw(env_ptr, env_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        match PolicyEngine::inspect_envelope(env) {
            Ok(meta) => {
                let kid_field = match meta.key_id {
                    Some(k) => format!("\"{}\"", k.to_hex()),
                    None => "null".to_owned(),
                };
                let json = format!(
                    "{{\"version\":{},\"kem_suite\":\"{}\",\"aead_suite\":\"{}\",\"key_id\":{kid_field}}}",
                    meta.version,
                    meta.kem_suite.as_str(),
                    meta.aead_suite.as_str()
                );
                unsafe { *out_json_utf8 = CrypShiftBuffer::from_vec(json.into_bytes()) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Verifies a historical RSA/ECDSA signature when `allow_legacy_transition_verify` is enabled.
///
/// # Safety
/// All non-empty pointers must reference valid readable memory (`alg_cstr` NUL-terminated).
#[no_mangle]
pub unsafe extern "C" fn crypshift_verify_legacy_transition(
    engine: *const CrypShiftEngine,
    alg_cstr: *const c_char,
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if alg_cstr.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(alg_str) = unsafe { CStr::from_ptr(alg_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        let Some(alg) = LegacySignatureAlgorithm::parse(alg_str) else {
            return CrypShiftStatus::InvalidPolicy;
        };
        let pk = match unsafe { slice_from_raw(pk_ptr, pk_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let msg = match unsafe { slice_from_raw(msg_ptr, msg_len, true) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let sig = match unsafe { slice_from_raw(sig_ptr, sig_len, false) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        match eng.inner.verify_legacy_transition(alg, pk, msg, sig) {
            Ok(()) => CrypShiftStatus::Ok,
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Signs a validated YAML policy into a canonical UTF-8 JSON `SignedPolicyBundle` using `signing_keyset`.
///
/// # Safety
/// Pointers must be NULL or valid references (`target_policy_yaml_cstr` NUL-terminated, `out_bundle_json_utf8` writable).
#[no_mangle]
pub unsafe extern "C" fn crypshift_sign_policy_bundle_json(
    signing_engine: *const CrypShiftEngine,
    signing_keyset: *const CrypShiftSigningKeySet,
    sequence: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    target_policy_yaml_cstr: *const c_char,
    out_bundle_json_utf8: *mut CrypShiftBuffer,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { signing_engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        let Some(ks) = (unsafe { signing_keyset.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if target_policy_yaml_cstr.is_null() || out_bundle_json_utf8.is_null() {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(yaml_str) = unsafe { CStr::from_ptr(target_policy_yaml_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        let validated = match ValidatedPolicy::from_yaml_str(yaml_str) {
            Ok(v) => v,
            Err(e) => return map_policy_error(e),
        };
        let bundle = match SignedPolicyBundle::sign_with_signing_keyset(
            &eng.inner,
            &ks.inner,
            sequence,
            issued_at_unix,
            expires_at_unix,
            &validated,
        ) {
            Ok(b) => b,
            Err(e) => return map_policy_error(e),
        };
        match bundle.to_json_string() {
            Ok(json) => {
                unsafe { *out_bundle_json_utf8 = CrypShiftBuffer::from_vec(json.into_bytes()) };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

/// @notice Verifies a Control Plane `SignedPolicyBundle` JSON against `trust_bundle_json_cstr`
///         and atomically hot-reloads the validated policy.
///
/// # Safety
/// Pointers must be NULL or valid references (`bundle_json_cstr` and `trust_bundle_json_cstr` NUL-terminated).
#[no_mangle]
pub unsafe extern "C" fn crypshift_engine_reload_signed_bundle(
    engine: *const CrypShiftEngine,
    bundle_json_cstr: *const c_char,
    trust_bundle_json_cstr: *const c_char,
    now_unix: u64,
    out_applied_sequence: *mut u64,
) -> CrypShiftStatus {
    ffi_guard(|| {
        let Some(eng) = (unsafe { engine.as_ref() }) else {
            return CrypShiftStatus::NullPointer;
        };
        if bundle_json_cstr.is_null()
            || trust_bundle_json_cstr.is_null()
            || out_applied_sequence.is_null()
        {
            return CrypShiftStatus::NullPointer;
        }
        let Ok(bundle_str) = unsafe { CStr::from_ptr(bundle_json_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        let Ok(tb_str) = unsafe { CStr::from_ptr(trust_bundle_json_cstr) }.to_str() else {
            return CrypShiftStatus::InvalidUtf8;
        };
        let bundle = match SignedPolicyBundle::from_json_str(bundle_str) {
            Ok(b) => b,
            Err(e) => return map_policy_error(e),
        };
        let trust = match PublicTrustBundle::from_json_str(tb_str) {
            Ok(t) => t,
            Err(e) => return map_policy_error(e),
        };
        match eng
            .inner
            .reload_signed_bundle_with_trust_bundle(&bundle, &trust, now_unix)
        {
            Ok(seq) => {
                unsafe { *out_applied_sequence = seq };
                CrypShiftStatus::Ok
            }
            Err(e) => map_policy_error(e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    /// @notice Verifies C-ABI v1/v2 envelopes, `CSKS`/`CSSK` persistence, `CS-PQC+JWT` tokens, NULL/double-free
    ///         safety, and deterministic zeroization (compatible with `cargo +nightly miri test --no-default-features --features pure-rust`).
    #[test]
    fn ffi_c_abi_roundtrip_and_zeroize_cleanup() {
        unsafe {
            let mut engine: *mut CrypShiftEngine = ptr::null_mut();
            if cfg!(miri) {
                let fast_yaml = b"version: \"1.0\"\npolicy_id: \"miri-ffi-audit\"\nminimum_nist_level: 0\nrequire_hybrid: false\nbackend: \"rustcrypto\"\nkem:\n  active_suite: \"classical-x25519\"\n  allowed_decapsulation_suites: [\"classical-x25519\"]\nsignature:\n  active_suite: \"classical-ed25519\"\n  allowed_verification_suites: [\"classical-ed25519\"]\naead:\n  active_cipher: \"chacha20-poly1305\"\n\0";
                assert_eq!(
                    crypshift_engine_from_yaml(fast_yaml.as_ptr().cast::<c_char>(), &mut engine),
                    CrypShiftStatus::Ok
                );
            } else {
                assert_eq!(
                    crypshift_engine_new_default(&mut engine),
                    CrypShiftStatus::Ok
                );
            }
            assert!(!engine.is_null());

            let mut pk = CrypShiftBuffer {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            };
            let mut sk = CrypShiftBuffer {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            };
            assert_eq!(
                crypshift_kem_keygen(engine, &mut pk, &mut sk),
                CrypShiftStatus::Ok
            );

            let aad = b"c-abi-context";
            let msg = b"enterprise zero-trust pqc secret";
            let mut env = CrypShiftBuffer {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            };
            assert_eq!(
                crypshift_seal_envelope(
                    engine,
                    pk.ptr,
                    pk.len,
                    aad.as_ptr(),
                    aad.len(),
                    msg.as_ptr(),
                    msg.len(),
                    &mut env
                ),
                CrypShiftStatus::Ok
            );

            let mut pt = CrypShiftBuffer {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            };
            assert_eq!(
                crypshift_open_envelope(
                    engine,
                    sk.ptr,
                    sk.len,
                    aad.as_ptr(),
                    aad.len(),
                    env.ptr,
                    env.len,
                    &mut pt
                ),
                CrypShiftStatus::Ok
            );
            let recovered = core::slice::from_raw_parts(pt.ptr, pt.len);
            assert_eq!(recovered, msg);

            // Exercise v2 KemKeySet, CSKS sealing/unsealing, SigningKeySet, CSSK, PublicTrustBundle, and CS-PQC+JWT
            let mut ks: *mut CrypShiftKemKeySet = ptr::null_mut();
            assert_eq!(crypshift_kem_keyset_new(&mut ks), CrypShiftStatus::Ok);
            let mut kid_buf = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(crypshift_kem_keyset_generate_primary(ks, engine, &mut kid_buf), CrypShiftStatus::Ok);

            let kek = [0x5Au8; 32];
            let mut csks_buf = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_kem_keyset_to_sealed_bytes(ks, kek.as_ptr(), kek.len(), &mut csks_buf),
                CrypShiftStatus::Ok
            );
            let mut ks_restored: *mut CrypShiftKemKeySet = ptr::null_mut();
            assert_eq!(
                crypshift_kem_keyset_from_sealed_bytes(
                    csks_buf.ptr,
                    csks_buf.len,
                    kek.as_ptr(),
                    kek.len(),
                    &mut ks_restored
                ),
                CrypShiftStatus::Ok
            );

            let mut env_v2 = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_seal_envelope_with_keyset(
                    engine,
                    ks_restored,
                    aad.as_ptr(),
                    aad.len(),
                    msg.as_ptr(),
                    msg.len(),
                    &mut env_v2
                ),
                CrypShiftStatus::Ok
            );
            let mut pt_v2 = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_open_envelope_with_keyset(
                    engine,
                    ks_restored,
                    aad.as_ptr(),
                    aad.len(),
                    env_v2.ptr,
                    env_v2.len,
                    &mut pt_v2
                ),
                CrypShiftStatus::Ok
            );
            assert_eq!(core::slice::from_raw_parts(pt_v2.ptr, pt_v2.len), msg);

            let mut sks: *mut CrypShiftSigningKeySet = ptr::null_mut();
            assert_eq!(crypshift_signing_keyset_new(&mut sks), CrypShiftStatus::Ok);
            let mut skid_buf = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(crypshift_signing_keyset_generate_primary(sks, engine, &mut skid_buf), CrypShiftStatus::Ok);

            let claims = b"{\"sub\":\"miri\",\"iss\":\"https://idp\",\"aud\":\"api\",\"exp\":1900003600}";
            let mut tok_buf = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_issue_token_with_keyset(engine, sks, claims.as_ptr(), claims.len(), &mut tok_buf),
                CrypShiftStatus::Ok
            );
            let mut tb_buf = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_signing_keyset_export_trust_bundle_json(sks, &mut tb_buf),
                CrypShiftStatus::Ok
            );

            let mut tb_c = core::slice::from_raw_parts(tb_buf.ptr, tb_buf.len).to_vec();
            tb_c.push(0);
            let mut tok_c = core::slice::from_raw_parts(tok_buf.ptr, tok_buf.len).to_vec();
            tok_c.push(0);
            let mut iss_c = b"https://idp\0".to_vec();
            let mut aud_c = b"api\0".to_vec();
            let mut out_claims = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_verify_token_with_trust_bundle(
                    engine,
                    tb_c.as_ptr().cast::<c_char>(),
                    tok_c.as_ptr().cast::<c_char>(),
                    1,
                    1_900_000_000,
                    iss_c.as_mut_ptr().cast::<c_char>(),
                    aud_c.as_mut_ptr().cast::<c_char>(),
                    &mut out_claims
                ),
                CrypShiftStatus::Ok
            );
            assert_eq!(core::slice::from_raw_parts(out_claims.ptr, out_claims.len), claims);

            // Verify extended `_ex` C-ABI with clock_skew_secs + suite/kid outputs and NULL optional pointers under Miri
            let mut ex_claims = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            let mut ex_suite = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            let mut ex_kid = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_verify_token_with_trust_bundle_ex(
                    engine,
                    tb_c.as_ptr().cast::<c_char>(),
                    tok_c.as_ptr().cast::<c_char>(),
                    1,
                    1_900_003_604,
                    5,
                    iss_c.as_ptr().cast::<c_char>(),
                    aud_c.as_ptr().cast::<c_char>(),
                    &mut ex_claims,
                    &mut ex_suite,
                    &mut ex_kid
                ),
                CrypShiftStatus::Ok
            );
            assert_eq!(core::slice::from_raw_parts(ex_claims.ptr, ex_claims.len), claims);
            let expected_suite: &[u8] = if cfg!(miri) {
                b"classical-ed25519"
            } else {
                b"ed25519-mldsa65"
            };
            assert_eq!(
                core::slice::from_raw_parts(ex_suite.ptr, ex_suite.len),
                expected_suite
            );
            assert_eq!(
                core::slice::from_raw_parts(ex_kid.ptr, ex_kid.len),
                core::slice::from_raw_parts(skid_buf.ptr, skid_buf.len)
            );
            let mut ex_null_opt = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_verify_token_with_trust_bundle_ex(
                    engine,
                    tb_c.as_ptr().cast::<c_char>(),
                    tok_c.as_ptr().cast::<c_char>(),
                    1,
                    1_900_003_604,
                    5,
                    ptr::null(),
                    ptr::null(),
                    &mut ex_null_opt,
                    ptr::null_mut(),
                    ptr::null_mut()
                ),
                CrypShiftStatus::Ok
            );
            let mut ex_rejected = CrypShiftBuffer { ptr: ptr::null_mut(), len: 0, cap: 0 };
            assert_eq!(
                crypshift_verify_token_with_trust_bundle_ex(
                    engine,
                    tb_c.as_ptr().cast::<c_char>(),
                    tok_c.as_ptr().cast::<c_char>(),
                    1,
                    1_900_003_605,
                    5,
                    ptr::null(),
                    ptr::null(),
                    &mut ex_rejected,
                    ptr::null_mut(),
                    ptr::null_mut()
                ),
                CrypShiftStatus::PolicyViolation
            );
            crypshift_buffer_free_zeroize(&mut ex_claims);
            crypshift_buffer_free_zeroize(&mut ex_suite);
            crypshift_buffer_free_zeroize(&mut ex_kid);
            crypshift_buffer_free_zeroize(&mut ex_null_opt);
            crypshift_buffer_free_zeroize(&mut ex_rejected);

            // Double-free & NULL safety check under Miri
            crypshift_buffer_free_zeroize(&mut pk);
            crypshift_buffer_free_zeroize(&mut pk);
            crypshift_buffer_free_zeroize(ptr::null_mut());
            crypshift_buffer_free_zeroize(&mut sk);
            crypshift_buffer_free_zeroize(&mut env);
            crypshift_buffer_free_zeroize(&mut pt);
            crypshift_buffer_free_zeroize(&mut kid_buf);
            crypshift_buffer_free_zeroize(&mut csks_buf);
            crypshift_buffer_free_zeroize(&mut env_v2);
            crypshift_buffer_free_zeroize(&mut pt_v2);
            crypshift_buffer_free_zeroize(&mut skid_buf);
            crypshift_buffer_free_zeroize(&mut tok_buf);
            crypshift_buffer_free_zeroize(&mut tb_buf);
            crypshift_buffer_free_zeroize(&mut out_claims);
            assert!(sk.ptr.is_null() && sk.len == 0);

            crypshift_signing_keyset_free(sks);
            crypshift_signing_keyset_free(ptr::null_mut());
            crypshift_kem_keyset_free(ks_restored);
            crypshift_kem_keyset_free(ks);
            crypshift_kem_keyset_free(ptr::null_mut());
            crypshift_engine_free(engine);
            crypshift_engine_free(ptr::null_mut());
        }
    }
}
