//! @title CrypShift Streaming Hybrid Post-Quantum AEAD (STREAM Construction)
//! @author CrypShift Contributors
//! @notice Provides constant-memory chunked hybrid PQC encryption (`seal_stream` / `open_stream`) for large files,
//!         backups, and object-store blobs over arbitrary `std::io::Read` / `std::io::Write` streams.
//! @dev Implements the STREAM online AEAD construction with per-chunk nonces `[nonce_prefix (7B) || chunk_index (4B) || is_final (1B)]`
//!      to prevent chunk reordering, truncation, and trailing-byte extension attacks.
//! @custom:security Enforces `#![forbid(unsafe_code)]`, bounds `chunk_size` to `[1 KiB, 16 MiB]` to prevent OOM DoS,
//!                  authenticates `StreamHeader || kem_ct || caller_aad` on every chunk, and wipes transient chunk buffers.

#![forbid(unsafe_code)]

use crate::engine::PolicyEngine;
use crate::error::PolicyError;
use crate::keyset::KemKeySet;
use crate::wire::{KeyId, WireHeader};
use crypshift_core::{
    AeadSuite, CryptoError, KemSuite, SecretBytes, SharedSecret, derive_aead_key,
};
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// @notice 4-byte ASCII magic header (`"CSST"`) identifying a CrypShift STREAM encrypted stream.
pub const STREAM_MAGIC: [u8; 4] = *b"CSST";
/// @notice CrypShift STREAM wire protocol version (`0x01`).
pub const STREAM_VERSION_V1: u8 = 0x01;
/// @notice Default plaintext chunk size (`64 KiB`) balancing throughput and memory footprint.
pub const DEFAULT_STREAM_CHUNK_SIZE: u32 = 64 * 1024;
/// @notice Minimum permitted chunk size (`1 KiB`).
pub const MIN_STREAM_CHUNK_SIZE: u32 = 1024;
/// @notice Maximum permitted chunk size (`16 MiB`) enforced on untrusted headers to prevent OOM DoS.
pub const MAX_STREAM_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

const STREAM_KEY_HKDF_INFO: &[u8] = b"CrypShift-Stream-Key-v1";
const STREAM_NONCE_HKDF_INFO: &[u8] = b"CrypShift-Stream-Nonce-v1";

/// @title StreamHeader
/// @notice 32-byte framing header prefixed to every CrypShift STREAM encrypted stream.
/// @dev Layout: `["CSST" (4B) || version (1B) || kem_suite (1B) || aead_suite (1B) || reserved (1B) || key_id (8B) || chunk_size_be (4B) || salt (12B)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamHeader {
    /// @notice KEM suite used to encapsulate the stream session secret.
    pub kem_suite: KemSuite,
    /// @notice AEAD cipher used to seal every chunk.
    pub aead_suite: AeadSuite,
    /// @notice Recipient 64-bit `KeyId` enabling O(1) key lookup in `KemKeySet`.
    pub key_id: KeyId,
    /// @notice Plaintext chunk size in bytes (`1 KiB ..= 16 MiB`).
    pub chunk_size: u32,
    /// @notice 12-byte random HKDF salt unique to this stream.
    pub salt: [u8; AeadSuite::NONCE_LEN],
}

impl StreamHeader {
    /// @notice Exact serialized length of `StreamHeader` (`32` bytes).
    pub const LEN: usize = 32;

    /// @notice Serializes `StreamHeader` into a 32-byte stack array.
    /// @return 32-byte encoded stream header.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&STREAM_MAGIC);
        out[4] = STREAM_VERSION_V1;
        out[5] = self.kem_suite.wire_id();
        out[6] = self.aead_suite.wire_id();
        out[7] = 0x00;
        out[8..16].copy_from_slice(self.key_id.as_bytes());
        out[16..20].copy_from_slice(&self.chunk_size.to_be_bytes());
        out[20..32].copy_from_slice(&self.salt);
        out
    }

    /// @notice Decodes and validates a 32-byte `StreamHeader`.
    /// @dev Rejects unknown magic, version, suites, non-zero reserved byte, or out-of-bounds `chunk_size`.
    /// @param bytes Exact 32-byte header slice.
    /// @return `Ok(StreamHeader)` or `Err(PolicyError::InvalidWireHeader)`.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() != Self::LEN {
            return Err(PolicyError::InvalidWireHeader);
        }
        if bytes[0..4] != STREAM_MAGIC || bytes[4] != STREAM_VERSION_V1 || bytes[7] != 0x00 {
            return Err(PolicyError::InvalidWireHeader);
        }
        let kem_suite =
            KemSuite::from_wire_id(bytes[5]).ok_or(PolicyError::InvalidWireHeader)?;
        let aead_suite =
            AeadSuite::from_wire_id(bytes[6]).ok_or(PolicyError::InvalidWireHeader)?;
        let mut kid = [0u8; KeyId::LEN];
        kid.copy_from_slice(&bytes[8..16]);
        let chunk_size = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_STREAM_CHUNK_SIZE..=MAX_STREAM_CHUNK_SIZE).contains(&chunk_size) {
            return Err(PolicyError::InvalidWireHeader);
        }
        let mut salt = [0u8; AeadSuite::NONCE_LEN];
        salt.copy_from_slice(&bytes[20..32]);
        Ok(Self {
            kem_suite,
            aead_suite,
            key_id: KeyId::from_bytes(kid),
            chunk_size,
            salt,
        })
    }
}

/// @notice Constructs the deterministic 12-byte STREAM chunk nonce `[prefix (7B) || index_be (4B) || is_final (1B)]`.
#[inline]
fn stream_chunk_nonce(prefix: &[u8; 7], index: u32, is_final: bool) -> [u8; AeadSuite::NONCE_LEN] {
    let mut nonce = [0u8; AeadSuite::NONCE_LEN];
    nonce[0..7].copy_from_slice(prefix);
    nonce[7..11].copy_from_slice(&index.to_be_bytes());
    nonce[11] = u8::from(is_final);
    nonce
}

/// @notice Reads up to `buf.len()` bytes from `reader`, returning fewer only on EOF.
fn read_chunk_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, PolicyError> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = reader.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

/// @notice Encrypts an arbitrary-length byte stream from `reader` into `writer` using CrypShift STREAM
///         under the active policy and `keyset`'s primary key.
/// @dev Operates in O(`chunk_size`) memory regardless of total stream length. Empty inputs produce
///      a single authenticated empty final chunk so empty files are tamper-evident.
/// @param engine Active `PolicyEngine` governing AEAD cipher and backend selection.
/// @param keyset `KemKeySet` holding the active `Primary` keypair.
/// @param aad Caller-supplied associated data bound to the entire stream.
/// @param chunk_size Plaintext chunk size in bytes (clamped/validated to `[1 KiB, 16 MiB]`).
/// @param reader Plaintext input stream.
/// @param writer Ciphertext output stream.
/// @return Total number of plaintext bytes sealed.
pub fn seal_stream<R: Read, W: Write>(
    engine: &PolicyEngine,
    keyset: &KemKeySet,
    aad: &[u8],
    chunk_size: u32,
    reader: &mut R,
    writer: &mut W,
) -> Result<u64, PolicyError> {
    if !(MIN_STREAM_CHUNK_SIZE..=MAX_STREAM_CHUNK_SIZE).contains(&chunk_size) {
        return Err(PolicyError::InvalidWireHeader);
    }

    let (primary_id, tagged_pk) = keyset.primary_public_key()?;
    let (pk_hdr, raw_pk) = WireHeader::decode(tagged_pk)?;
    let (policy, backend) = engine.snapshot_policy_and_backend()?;

    let kem_suite = KemSuite::from_wire_id(pk_hdr.suite_id).ok_or(
        PolicyError::SuiteDisallowedByPolicy {
            wire_id: pk_hdr.suite_id,
            policy_id: policy.as_policy().policy_id.clone(),
        },
    )?;
    if !policy.allows_kem(kem_suite) {
        return Err(PolicyError::SuiteDisallowedByPolicy {
            wire_id: pk_hdr.suite_id,
            policy_id: policy.as_policy().policy_id.clone(),
        });
    }

    let aead_suite = policy.as_policy().aead.active_cipher;
    let mut salt = [0u8; AeadSuite::NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| CryptoError::EntropyFailure)?;

    let header = StreamHeader {
        kem_suite,
        aead_suite,
        key_id: primary_id,
        chunk_size,
        salt,
    };
    let header_bytes = header.encode();

    let mut kem_ct = vec![0u8; kem_suite.ciphertext_len()];
    let mut ss = SharedSecret::zeroed();
    backend.encapsulate_into(kem_suite, raw_pk, &mut kem_ct, &mut ss)?;

    let mut aead_key = SecretBytes::<32>::zeroed();
    derive_aead_key(&ss, Some(&salt), STREAM_KEY_HKDF_INFO, &mut aead_key)?;

    let mut nonce_mat = SecretBytes::<32>::zeroed();
    derive_aead_key(&ss, Some(&salt), STREAM_NONCE_HKDF_INFO, &mut nonce_mat)?;
    let mut nonce_prefix = [0u8; 7];
    nonce_prefix.copy_from_slice(&nonce_mat.as_slice()[..7]);

    let mut bound_aad = Vec::with_capacity(StreamHeader::LEN + kem_ct.len() + aad.len());
    bound_aad.extend_from_slice(&header_bytes);
    bound_aad.extend_from_slice(&kem_ct);
    bound_aad.extend_from_slice(aad);

    writer.write_all(&header_bytes)?;
    writer.write_all(&kem_ct)?;

    let csize = chunk_size as usize;
    let mut curr_buf = Zeroizing::new(vec![0u8; csize]);
    let mut next_buf = Zeroizing::new(vec![0u8; csize]);

    let mut curr_len = read_chunk_exact_or_eof(reader, &mut curr_buf)?;
    let mut total_bytes: u64 = 0;
    let mut chunk_index: u32 = 0;

    loop {
        let next_len = if curr_len == csize {
            read_chunk_exact_or_eof(reader, &mut next_buf)?
        } else {
            0
        };
        let is_final = next_len == 0;
        let nonce = stream_chunk_nonce(&nonce_prefix, chunk_index, is_final);
        let ct = backend.seal(
            aead_suite,
            &aead_key,
            &nonce,
            &bound_aad,
            &curr_buf[..curr_len],
        )?;
        let ct_len = u32::try_from(ct.len()).map_err(|_| CryptoError::BackendFailure)?;
        writer.write_all(&ct_len.to_be_bytes())?;
        writer.write_all(&ct)?;

        total_bytes = total_bytes.saturating_add(curr_len as u64);
        if is_final {
            break;
        }
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(CryptoError::BackendFailure)?;
        std::mem::swap(&mut curr_buf, &mut next_buf);
        curr_len = next_len;
    }

    writer.flush()?;
    Ok(total_bytes)
}

/// @notice Decrypts and authenticates a CrypShift STREAM byte stream from `reader` into `writer`
///         by resolving the recipient key from `keyset` and enforcing active policy allow-lists.
/// @dev Rejects chunk reordering, premature truncation (missing final chunk flag), and trailing bytes
///      after the authenticated final chunk.
/// @param engine Active `PolicyEngine` enforcing suite allow-lists.
/// @param keyset `KemKeySet` containing primary and rollover decryption keys.
/// @param aad Caller-supplied associated data expected to match sealing context.
/// @param reader Encrypted input stream.
/// @param writer Authenticated plaintext output stream.
/// @return Total number of authenticated plaintext bytes written.
pub fn open_stream<R: Read, W: Write>(
    engine: &PolicyEngine,
    keyset: &KemKeySet,
    aad: &[u8],
    reader: &mut R,
    writer: &mut W,
) -> Result<u64, PolicyError> {
    let mut header_bytes = [0u8; StreamHeader::LEN];
    reader
        .read_exact(&mut header_bytes)
        .map_err(|_| PolicyError::InvalidWireHeader)?;
    let header = StreamHeader::decode(&header_bytes)?;

    let tagged_sk = keyset.secret_key_for_decryption(header.key_id)?;
    let (sk_hdr, raw_sk) = WireHeader::decode(tagged_sk)?;
    let (policy, backend) = engine.snapshot_policy_and_backend()?;

    if sk_hdr.suite_id != header.kem_suite.wire_id() {
        return Err(PolicyError::Crypto(CryptoError::InvalidKey));
    }
    if !policy.allows_kem(header.kem_suite) {
        return Err(PolicyError::SuiteDisallowedByPolicy {
            wire_id: header.kem_suite.wire_id(),
            policy_id: policy.as_policy().policy_id.clone(),
        });
    }
    if !policy.allows_aead(header.aead_suite) {
        return Err(PolicyError::SuiteDisallowedByPolicy {
            wire_id: header.aead_suite.wire_id(),
            policy_id: policy.as_policy().policy_id.clone(),
        });
    }

    let mut kem_ct = vec![0u8; header.kem_suite.ciphertext_len()];
    reader
        .read_exact(&mut kem_ct)
        .map_err(|_| PolicyError::Crypto(CryptoError::DecapsulationFailed))?;

    let mut ss = SharedSecret::zeroed();
    backend.decapsulate_into(header.kem_suite, raw_sk, &kem_ct, &mut ss)?;

    let mut aead_key = SecretBytes::<32>::zeroed();
    derive_aead_key(&ss, Some(&header.salt), STREAM_KEY_HKDF_INFO, &mut aead_key)?;

    let mut nonce_mat = SecretBytes::<32>::zeroed();
    derive_aead_key(
        &ss,
        Some(&header.salt),
        STREAM_NONCE_HKDF_INFO,
        &mut nonce_mat,
    )?;
    let mut nonce_prefix = [0u8; 7];
    nonce_prefix.copy_from_slice(&nonce_mat.as_slice()[..7]);

    let mut bound_aad = Vec::with_capacity(StreamHeader::LEN + kem_ct.len() + aad.len());
    bound_aad.extend_from_slice(&header_bytes);
    bound_aad.extend_from_slice(&kem_ct);
    bound_aad.extend_from_slice(aad);

    let max_ct_len = (header.chunk_size as usize) + AeadSuite::TAG_LEN;
    let mut chunk_index: u32 = 0;
    let mut total_bytes: u64 = 0;
    let mut len_buf = [0u8; 4];

    loop {
        reader
            .read_exact(&mut len_buf)
            .map_err(|_| PolicyError::Crypto(CryptoError::DecapsulationFailed))?;
        let ct_len = u32::from_be_bytes(len_buf) as usize;
        if ct_len < AeadSuite::TAG_LEN || ct_len > max_ct_len {
            return Err(PolicyError::Crypto(CryptoError::DecapsulationFailed));
        }

        let mut ct_buf = vec![0u8; ct_len];
        reader
            .read_exact(&mut ct_buf)
            .map_err(|_| PolicyError::Crypto(CryptoError::DecapsulationFailed))?;

        // Try non-final chunk first; if that fails, try final chunk tag.
        let non_final_nonce = stream_chunk_nonce(&nonce_prefix, chunk_index, false);
        match backend.open(
            header.aead_suite,
            &aead_key,
            &non_final_nonce,
            &bound_aad,
            &ct_buf,
        ) {
            Ok(pt) => {
                writer.write_all(pt.as_slice())?;
                total_bytes = total_bytes.saturating_add(pt.len() as u64);
                chunk_index = chunk_index
                    .checked_add(1)
                    .ok_or(CryptoError::DecapsulationFailed)?;
            }
            Err(_) => {
                let final_nonce = stream_chunk_nonce(&nonce_prefix, chunk_index, true);
                let pt = backend.open(
                    header.aead_suite,
                    &aead_key,
                    &final_nonce,
                    &bound_aad,
                    &ct_buf,
                )?;
                // Verify no trailing bytes exist after the authenticated final chunk.
                let mut trailing = [0u8; 1];
                if reader.read(&mut trailing)? != 0 {
                    return Err(PolicyError::Crypto(CryptoError::DecapsulationFailed));
                }
                writer.write_all(pt.as_slice())?;
                total_bytes = total_bytes.saturating_add(pt.len() as u64);
                break;
            }
        }
    }

    writer.flush()?;
    Ok(total_bytes)
}
