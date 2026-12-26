//! @title CrypShift RFC 7468 PEM Armor and Base64url Codec
//! @author CrypShift Contributors
//! @notice Provides strict pure-Rust Base64, Base64url (unpadded), and PEM armor encoding/decoding
//!         for CrypShift keys, signatures, and hybrid envelopes.
//! @dev Zero external crate dependencies; rejects non-canonical padding, trailing garbage, and label mismatches.
//! @custom:security `decode_pem_secret` wraps decoded private key material directly in `SecretVec` and zeroizes temporary Base64 buffers.

use crate::error::PolicyError;
use crypshift_core::{CryptoError, SecretVec};
use zeroize::Zeroize;

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// @title PemKind
/// @notice Standard CrypShift PEM armor labels aligned with RFC 7468 framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PemKind {
    /// @notice Tagged KEM or Signature public key (`CRYPSHIFT PUBLIC KEY`).
    PublicKey,
    /// @notice Tagged KEM or Signature private key (`CRYPSHIFT PRIVATE KEY`).
    PrivateKey,
    /// @notice Tagged hybrid signature (`CRYPSHIFT SIGNATURE`).
    Signature,
    /// @notice Hybrid PQC AEAD envelope (`CRYPSHIFT ENVELOPE`).
    Envelope,
}

impl PemKind {
    /// @notice Returns the canonical PEM header/footer label string.
    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PublicKey => "CRYPSHIFT PUBLIC KEY",
            Self::PrivateKey => "CRYPSHIFT PRIVATE KEY",
            Self::Signature => "CRYPSHIFT SIGNATURE",
            Self::Envelope => "CRYPSHIFT ENVELOPE",
        }
    }
}

/// @notice Encodes raw bytes using standard Base64 with `=` padding.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    encode_b64_with_alphabet(input, B64_STD, true)
}

/// @notice Encodes raw bytes using URL-safe Base64 without padding (RFC 7515 / JWT compatible).
#[must_use]
pub fn encode_base64url(input: &[u8]) -> String {
    encode_b64_with_alphabet(input, B64_URL, false)
}

/// @notice Decodes standard padded Base64 strictly rejecting invalid characters or non-canonical padding.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, PolicyError> {
    decode_b64_with_alphabet(input.as_bytes(), false, true)
}

/// @notice Decodes unpadded URL-safe Base64 strictly rejecting `=`, whitespace, or standard `+`/`/` characters.
pub fn decode_base64url(input: &str) -> Result<Vec<u8>, PolicyError> {
    decode_b64_with_alphabet(input.as_bytes(), true, false)
}

fn encode_b64_with_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        out.push(alphabet[(b0 >> 2) as usize] as char);
        out.push(alphabet[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[(b2 & 0x3F) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

#[inline]
fn decode_b64_char(byte: u8, url_safe: bool) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' if !url_safe => Some(62),
        b'/' if !url_safe => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

fn decode_b64_with_alphabet(
    bytes: &[u8],
    url_safe: bool,
    require_padding: bool,
) -> Result<Vec<u8>, PolicyError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if require_padding && !bytes.len().is_multiple_of(4) {
        return Err(PolicyError::InvalidWireHeader);
    }
    if !require_padding && bytes.len() % 4 == 1 {
        return Err(PolicyError::InvalidWireHeader);
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0usize;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        if rem < 2 {
            return Err(PolicyError::InvalidWireHeader);
        }
        let c0 = decode_b64_char(bytes[i], url_safe).ok_or(PolicyError::InvalidWireHeader)?;
        let c1 = decode_b64_char(bytes[i + 1], url_safe).ok_or(PolicyError::InvalidWireHeader)?;

        let (c2, pad2) = if rem > 2 {
            if bytes[i + 2] == b'=' {
                if !require_padding || rem != 4 || bytes[i + 3] != b'=' {
                    return Err(PolicyError::InvalidWireHeader);
                }
                (0u8, true)
            } else {
                (
                    decode_b64_char(bytes[i + 2], url_safe).ok_or(PolicyError::InvalidWireHeader)?,
                    false,
                )
            }
        } else {
            (0u8, true)
        };

        let (c3, pad3) = if rem > 3 {
            if bytes[i + 3] == b'=' {
                if !require_padding || rem != 4 {
                    return Err(PolicyError::InvalidWireHeader);
                }
                (0u8, true)
            } else if pad2 {
                return Err(PolicyError::InvalidWireHeader);
            } else {
                (
                    decode_b64_char(bytes[i + 3], url_safe).ok_or(PolicyError::InvalidWireHeader)?,
                    false,
                )
            }
        } else {
            (0u8, true)
        };

        // Reject non-canonical trailing unused bits
        if pad2 && (c1 & 0x0F) != 0 {
            return Err(PolicyError::InvalidWireHeader);
        }
        if !pad2 && pad3 && (c2 & 0x03) != 0 {
            return Err(PolicyError::InvalidWireHeader);
        }

        out.push((c0 << 2) | (c1 >> 4));
        if !pad2 {
            out.push((c1 << 4) | (c2 >> 2));
        }
        if !pad3 {
            out.push((c2 << 6) | c3);
        }
        i += 4;
    }
    Ok(out)
}

/// @notice Encodes arbitrary protocol bytes into RFC 7468 PEM armor with 64-character line wrapping.
/// @param kind `PemKind` specifying the armor label.
/// @param data Raw protocol payload bytes.
/// @return PEM-armored ASCII string.
#[must_use]
pub fn encode_pem(kind: PemKind, data: &[u8]) -> String {
    let b64 = encode_base64(data);
    let label = kind.label();
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 48);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// @notice Decodes PEM-armored bytes after strictly verifying matching `BEGIN`/`END` headers for `expected_kind`.
/// @param expected_kind Required `PemKind` label.
/// @param pem Input PEM ASCII string.
/// @return Decoded byte vector, or `Err(PolicyError::InvalidWireHeader)`.
pub fn decode_pem(expected_kind: PemKind, pem: &str) -> Result<Vec<u8>, PolicyError> {
    let mut body = extract_pem_body(expected_kind, pem)?;
    let decoded = decode_base64(&body);
    body.zeroize();
    decoded
}

/// @notice Decodes PEM-armored secret key material directly into a zeroizing `SecretVec`.
/// @dev Zeroizes intermediate Base64 strings before returning.
/// @param expected_kind Required `PemKind` label (typically `PemKind::PrivateKey`).
/// @param pem Input PEM ASCII string.
/// @return Zeroizing `SecretVec`, or `Err(PolicyError::Crypto(CryptoError::InvalidKey))`.
pub fn decode_pem_secret(expected_kind: PemKind, pem: &str) -> Result<SecretVec, PolicyError> {
    let mut body = extract_pem_body(expected_kind, pem)
        .map_err(|_| PolicyError::Crypto(CryptoError::InvalidKey))?;
    let res = decode_base64(&body).map(SecretVec::new);
    body.zeroize();
    res.map_err(|_| PolicyError::Crypto(CryptoError::InvalidKey))
}

fn extract_pem_body(expected_kind: PemKind, pem: &str) -> Result<String, PolicyError> {
    let begin = format!("-----BEGIN {}-----", expected_kind.label());
    let end = format!("-----END {}-----", expected_kind.label());

    let trimmed = pem.trim();
    let rest = trimmed
        .strip_prefix(&begin)
        .ok_or(PolicyError::InvalidWireHeader)?;
    let body_raw = rest
        .strip_suffix(&end)
        .ok_or(PolicyError::InvalidWireHeader)?;

    // Ensure no embedded duplicate headers/footers exist inside the body
    if body_raw.contains("-----BEGIN ") || body_raw.contains("-----END ") {
        return Err(PolicyError::InvalidWireHeader);
    }

    let mut clean = String::with_capacity(body_raw.len());
    for line in body_raw.lines() {
        let l = line.trim();
        if !l.is_empty() {
            clean.push_str(l);
        }
    }
    Ok(clean)
}

