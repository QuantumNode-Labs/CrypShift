//! @title CrypShift Versioned Wire Headers for Zero-Downtime Rollover
//! @author CrypShift Contributors
//! @notice Defines stack-encoded wire headers tagging keys, ciphertexts, signatures, and hybrid envelopes with suite metadata.
//! @dev Enables zero-downtime cryptographic migration (`active_suite` vs `allowed_*_suites`) without external out-of-band negotiation.
//! @custom:security Envelope headers are cryptographically bound into AEAD AAD to prevent suite-downgrade tampering.

use crate::error::PolicyError;
use crypshift_core::{AeadSuite, CryptoError, KemSuite, SigSuite};
use std::fmt;

/// @title WireHeader
/// @notice Compact 4-byte framing header `[b'C', b'S', version, suite_id]`.
/// @dev Prefixes policy-managed keys, KEM ciphertexts, and digital signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireHeader {
    /// @notice Wire framing protocol version (`0x01`).
    pub version: u8,
    /// @notice 1-byte algorithm suite wire identifier.
    pub suite_id: u8,
}

impl WireHeader {
    /// @notice 2-byte ASCII magic header (`"CS"` = `[0x43, 0x53]`).
    pub const MAGIC: [u8; 2] = *b"CS";

    /// @notice Wire format protocol version 1 (no Key ID).
    pub const VERSION_V1: u8 = 0x01;

    /// @notice Wire format protocol version 2 (includes 8-byte `KeyId` for multi-key rollover).
    pub const VERSION_V2: u8 = 0x02;

    /// @notice Exact serialized byte length of `WireHeader`.
    pub const LEN: usize = 4;

    /// @notice Builds a version-1 `WireHeader` for a `KemSuite`.
    /// @dev `const` stack constructor.
    /// @param suite Target `KemSuite`.
    /// @return `WireHeader` tagged with `suite.wire_id()`.
    #[inline]
    #[must_use]
    pub const fn for_kem(suite: KemSuite) -> Self {
        Self {
            version: Self::VERSION_V1,
            suite_id: suite.wire_id(),
        }
    }

    /// @notice Builds a version-1 `WireHeader` for a `SigSuite`.
    /// @dev `const` stack constructor.
    /// @param suite Target `SigSuite`.
    /// @return `WireHeader` tagged with `suite.wire_id()`.
    #[inline]
    #[must_use]
    pub const fn for_sig(suite: SigSuite) -> Self {
        Self {
            version: Self::VERSION_V1,
            suite_id: suite.wire_id(),
        }
    }

    /// @notice Serializes `WireHeader` into a 4-byte stack array without heap allocation.
    /// @return 4-byte array `[b'C', b'S', version, suite_id]`.
    #[inline]
    #[must_use]
    pub const fn encode(self) -> [u8; Self::LEN] {
        [Self::MAGIC[0], Self::MAGIC[1], self.version, self.suite_id]
    }

    /// @notice Parses a 4-byte `WireHeader` from the prefix of `bytes`.
    /// @dev Validates minimum length, `"CS"` magic bytes, and `VERSION_V1` compatibility.
    /// @param bytes Untrusted wire byte slice.
    /// @return Tuple `(WireHeader, remaining_payload_slice)` on valid framing, or `Err(PolicyError::InvalidWireHeader)`.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), PolicyError> {
        if bytes.len() < Self::LEN {
            return Err(PolicyError::InvalidWireHeader);
        }
        if bytes[0] != Self::MAGIC[0] || bytes[1] != Self::MAGIC[1] {
            return Err(PolicyError::InvalidWireHeader);
        }
        if bytes[2] != Self::VERSION_V1 {
            return Err(PolicyError::InvalidWireHeader);
        }
        Ok((
            Self {
                version: bytes[2],
                suite_id: bytes[3],
            },
            &bytes[Self::LEN..],
        ))
    }
}

/// @title EnvelopeHeader
/// @notice 17-byte framing header for Hybrid Post-Quantum AEAD Envelopes.
/// @dev Layout: `[b'C', b'S', 0x01, kem_suite_id (1B), aead_suite_id (1B), nonce (12B)]`.
/// @custom:security Authenticated as part of AEAD associated data (`AAD`) during `seal_envelope` and `open_envelope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// @notice KEM suite used to encapsulate the per-envelope ephemeral shared secret.
    pub kem_suite: KemSuite,
    /// @notice AEAD cipher used to encrypt and authenticate the payload.
    pub aead_suite: AeadSuite,
    /// @notice Per-envelope 96-bit (12-byte) AEAD nonce and HKDF salt.
    pub nonce: [u8; AeadSuite::NONCE_LEN],
}

impl EnvelopeHeader {
    /// @notice Exact serialized byte length of `EnvelopeHeader` (`5 + 12 = 17` bytes).
    pub const LEN: usize = 17;

    /// @notice Serializes `EnvelopeHeader` into a 17-byte stack array without heap allocation.
    /// @return 17-byte encoded header array.
    #[inline]
    #[must_use]
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = WireHeader::MAGIC[0];
        out[1] = WireHeader::MAGIC[1];
        out[2] = WireHeader::VERSION_V1;
        out[3] = self.kem_suite.wire_id();
        out[4] = self.aead_suite.wire_id();
        out[5..17].copy_from_slice(&self.nonce);
        out
    }

    /// @notice Decodes a 17-byte `EnvelopeHeader` from the prefix of `bytes`.
    /// @dev Rejects unknown `KemSuite` or `AeadSuite` wire identifiers before any cryptographic work runs.
    /// @param bytes Untrusted envelope byte slice.
    /// @return Tuple `(EnvelopeHeader, remaining_ciphertext_slice)` or `Err(PolicyError::InvalidWireHeader)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), PolicyError> {
        if bytes.len() < Self::LEN {
            return Err(PolicyError::InvalidWireHeader);
        }
        if bytes[0] != WireHeader::MAGIC[0]
            || bytes[1] != WireHeader::MAGIC[1]
            || bytes[2] != WireHeader::VERSION_V1
        {
            return Err(PolicyError::InvalidWireHeader);
        }
        let kem_suite =
            KemSuite::from_wire_id(bytes[3]).ok_or(PolicyError::InvalidWireHeader)?;
        let aead_suite =
            AeadSuite::from_wire_id(bytes[4]).ok_or(PolicyError::InvalidWireHeader)?;
        let mut nonce = [0u8; AeadSuite::NONCE_LEN];
        nonce.copy_from_slice(&bytes[5..17]);
        Ok((
            Self {
                kem_suite,
                aead_suite,
                nonce,
            },
            &bytes[Self::LEN..],
        ))
    }
}

/// @title KeyId
/// @notice Compact 8-byte (64-bit) key identifier embedded in Version 2 envelopes for zero-downtime key rotation.
/// @dev Stack-allocated `Copy` value; formats as 16 lowercase hexadecimal characters in both `Display` and `Debug`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; Self::LEN]);

impl KeyId {
    /// @notice Exact serialized byte length of a `KeyId` (`8` bytes).
    pub const LEN: usize = 8;

    /// @notice Constructs a `KeyId` from an exact 8-byte array.
    /// @param bytes Raw 8-byte key identifier.
    /// @return `KeyId` wrapping `bytes`.
    #[inline]
    #[must_use]
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// @notice Generates a fresh cryptographically random 64-bit `KeyId` via OS CSPRNG.
    /// @return Randomly generated `KeyId`, or `Err(PolicyError)` on entropy failure.
    pub fn generate() -> Result<Self, PolicyError> {
        let mut bytes = [0u8; Self::LEN];
        getrandom::getrandom(&mut bytes).map_err(|_| CryptoError::EntropyFailure)?;
        Ok(Self(bytes))
    }

    /// @notice Returns the underlying 8-byte array representation of this `KeyId`.
    /// @return Reference to the 8-byte key identifier.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// @notice Formats this `KeyId` as a 16-character lowercase hexadecimal string.
    /// @return Lowercase hex string representation.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(Self::LEN * 2);
        for &b in &self.0 {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// @notice Parses a `KeyId` from a 16-character hexadecimal string (case-insensitive).
    /// @param hex Hexadecimal string of exact length 16.
    /// @return `Ok(KeyId)` on valid hex, or `Err(PolicyError::InvalidKeyId)`.
    pub fn from_hex(hex: &str) -> Result<Self, PolicyError> {
        let raw = hex.as_bytes();
        if raw.len() != Self::LEN * 2 {
            return Err(PolicyError::InvalidKeyId);
        }
        let mut out = [0u8; Self::LEN];
        for (i, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
            let hi = decode_hex_nibble(pair[0]).ok_or(PolicyError::InvalidKeyId)?;
            let lo = decode_hex_nibble(pair[1]).ok_or(PolicyError::InvalidKeyId)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.to_hex())
    }
}

/// @notice Decodes a single ASCII hex digit into its 4-bit numeric value.
#[inline]
const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// @title EnvelopeHeaderV2
/// @notice 25-byte framing header for Version 2 Hybrid Post-Quantum AEAD Envelopes with embedded `KeyId`.
/// @dev Layout: `[b'C', b'S', 0x02, kem_suite_id (1B), aead_suite_id (1B), key_id (8B), nonce (12B)]`.
/// @custom:security Authenticated as part of AEAD associated data (`AAD`) during sealing and opening to prevent suite or key-ID tampering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeaderV2 {
    /// @notice KEM suite used to encapsulate the per-envelope ephemeral shared secret.
    pub kem_suite: KemSuite,
    /// @notice AEAD cipher used to encrypt and authenticate the payload.
    pub aead_suite: AeadSuite,
    /// @notice 8-byte recipient `KeyId` enabling O(1) key lookup during multi-key rollover.
    pub key_id: KeyId,
    /// @notice Per-envelope 96-bit (12-byte) AEAD nonce and HKDF salt.
    pub nonce: [u8; AeadSuite::NONCE_LEN],
}

impl EnvelopeHeaderV2 {
    /// @notice Exact serialized byte length of `EnvelopeHeaderV2` (`5 + 8 + 12 = 25` bytes).
    pub const LEN: usize = 25;

    /// @notice Serializes `EnvelopeHeaderV2` into a 25-byte stack array without heap allocation.
    /// @return 25-byte encoded header array.
    #[inline]
    #[must_use]
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = WireHeader::MAGIC[0];
        out[1] = WireHeader::MAGIC[1];
        out[2] = WireHeader::VERSION_V2;
        out[3] = self.kem_suite.wire_id();
        out[4] = self.aead_suite.wire_id();
        out[5..13].copy_from_slice(self.key_id.as_bytes());
        out[13..25].copy_from_slice(&self.nonce);
        out
    }

    /// @notice Decodes a 25-byte `EnvelopeHeaderV2` from the prefix of `bytes`.
    /// @dev Rejects non-v2 headers and unknown `KemSuite` or `AeadSuite` wire identifiers before any cryptographic work runs.
    /// @param bytes Untrusted Version 2 envelope byte slice.
    /// @return Tuple `(EnvelopeHeaderV2, remaining_ciphertext_slice)` or `Err(PolicyError::InvalidWireHeader)`.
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
        let kem_suite =
            KemSuite::from_wire_id(bytes[3]).ok_or(PolicyError::InvalidWireHeader)?;
        let aead_suite =
            AeadSuite::from_wire_id(bytes[4]).ok_or(PolicyError::InvalidWireHeader)?;
        let mut kid = [0u8; KeyId::LEN];
        kid.copy_from_slice(&bytes[5..13]);
        let mut nonce = [0u8; AeadSuite::NONCE_LEN];
        nonce.copy_from_slice(&bytes[13..25]);
        Ok((
            Self {
                kem_suite,
                aead_suite,
                key_id: KeyId::from_bytes(kid),
                nonce,
            },
            &bytes[Self::LEN..],
        ))
    }
}

/// @title EnvelopeMetadata
/// @notice Version-agnostic metadata extracted from any CrypShift envelope (v1 or v2) without touching secret keys.
/// @dev Used by migration scanners, lazy re-encryption hooks, and audit telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeMetadata {
    /// @notice Envelope wire protocol version (`0x01` or `0x02`).
    pub version: u8,
    /// @notice KEM suite tag declared in the envelope header.
    pub kem_suite: KemSuite,
    /// @notice AEAD cipher tag declared in the envelope header.
    pub aead_suite: AeadSuite,
    /// @notice Recipient `KeyId` (`Some(kid)` for v2 envelopes, `None` for legacy v1 envelopes).
    pub key_id: Option<KeyId>,
    /// @notice Per-envelope 96-bit AEAD nonce.
    pub nonce: [u8; AeadSuite::NONCE_LEN],
}

/// @notice Inspects a serialized CrypShift envelope (v1 or v2) without decrypting or accessing secret keys.
/// @dev Validates magic bytes, version tag, and known suite identifiers. Does not authenticate ciphertext integrity.
/// @param envelope Raw serialized envelope bytes.
/// @return `Ok(EnvelopeMetadata)` on valid framing, or `Err(PolicyError::InvalidWireHeader)`.
pub fn inspect_envelope(envelope: &[u8]) -> Result<EnvelopeMetadata, PolicyError> {
    if envelope.len() < 3
        || envelope[0] != WireHeader::MAGIC[0]
        || envelope[1] != WireHeader::MAGIC[1]
    {
        return Err(PolicyError::InvalidWireHeader);
    }
    match envelope[2] {
        WireHeader::VERSION_V1 => {
            let (hdr, _) = EnvelopeHeader::decode(envelope)?;
            Ok(EnvelopeMetadata {
                version: WireHeader::VERSION_V1,
                kem_suite: hdr.kem_suite,
                aead_suite: hdr.aead_suite,
                key_id: None,
                nonce: hdr.nonce,
            })
        }
        WireHeader::VERSION_V2 => {
            let (hdr, _) = EnvelopeHeaderV2::decode(envelope)?;
            Ok(EnvelopeMetadata {
                version: WireHeader::VERSION_V2,
                kem_suite: hdr.kem_suite,
                aead_suite: hdr.aead_suite,
                key_id: Some(hdr.key_id),
                nonce: hdr.nonce,
            })
        }
        _ => Err(PolicyError::InvalidWireHeader),
    }
}
