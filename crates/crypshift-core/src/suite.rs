//! @title CrypShift Cryptographic Algorithm Suites and Wire Metrics
//! @author CrypShift Contributors
//! @notice Enumerates supported Hybrid Post-Quantum, Classical Transition, and AEAD algorithm suites.
//! @dev Provides compile-time wire lengths, NIST security categories, and domain-separation identifiers.

use serde::{Deserialize, Serialize};

/// @notice Maximum KEM public key length across all supported suites (`X25519-MLKEM1024` = 1600 bytes).
/// @dev Enables zero-allocation stack buffer sizing on hot paths.
pub const MAX_KEM_PK_LEN: usize = 32 + 1568;

/// @notice Maximum KEM secret key length across all supported suites (`X25519-MLKEM1024` = 3200 bytes).
/// @dev Matches 32-byte X25519 scalar plus 3168-byte FIPS 203 ML-KEM-1024 expanded decapsulation key.
pub const MAX_KEM_SK_LEN: usize = 32 + 3168;

/// @notice Maximum KEM ciphertext length across all supported suites (`X25519-MLKEM1024` = 1600 bytes).
/// @dev Matches 32-byte ephemeral X25519 point plus 1568-byte FIPS 203 ML-KEM-1024 ciphertext.
pub const MAX_KEM_CT_LEN: usize = 32 + 1568;

/// @notice Canonical shared secret length in bytes produced by all KEM suites.
pub const SHARED_SECRET_LEN: usize = 32;

/// @notice Maximum signature public key length across all supported suites (`Ed25519-MLDSA87` = 2624 bytes).
pub const MAX_SIG_PK_LEN: usize = 32 + 2592;

/// @notice Maximum signature secret seed length across all supported suites (`Ed25519-MLDSA87` = 64 bytes).
pub const MAX_SIG_SK_LEN: usize = 32 + 32;

/// @notice Maximum signature length across all supported suites (`Ed25519-MLDSA87` = 4691 bytes).
pub const MAX_SIG_LEN: usize = 64 + 4627;

/// @title KemSuite
/// @notice Key Encapsulation Mechanism (KEM) algorithm suites governed by CrypShift policies.
/// @dev Serializes to kebab-case identifiers used in YAML and JSON policy declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KemSuite {
    /// @notice Hybrid X25519 + NIST FIPS 203 ML-KEM-768 (Default suite, NIST Quantum Category 3).
    #[serde(rename = "x25519-mlkem768")]
    X25519MlKem768,
    /// @notice Hybrid X25519 + NIST FIPS 203 ML-KEM-1024 (High-security suite, NIST Quantum Category 5).
    #[serde(rename = "x25519-mlkem1024")]
    X25519MlKem1024,
    /// @notice Pure Post-Quantum NIST FIPS 203 ML-KEM-768 (NIST Quantum Category 3; permitted when `require_hybrid = false`).
    #[serde(rename = "mlkem768")]
    MlKem768,
    /// @notice Pure Post-Quantum NIST FIPS 203 ML-KEM-1024 (CNSA 2.0 / NIST Quantum Category 5; permitted when `require_hybrid = false`).
    #[serde(rename = "mlkem1024")]
    MlKem1024,
    /// @notice Legacy classical X25519-only KEM for controlled migration testing (rejected when `require_hybrid = true`).
    #[serde(rename = "classical-x25519")]
    ClassicalX25519,
}

impl KemSuite {
    /// @notice Returns the compact 1-byte wire identifier for `WireHeader` framing.
    /// @dev Stable across versions to guarantee backward-compatible algorithm rollover.
    /// @return Unsigned 8-bit suite wire tag.
    #[inline]
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        match self {
            Self::X25519MlKem768 => 0x01,
            Self::X25519MlKem1024 => 0x02,
            Self::MlKem768 => 0x03,
            Self::MlKem1024 => 0x04,
            Self::ClassicalX25519 => 0x10,
        }
    }

    /// @notice Decodes a `KemSuite` from its 1-byte wire identifier.
    /// @dev Returns `None` for unknown or non-KEM wire tags.
    /// @param id Raw 1-byte wire identifier read from `WireHeader`.
    /// @return `Some(KemSuite)` if recognized, `None` otherwise.
    #[inline]
    #[must_use]
    pub const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            0x01 => Some(Self::X25519MlKem768),
            0x02 => Some(Self::X25519MlKem1024),
            0x03 => Some(Self::MlKem768),
            0x04 => Some(Self::MlKem1024),
            0x10 => Some(Self::ClassicalX25519),
            _ => None,
        }
    }

    /// @notice Returns the canonical kebab-case string name of the KEM suite.
    /// @dev Matches declarative YAML/JSON `serde` representation.
    /// @return Static string slice naming the suite.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "x25519-mlkem768",
            Self::X25519MlKem1024 => "x25519-mlkem1024",
            Self::MlKem768 => "mlkem768",
            Self::MlKem1024 => "mlkem1024",
            Self::ClassicalX25519 => "classical-x25519",
        }
    }

    /// @notice Parses a `KemSuite` from its canonical kebab-case identifier.
    /// @dev Performs exact case-sensitive matching.
    /// @param name Input suite identifier string.
    /// @return `Some(KemSuite)` if valid, `None` otherwise.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "x25519-mlkem768" => Some(Self::X25519MlKem768),
            "x25519-mlkem1024" => Some(Self::X25519MlKem1024),
            "mlkem768" => Some(Self::MlKem768),
            "mlkem1024" => Some(Self::MlKem1024),
            "classical-x25519" => Some(Self::ClassicalX25519),
            _ => None,
        }
    }

    /// @notice Indicates whether this suite combines classical ECDH and post-quantum lattice KEM primitives.
    /// @dev Enforced by Shift-Left policy validation whenever `require_hybrid` is enabled.
    /// @return `true` for hybrid classical+PQC suites, `false` for pure-PQC or classical-only suites.
    #[inline]
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::X25519MlKem768 | Self::X25519MlKem1024)
    }

    /// @notice Returns the NIST Post-Quantum Security Category provided by this suite.
    /// @dev Returns `0` for classical-only primitives vulnerable to Shor's algorithm.
    /// @return NIST security category (`0`, `3`, or `5`).
    #[inline]
    #[must_use]
    pub const fn nist_level(self) -> u8 {
        match self {
            Self::X25519MlKem768 | Self::MlKem768 => 3,
            Self::X25519MlKem1024 | Self::MlKem1024 => 5,
            Self::ClassicalX25519 => 0,
        }
    }

    /// @notice Returns the exact public encapsulation key byte length for this suite.
    /// @dev Concatenation layout for hybrid suites is `pk_x25519 (32B) || pk_mlkem`.
    /// @return Public key size in bytes.
    #[inline]
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 32 + 1184,
            Self::X25519MlKem1024 => 32 + 1568,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
            Self::ClassicalX25519 => 32,
        }
    }

    /// @notice Returns the exact secret decapsulation key byte length for this suite.
    /// @dev Concatenation layout for hybrid suites is `sk_x25519 (32B) || dk_mlkem_expanded`.
    /// @return Secret key size in bytes.
    #[inline]
    #[must_use]
    pub const fn secret_key_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 32 + 2400,
            Self::X25519MlKem1024 => 32 + 3168,
            Self::MlKem768 => 2400,
            Self::MlKem1024 => 3168,
            Self::ClassicalX25519 => 32,
        }
    }

    /// @notice Returns the exact raw ciphertext byte length for this suite (excluding `WireHeader`).
    /// @dev Concatenation layout for hybrid suites is `ct_x25519 (32B) || ct_mlkem`.
    /// @return Ciphertext size in bytes.
    #[inline]
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::X25519MlKem768 => 32 + 1088,
            Self::X25519MlKem1024 => 32 + 1568,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
            Self::ClassicalX25519 => 32,
        }
    }

    /// @notice Returns the domain-separation ASCII label bound into the SHA3-256 KEM combiner.
    /// @dev Prevents cross-suite key derivation collisions.
    /// @return Static byte slice with unique protocol and suite label.
    #[inline]
    #[must_use]
    pub const fn combiner_label(self) -> &'static [u8] {
        match self {
            Self::X25519MlKem768 => b"CrypShift-KEM-v1:X25519-MLKEM768",
            Self::X25519MlKem1024 => b"CrypShift-KEM-v1:X25519-MLKEM1024",
            Self::MlKem768 => b"CrypShift-KEM-v1:Pure-MLKEM768",
            Self::MlKem1024 => b"CrypShift-KEM-v1:Pure-MLKEM1024",
            Self::ClassicalX25519 => b"CrypShift-KEM-v1:Classical-X25519",
        }
    }
}

/// @title SigSuite
/// @notice Digital Signature algorithm suites governed by CrypShift policies.
/// @dev Supports hybrid Ed25519 + NIST FIPS 204 ML-DSA, pure FIPS 204 ML-DSA, and classical Ed25519.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigSuite {
    /// @notice Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 (Default suite, NIST Quantum Category 3).
    #[serde(rename = "ed25519-mldsa65")]
    Ed25519MlDsa65,
    /// @notice Hybrid Ed25519 + NIST FIPS 204 ML-DSA-87 (High-security suite, NIST Quantum Category 5).
    #[serde(rename = "ed25519-mldsa87")]
    Ed25519MlDsa87,
    /// @notice Pure Post-Quantum NIST FIPS 204 ML-DSA-65 (NIST Quantum Category 3; permitted when `require_hybrid = false`).
    #[serde(rename = "mldsa65")]
    MlDsa65,
    /// @notice Pure Post-Quantum NIST FIPS 204 ML-DSA-87 (CNSA 2.0 / NIST Quantum Category 5; permitted when `require_hybrid = false`).
    #[serde(rename = "mldsa87")]
    MlDsa87,
    /// @notice Legacy classical Ed25519-only signature suite (rejected when `require_hybrid = true`).
    #[serde(rename = "classical-ed25519")]
    ClassicalEd25519,
}

impl SigSuite {
    /// @notice Returns the compact 1-byte wire identifier for `WireHeader` framing.
    /// @dev Distinct namespace (`0x20..0x3F`) from KEM and AEAD wire identifiers.
    /// @return Unsigned 8-bit suite wire tag.
    #[inline]
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        match self {
            Self::Ed25519MlDsa65 => 0x21,
            Self::Ed25519MlDsa87 => 0x22,
            Self::MlDsa65 => 0x23,
            Self::MlDsa87 => 0x24,
            Self::ClassicalEd25519 => 0x30,
        }
    }

    /// @notice Decodes a `SigSuite` from its 1-byte wire identifier.
    /// @dev Returns `None` for unknown or non-signature wire tags.
    /// @param id Raw 1-byte wire identifier read from `WireHeader`.
    /// @return `Some(SigSuite)` if recognized, `None` otherwise.
    #[inline]
    #[must_use]
    pub const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            0x21 => Some(Self::Ed25519MlDsa65),
            0x22 => Some(Self::Ed25519MlDsa87),
            0x23 => Some(Self::MlDsa65),
            0x24 => Some(Self::MlDsa87),
            0x30 => Some(Self::ClassicalEd25519),
            _ => None,
        }
    }

    /// @notice Returns the canonical kebab-case string name of the signature suite.
    /// @dev Matches YAML/JSON policy identifiers.
    /// @return Static string slice naming the suite.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519MlDsa65 => "ed25519-mldsa65",
            Self::Ed25519MlDsa87 => "ed25519-mldsa87",
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
            Self::ClassicalEd25519 => "classical-ed25519",
        }
    }

    /// @notice Parses a `SigSuite` from its canonical kebab-case identifier.
    /// @dev Exact case-sensitive match.
    /// @param name Input suite identifier string.
    /// @return `Some(SigSuite)` if valid, `None` otherwise.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ed25519-mldsa65" => Some(Self::Ed25519MlDsa65),
            "ed25519-mldsa87" => Some(Self::Ed25519MlDsa87),
            "mldsa65" => Some(Self::MlDsa65),
            "mldsa87" => Some(Self::MlDsa87),
            "classical-ed25519" => Some(Self::ClassicalEd25519),
            _ => None,
        }
    }

    /// @notice Indicates whether this suite combines classical EdDSA and post-quantum ML-DSA signatures.
    /// @dev Enforced by Shift-Left policy validation when `require_hybrid` is active.
    /// @return `true` if hybrid, `false` if pure-PQC or classical-only.
    #[inline]
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::Ed25519MlDsa65 | Self::Ed25519MlDsa87)
    }

    /// @notice Returns the NIST Post-Quantum Security Category provided by this signature suite.
    /// @dev Returns `0` for classical Ed25519.
    /// @return NIST security category (`0`, `3`, or `5`).
    #[inline]
    #[must_use]
    pub const fn nist_level(self) -> u8 {
        match self {
            Self::Ed25519MlDsa65 | Self::MlDsa65 => 3,
            Self::Ed25519MlDsa87 | Self::MlDsa87 => 5,
            Self::ClassicalEd25519 => 0,
        }
    }

    /// @notice Returns the exact public verification key byte length for this suite.
    /// @dev Concatenation layout for hybrid suites is `pk_ed25519 (32B) || pk_mldsa`.
    /// @return Public key size in bytes.
    #[inline]
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519MlDsa65 => 32 + 1952,
            Self::Ed25519MlDsa87 => 32 + 2592,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::ClassicalEd25519 => 32,
        }
    }

    /// @notice Returns the exact secret signing seed byte length for this suite.
    /// @dev Concatenation layout for hybrid suites is `seed_ed25519 (32B) || seed_mldsa_xi (32B)`; pure ML-DSA uses `32B` `xi` seed.
    /// @return Secret seed size in bytes.
    #[inline]
    #[must_use]
    pub const fn secret_key_len(self) -> usize {
        match self {
            Self::Ed25519MlDsa65 | Self::Ed25519MlDsa87 => 32 + 32,
            Self::MlDsa65 | Self::MlDsa87 | Self::ClassicalEd25519 => 32,
        }
    }

    /// @notice Returns the exact raw signature byte length for this suite (excluding `WireHeader`).
    /// @dev Concatenation layout for hybrid suites is `sig_ed25519 (64B) || sig_mldsa`.
    /// @return Signature size in bytes.
    #[inline]
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519MlDsa65 => 64 + 3309,
            Self::Ed25519MlDsa87 => 64 + 4627,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::ClassicalEd25519 => 64,
        }
    }
}

/// @title AeadSuite
/// @notice Authenticated Encryption with Associated Data (AEAD) symmetric ciphers for hybrid envelopes.
/// @dev Both ciphers operate with 256-bit keys, 96-bit nonces, and 128-bit authentication tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AeadSuite {
    /// @notice AES-256-GCM authenticated encryption cipher.
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    /// @notice ChaCha20-Poly1305 authenticated encryption cipher.
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

impl AeadSuite {
    /// @notice Standard 96-bit (12-byte) AEAD nonce size in bytes.
    pub const NONCE_LEN: usize = 12;

    /// @notice Standard 128-bit (16-byte) AEAD authentication tag size in bytes.
    pub const TAG_LEN: usize = 16;

    /// @notice Standard 256-bit (32-byte) AEAD key size in bytes.
    pub const KEY_LEN: usize = 32;

    /// @notice Returns the compact 1-byte wire identifier for `EnvelopeHeader` framing.
    /// @dev Distinct namespace (`0x40..0x4F`) from KEM and Signature wire identifiers.
    /// @return Unsigned 8-bit AEAD wire tag.
    #[inline]
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        match self {
            Self::Aes256Gcm => 0x41,
            Self::ChaCha20Poly1305 => 0x42,
        }
    }

    /// @notice Decodes an `AeadSuite` from its 1-byte wire identifier.
    /// @dev Returns `None` for unrecognized wire tags.
    /// @param id Raw 1-byte wire identifier read from `EnvelopeHeader`.
    /// @return `Some(AeadSuite)` if recognized, `None` otherwise.
    #[inline]
    #[must_use]
    pub const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            0x41 => Some(Self::Aes256Gcm),
            0x42 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// @notice Returns the canonical kebab-case string name of the AEAD cipher.
    /// @dev Matches YAML/JSON policy declarations.
    /// @return Static string slice naming the cipher.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }
}
