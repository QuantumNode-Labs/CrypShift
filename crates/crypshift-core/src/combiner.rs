//! @title CrypShift Hybrid Combiners, FIPS 203 Key Validators, and Key Derivation
//! @author CrypShift Contributors
//! @notice Implements zero-allocation GHP transcript-bound hybrid KEM combiners, FIPS 203 decapsulation key validation, composite signature pre-binding, and HKDF-SHA384.
//! @dev Operates exclusively over stack-allocated arrays and `SecretBytes<N>` buffers with zero dynamic heap allocations.
//! @custom:security Binds full classical+PQC ciphertexts and public keys into the KEM combiner so IND-CCA2 holds even under component ciphertext malleability.

use crate::error::CryptoError;
use crate::secret::{SecretBytes, SharedSecret};
use crate::suite::{KemSuite, SigSuite};
use hkdf::Hkdf;
use sha2::Sha384;
use sha3::{Digest, Sha3_256, Sha3_512};
use subtle::ConstantTimeEq;

/// @notice Byte length of the stack-allocated domain-separated hybrid signature message representative.
/// @dev Layout: `22B domain tag || 2B suite/version || 32B SHA3-256(pk) || 64B SHA3-512(msg) = 120 bytes`.
pub const HYBRID_SIG_REPRESENTATIVE_LEN: usize = 120;

/// @notice FIPS 203 prime modulus `q = 3329` for ML-KEM polynomial ring coefficients.
const MLKEM_Q: u16 = 3329;

/// @notice Combines post-quantum ML-KEM and classical X25519 shared secrets using a full-transcript GHP SHA3-256 combiner.
/// @dev Computes `SS = SHA3-256(ss_pqc || ss_ecdh || SHA3-256(ct_ecdh || ct_pqc) || SHA3-256(pk_ecdh || pk_pqc) || suite_label)`.
/// @param suite Active `KemSuite` providing the unique domain-separation combiner label.
/// @param ss_pqc Zeroizing 32-byte shared secret produced by ML-KEM encapsulation/decapsulation.
/// @param ss_ecdh Zeroizing 32-byte shared secret produced by X25519 Diffie-Hellman agreement.
/// @param ct_ecdh 32-byte ephemeral X25519 public key transmitted in the KEM ciphertext.
/// @param ct_pqc Raw ML-KEM ciphertext slice transmitted in the KEM ciphertext.
/// @param pk_ecdh 32-byte static recipient X25519 public key.
/// @param pk_pqc Raw recipient ML-KEM encapsulation key slice.
/// @param out_secret Destination zeroizing `SharedSecret` buffer populated in place.
/// @custom:security Full Giacon-Heuer-Poettering transcript binding prevents ciphertext malleability even if one component KEM is broken.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn combine_hybrid_kem_secret(
    suite: KemSuite,
    ss_pqc: &SecretBytes<32>,
    ss_ecdh: &SecretBytes<32>,
    ct_ecdh: &[u8; 32],
    ct_pqc: &[u8],
    pk_ecdh: &[u8; 32],
    pk_pqc: &[u8],
    out_secret: &mut SharedSecret,
) {
    let mut ct_hasher = Sha3_256::new();
    ct_hasher.update(ct_ecdh);
    ct_hasher.update(ct_pqc);
    let ct_digest = ct_hasher.finalize();

    let mut pk_hasher = Sha3_256::new();
    pk_hasher.update(pk_ecdh);
    pk_hasher.update(pk_pqc);
    let pk_digest = pk_hasher.finalize();

    let mut hasher = Sha3_256::new();
    hasher.update(ss_pqc.as_slice());
    hasher.update(ss_ecdh.as_slice());
    hasher.update(ct_digest);
    hasher.update(pk_digest);
    hasher.update(suite.combiner_label());
    let digest = hasher.finalize();
    out_secret.as_mut_slice().copy_from_slice(&digest);
}

/// @notice Derives a transcript-bound 32-byte `SharedSecret` for pure Post-Quantum ML-KEM suites.
/// @dev Computes `SS = SHA3-256(ss_pqc || SHA3-256(ct_pqc) || SHA3-256(pk_pqc) || suite_label)` on the stack.
/// @param suite Active pure-PQC `KemSuite` (`MlKem768` or `MlKem1024`).
/// @param ss_pqc Zeroizing 32-byte raw ML-KEM shared secret.
/// @param ct_pqc Raw ML-KEM ciphertext slice.
/// @param pk_pqc Raw recipient ML-KEM encapsulation key slice.
/// @param out_secret Destination zeroizing `SharedSecret` buffer populated in place.
#[inline]
pub fn combine_pure_pqc_kem_secret(
    suite: KemSuite,
    ss_pqc: &SecretBytes<32>,
    ct_pqc: &[u8],
    pk_pqc: &[u8],
    out_secret: &mut SharedSecret,
) {
    let ct_digest = Sha3_256::digest(ct_pqc);
    let pk_digest = Sha3_256::digest(pk_pqc);

    let mut hasher = Sha3_256::new();
    hasher.update(ss_pqc.as_slice());
    hasher.update(ct_digest);
    hasher.update(pk_digest);
    hasher.update(suite.combiner_label());
    let digest = hasher.finalize();
    out_secret.as_mut_slice().copy_from_slice(&digest);
}

/// @notice Derives a canonical 32-byte `SharedSecret` for classical-only X25519 transition suites.
/// @dev Computes `SS = SHA3-256(ss_ecdh || ct_ecdh || pk_ecdh || suite_label)` on the stack.
/// @param suite Active `KemSuite` (`ClassicalX25519`) providing domain separation.
/// @param ss_ecdh Zeroizing 32-byte raw X25519 ECDH output.
/// @param ct_ecdh 32-byte ephemeral sender X25519 public key.
/// @param pk_ecdh 32-byte static recipient X25519 public key.
/// @param out_secret Destination zeroizing `SharedSecret` buffer populated in place.
#[inline]
pub fn combine_classical_kem_secret(
    suite: KemSuite,
    ss_ecdh: &SecretBytes<32>,
    ct_ecdh: &[u8; 32],
    pk_ecdh: &[u8; 32],
    out_secret: &mut SharedSecret,
) {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_ecdh.as_slice());
    hasher.update(ct_ecdh);
    hasher.update(pk_ecdh);
    hasher.update(suite.combiner_label());
    let digest = hasher.finalize();
    out_secret.as_mut_slice().copy_from_slice(&digest);
}

/// @notice Validates a raw FIPS 203 expanded ML-KEM decapsulation key and returns its embedded encapsulation key slice `ek`.
/// @dev Enforces FIPS 203 Section 7.2 & 7.3 checks across all backends:
///      1. Exact byte length (`2400` for ML-KEM-768, `3168` for ML-KEM-1024).
///      2. Every 12-bit packed polynomial coefficient in `ek` satisfies `< q = 3329`.
///      3. Embedded hash `h = dk[len-64..len-32]` equals `SHA3-256(ek)` in constant time.
/// @param suite Active hybrid `KemSuite` (`X25519MlKem768` or `X25519MlKem1024`).
/// @param raw_mlkem_dk Expanded ML-KEM decapsulation key slice (`secret_key[32..]`).
/// @return Validated embedded `ek` (`pk_pqc`) slice on success, or `Err(CryptoError::InvalidKey)`.
/// @custom:security Eliminates backend discrepancies on corrupted or maliciously crafted expanded secret keys.
pub fn validate_and_extract_mlkem_ek(
    suite: KemSuite,
    raw_mlkem_dk: &[u8],
) -> Result<&[u8], CryptoError> {
    let (dk_pke_len, ek_len) = match suite {
        KemSuite::X25519MlKem768 | KemSuite::MlKem768 => (1152usize, 1184usize),
        KemSuite::X25519MlKem1024 | KemSuite::MlKem1024 => (1536usize, 1568usize),
        KemSuite::ClassicalX25519 => return Err(CryptoError::InvalidKey),
    };
    let expected_total = dk_pke_len + ek_len + 64;
    if raw_mlkem_dk.len() != expected_total {
        return Err(CryptoError::InvalidLength {
            context: "mlkem.expanded_dk",
            expected: expected_total,
            actual: raw_mlkem_dk.len(),
        });
    }

    let ek = &raw_mlkem_dk[dk_pke_len..dk_pke_len + ek_len];
    let embedded_h = &raw_mlkem_dk[dk_pke_len + ek_len..dk_pke_len + ek_len + 32];

    // FIPS 203 Section 7.2 encapsulation key modulus check: all 12-bit coefficients in t_hat < 3329
    let poly_bytes = &ek[..ek_len - 32];
    for chunk in poly_bytes.as_chunks::<3>().0 {
        let c0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);
        let c1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if c0 >= MLKEM_Q || c1 >= MLKEM_Q {
            return Err(CryptoError::InvalidKey);
        }
    }

    // FIPS 203 Section 7.3 hash check: H(ek) == h in constant time
    let computed_h = Sha3_256::digest(ek);
    if !bool::from(computed_h.as_slice().ct_eq(embedded_h)) {
        return Err(CryptoError::InvalidKey);
    }

    Ok(ek)
}

/// @notice Computes a zero-allocation 120-byte domain-separated and key-bound message representative `M'`.
/// @dev Both Ed25519 and ML-DSA sign `M' = "CrypShift-HybridSig-v1" || [suite.wire_id(), 0x01] || SHA3-256(full_pk) || SHA3-512(message)`.
/// @param suite Active `SigSuite` whose wire identifier is bound into `M'`.
/// @param full_public_key Full concatenated public verification key (`pk_classical || pk_pqc`).
/// @param message Arbitrary-length application message being signed or verified.
/// @return Fixed 120-byte stack array signed/verified by both underlying signature primitives.
/// @custom:security Binding `SHA3-256(full_public_key)` prevents component stripping and rogue key-substitution attacks.
#[inline]
#[must_use]
pub fn compute_hybrid_sig_representative(
    suite: SigSuite,
    full_public_key: &[u8],
    message: &[u8],
) -> [u8; HYBRID_SIG_REPRESENTATIVE_LEN] {
    let mut out = [0u8; HYBRID_SIG_REPRESENTATIVE_LEN];
    out[..22].copy_from_slice(b"CrypShift-HybridSig-v1");
    out[22] = suite.wire_id();
    out[23] = 0x01;

    let pk_digest = Sha3_256::digest(full_public_key);
    out[24..56].copy_from_slice(&pk_digest);

    let msg_digest = Sha3_512::digest(message);
    out[56..120].copy_from_slice(&msg_digest);
    out
}

/// @notice Derives a 256-bit symmetric AEAD key on the stack from a KEM `SharedSecret` via `HKDF-SHA384`.
/// @dev Uses RFC 5869 extract-and-expand with SHA-384 to maintain >= 192/256-bit post-quantum collision/preimage margins.
/// @param shared_secret Input 32-byte hybrid KEM shared secret (`IKM`).
/// @param salt Optional non-secret salt (such as the per-envelope 96-bit random nonce).
/// @param context_info Application/protocol domain-separation string (`info`).
/// @param out_key Destination zeroizing 32-byte key buffer populated in place.
/// @return `Ok(())` on successful expansion, or `Err(CryptoError::BackendFailure)`.
pub fn derive_aead_key(
    shared_secret: &SharedSecret,
    salt: Option<&[u8]>,
    context_info: &[u8],
    out_key: &mut SecretBytes<32>,
) -> Result<(), CryptoError> {
    let hk = Hkdf::<Sha384>::new(salt, shared_secret.as_slice());
    hk.expand(context_info, out_key.as_mut_slice())
        .map_err(|_| CryptoError::BackendFailure)
}
