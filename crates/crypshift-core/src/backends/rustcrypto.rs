//! @title CrypShift Pure-Rust Cryptographic Backend (`RustCrypto`)
//! @author CrypShift Contributors
//! @notice Implements `KemPort`, `SignaturePort`, and `AeadPort` using 100% pure-Rust crates (`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `chacha20poly1305`).
//! @dev Zero C/CMake dependencies, `#![forbid(unsafe_code)]`, compatible with `wasm32-unknown-unknown`, and bit-for-bit wire-compatible with `AwsLcBackend`.
//! @custom:security Enforces RFC 7748 contributory checks, FIPS 203 modulus validation, dual-signature verification, and explicit stack secret zeroization.

use crate::combiner::{
    combine_classical_kem_secret, combine_hybrid_kem_secret, combine_pure_pqc_kem_secret,
    compute_hybrid_sig_representative, validate_and_extract_mlkem_ek,
};
use crate::error::CryptoError;
use crate::ports::{AeadPort, KemPort, SignaturePort};
use crate::secret::{SecretBytes, SecretVec, SharedSecret};
use crate::suite::{AeadSuite, KemSuite, MAX_SIG_PK_LEN, SigSuite};

use aes_gcm::{
    Aes256Gcm, Nonce as AesNonce,
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSig, EncodedVerifyingKey as MlDsaEncodedVk, MlDsa65, MlDsa87,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
    signature::{Keypair as _, Verifier as _},
};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{
    B32 as MlKemB32, Ciphertext as MlKemCiphertext, DecapsulationKey as MlKemDk,
    EncapsulationKey as MlKemEk, ExpandedDecapsulationKey as MlKemExpandedDk, MlKem768, MlKem1024,
    Seed as MlKemSeed,
    kem::{Decapsulate as _, Key as MlKemKey, KeyExport as _},
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroize;

/// @title RustCryptoBackend
/// @notice Stateless pure-Rust cryptographic adapter implementing all CrypShift outbound ports.
/// @dev Safe to share across threads with zero synchronization overhead.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCryptoBackend;

impl RustCryptoBackend {
    /// @notice Constructs a stateless `RustCryptoBackend` instance.
    /// @dev Zero-cost `const` constructor.
    /// @return `RustCryptoBackend` adapter.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// @notice Fills `buf` with platform CSPRNG entropy via `getrandom`.
/// @dev Maps any OS/JS entropy failure to `CryptoError::EntropyFailure`.
/// @param buf Mutable byte slice to populate with uniform random bytes.
/// @return `Ok(())` on success, or `Err(CryptoError::EntropyFailure)`.
#[inline]
fn fill_entropy(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(buf).map_err(|_| CryptoError::EntropyFailure)
}

/// @notice Validates that `actual` buffer byte length equals `expected`.
/// @dev Returns a typed `CryptoError::InvalidLength` without panicking.
/// @param actual Observed byte length.
/// @param expected Required byte length for the active suite.
/// @param context Static parameter name for error reporting.
/// @return `Ok(())` if `actual == expected`, else `Err(CryptoError::InvalidLength)`.
#[inline]
fn check_len(actual: usize, expected: usize, context: &'static str) -> Result<(), CryptoError> {
    if actual != expected {
        return Err(CryptoError::InvalidLength {
            context,
            expected,
            actual,
        });
    }
    Ok(())
}

impl KemPort for RustCryptoBackend {
    /// @notice Returns the canonical provider identifier `"rustcrypto"`.
    /// @return Static string `"rustcrypto"`.
    fn backend_name(&self) -> &'static str {
        "rustcrypto"
    }

    /// @notice Generates a hybrid or classical KEM keypair into caller buffers using pure-Rust primitives.
    /// @dev Serializes ML-KEM decapsulation keys in canonical FIPS 203 expanded form (`2400`/`3168` bytes) for full cross-backend interoperability, immediately zeroizing temporary buffers.
    /// @param suite Target `KemSuite`.
    /// @param pk_out Destination public key slice (`suite.public_key_len()` bytes).
    /// @param sk_out Destination secret key slice (`suite.secret_key_len()` bytes).
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn kem_keygen_into(
        &self,
        suite: KemSuite,
        pk_out: &mut [u8],
        sk_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        check_len(pk_out.len(), suite.public_key_len(), "kem.pk_out")?;
        check_len(sk_out.len(), suite.secret_key_len(), "kem.sk_out")?;

        if suite == KemSuite::MlKem768 {
            let mut seed = SecretBytes::<64>::zeroed();
            fill_entropy(seed.as_mut_slice())?;
            let seed_arr =
                MlKemSeed::try_from(seed.as_slice()).map_err(|_| CryptoError::BackendFailure)?;
            let dk = MlKemDk::<MlKem768>::from_seed(seed_arr);
            let ek_bytes = dk.encapsulation_key().to_bytes();
            pk_out.copy_from_slice(ek_bytes.as_slice());
            #[allow(deprecated)]
            let mut dk_expanded = dk.to_expanded_bytes();
            sk_out.copy_from_slice(dk_expanded.as_slice());
            dk_expanded.as_mut_slice().zeroize();
            return Ok(());
        }
        if suite == KemSuite::MlKem1024 {
            let mut seed = SecretBytes::<64>::zeroed();
            fill_entropy(seed.as_mut_slice())?;
            let seed_arr =
                MlKemSeed::try_from(seed.as_slice()).map_err(|_| CryptoError::BackendFailure)?;
            let dk = MlKemDk::<MlKem1024>::from_seed(seed_arr);
            let ek_bytes = dk.encapsulation_key().to_bytes();
            pk_out.copy_from_slice(ek_bytes.as_slice());
            #[allow(deprecated)]
            let mut dk_expanded = dk.to_expanded_bytes();
            sk_out.copy_from_slice(dk_expanded.as_slice());
            dk_expanded.as_mut_slice().zeroize();
            return Ok(());
        }

        let mut x_seed = SecretBytes::<32>::zeroed();
        fill_entropy(x_seed.as_mut_slice())?;
        let x_sk = X25519Secret::from(*x_seed.as_array());
        let x_pk = X25519PublicKey::from(&x_sk);
        pk_out[..32].copy_from_slice(x_pk.as_bytes());
        let mut x_sk_bytes = x_sk.to_bytes();
        sk_out[..32].copy_from_slice(&x_sk_bytes);
        x_sk_bytes.zeroize();

        match suite {
            KemSuite::ClassicalX25519 | KemSuite::MlKem768 | KemSuite::MlKem1024 => Ok(()),
            KemSuite::X25519MlKem768 => {
                let mut seed = SecretBytes::<64>::zeroed();
                fill_entropy(seed.as_mut_slice())?;
                let seed_arr = MlKemSeed::try_from(seed.as_slice())
                    .map_err(|_| CryptoError::BackendFailure)?;
                let dk = MlKemDk::<MlKem768>::from_seed(seed_arr);
                let ek_bytes = dk.encapsulation_key().to_bytes();
                pk_out[32..].copy_from_slice(ek_bytes.as_slice());

                #[allow(deprecated)]
                let mut dk_expanded = dk.to_expanded_bytes();
                sk_out[32..].copy_from_slice(dk_expanded.as_slice());
                dk_expanded.as_mut_slice().zeroize();
                Ok(())
            }
            KemSuite::X25519MlKem1024 => {
                let mut seed = SecretBytes::<64>::zeroed();
                fill_entropy(seed.as_mut_slice())?;
                let seed_arr = MlKemSeed::try_from(seed.as_slice())
                    .map_err(|_| CryptoError::BackendFailure)?;
                let dk = MlKemDk::<MlKem1024>::from_seed(seed_arr);
                let ek_bytes = dk.encapsulation_key().to_bytes();
                pk_out[32..].copy_from_slice(ek_bytes.as_slice());

                #[allow(deprecated)]
                let mut dk_expanded = dk.to_expanded_bytes();
                sk_out[32..].copy_from_slice(dk_expanded.as_slice());
                dk_expanded.as_mut_slice().zeroize();
                Ok(())
            }
        }
    }

    /// @notice Encapsulates a hybrid shared secret to `public_key` without dynamic heap allocations.
    /// @dev Enforces RFC 7748 contributory check (`was_contributory()`) and FIPS 203 encapsulation key modulus check (`< q = 3329`).
    /// @param suite Target `KemSuite`.
    /// @param public_key Recipient raw public key slice.
    /// @param ct_out Destination ciphertext slice (`suite.ciphertext_len()` bytes).
    /// @param ss_out Destination zeroizing `SharedSecret`.
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn encapsulate_into(
        &self,
        suite: KemSuite,
        public_key: &[u8],
        ct_out: &mut [u8],
        ss_out: &mut SharedSecret,
    ) -> Result<(), CryptoError> {
        check_len(public_key.len(), suite.public_key_len(), "kem.public_key")?;
        check_len(ct_out.len(), suite.ciphertext_len(), "kem.ct_out")?;

        if suite == KemSuite::MlKem768 {
            let ek_arr = <&MlKemKey<MlKemEk<MlKem768>>>::try_from(public_key)
                .map_err(|_| CryptoError::InvalidKey)?;
            let ek = MlKemEk::<MlKem768>::new(ek_arr).map_err(|_| CryptoError::InvalidKey)?;
            let mut m = SecretBytes::<32>::zeroed();
            fill_entropy(m.as_mut_slice())?;
            let m_arr =
                <&MlKemB32>::try_from(m.as_slice()).map_err(|_| CryptoError::BackendFailure)?;
            let (ct_pqc, mut k_pqc) = ek.encapsulate_deterministic(m_arr);
            ct_out.copy_from_slice(ct_pqc.as_slice());
            let mut ss_pqc = SecretBytes::<32>::zeroed();
            ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
            k_pqc.as_mut_slice().zeroize();
            combine_pure_pqc_kem_secret(suite, &ss_pqc, ct_out, public_key, ss_out);
            return Ok(());
        }
        if suite == KemSuite::MlKem1024 {
            let ek_arr = <&MlKemKey<MlKemEk<MlKem1024>>>::try_from(public_key)
                .map_err(|_| CryptoError::InvalidKey)?;
            let ek = MlKemEk::<MlKem1024>::new(ek_arr).map_err(|_| CryptoError::InvalidKey)?;
            let mut m = SecretBytes::<32>::zeroed();
            fill_entropy(m.as_mut_slice())?;
            let m_arr =
                <&MlKemB32>::try_from(m.as_slice()).map_err(|_| CryptoError::BackendFailure)?;
            let (ct_pqc, mut k_pqc) = ek.encapsulate_deterministic(m_arr);
            ct_out.copy_from_slice(ct_pqc.as_slice());
            let mut ss_pqc = SecretBytes::<32>::zeroed();
            ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
            k_pqc.as_mut_slice().zeroize();
            combine_pure_pqc_kem_secret(suite, &ss_pqc, ct_out, public_key, ss_out);
            return Ok(());
        }

        let mut peer_x_arr = [0u8; 32];
        peer_x_arr.copy_from_slice(&public_key[..32]);
        let peer_x_pk = X25519PublicKey::from(peer_x_arr);

        let mut eph_seed = SecretBytes::<32>::zeroed();
        fill_entropy(eph_seed.as_mut_slice())?;
        let eph_sk = X25519Secret::from(*eph_seed.as_array());
        let eph_pk = X25519PublicKey::from(&eph_sk);
        let shared_x = eph_sk.diffie_hellman(&peer_x_pk);
        if !shared_x.was_contributory() {
            return Err(CryptoError::InvalidKey);
        }

        let ct_ecdh = *eph_pk.as_bytes();
        ct_out[..32].copy_from_slice(&ct_ecdh);
        let ss_ecdh = SecretBytes::<32>::new(shared_x.to_bytes());

        match suite {
            KemSuite::ClassicalX25519 | KemSuite::MlKem768 | KemSuite::MlKem1024 => {
                combine_classical_kem_secret(suite, &ss_ecdh, &ct_ecdh, &peer_x_arr, ss_out);
                Ok(())
            }
            KemSuite::X25519MlKem768 => {
                let ek_arr = <&MlKemKey<MlKemEk<MlKem768>>>::try_from(&public_key[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                let ek = MlKemEk::<MlKem768>::new(ek_arr).map_err(|_| CryptoError::InvalidKey)?;

                let mut m = SecretBytes::<32>::zeroed();
                fill_entropy(m.as_mut_slice())?;
                let m_arr = <&MlKemB32>::try_from(m.as_slice())
                    .map_err(|_| CryptoError::BackendFailure)?;
                let (ct_pqc, mut k_pqc) = ek.encapsulate_deterministic(m_arr);
                ct_out[32..].copy_from_slice(ct_pqc.as_slice());

                let mut ss_pqc = SecretBytes::<32>::zeroed();
                ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
                k_pqc.as_mut_slice().zeroize();

                combine_hybrid_kem_secret(
                    suite,
                    &ss_pqc,
                    &ss_ecdh,
                    &ct_ecdh,
                    &ct_out[32..],
                    &peer_x_arr,
                    &public_key[32..],
                    ss_out,
                );
                Ok(())
            }
            KemSuite::X25519MlKem1024 => {
                let ek_arr = <&MlKemKey<MlKemEk<MlKem1024>>>::try_from(&public_key[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                let ek = MlKemEk::<MlKem1024>::new(ek_arr).map_err(|_| CryptoError::InvalidKey)?;

                let mut m = SecretBytes::<32>::zeroed();
                fill_entropy(m.as_mut_slice())?;
                let m_arr = <&MlKemB32>::try_from(m.as_slice())
                    .map_err(|_| CryptoError::BackendFailure)?;
                let (ct_pqc, mut k_pqc) = ek.encapsulate_deterministic(m_arr);
                ct_out[32..].copy_from_slice(ct_pqc.as_slice());

                let mut ss_pqc = SecretBytes::<32>::zeroed();
                ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
                k_pqc.as_mut_slice().zeroize();

                combine_hybrid_kem_secret(
                    suite,
                    &ss_pqc,
                    &ss_ecdh,
                    &ct_ecdh,
                    &ct_out[32..],
                    &peer_x_arr,
                    &public_key[32..],
                    ss_out,
                );
                Ok(())
            }
        }
    }

    /// @notice Decapsulates `ciphertext` using `secret_key` into `ss_out`.
    /// @dev Validates expanded ML-KEM key integrity (`H(ek) == h`) and FIPS 203 implicit rejection in constant time.
    /// @param suite Target `KemSuite`.
    /// @param secret_key Recipient raw secret key slice.
    /// @param ciphertext Raw ciphertext slice.
    /// @param ss_out Destination zeroizing `SharedSecret`.
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn decapsulate_into(
        &self,
        suite: KemSuite,
        secret_key: &[u8],
        ciphertext: &[u8],
        ss_out: &mut SharedSecret,
    ) -> Result<(), CryptoError> {
        check_len(secret_key.len(), suite.secret_key_len(), "kem.secret_key")?;
        check_len(ciphertext.len(), suite.ciphertext_len(), "kem.ciphertext")?;

        if suite == KemSuite::MlKem768 {
            let pk_pqc = validate_and_extract_mlkem_ek(suite, secret_key)?;
            let dk_arr = <&MlKemExpandedDk<MlKem768>>::try_from(secret_key)
                .map_err(|_| CryptoError::InvalidKey)?;
            #[allow(deprecated)]
            let dk = MlKemDk::<MlKem768>::from_expanded_bytes(dk_arr)
                .map_err(|_| CryptoError::InvalidKey)?;
            let ct_arr = <&MlKemCiphertext<MlKem768>>::try_from(ciphertext)
                .map_err(|_| CryptoError::DecapsulationFailed)?;
            let mut k_pqc = dk.decapsulate(ct_arr);
            let mut ss_pqc = SecretBytes::<32>::zeroed();
            ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
            k_pqc.as_mut_slice().zeroize();
            combine_pure_pqc_kem_secret(suite, &ss_pqc, ciphertext, pk_pqc, ss_out);
            return Ok(());
        }
        if suite == KemSuite::MlKem1024 {
            let pk_pqc = validate_and_extract_mlkem_ek(suite, secret_key)?;
            let dk_arr = <&MlKemExpandedDk<MlKem1024>>::try_from(secret_key)
                .map_err(|_| CryptoError::InvalidKey)?;
            #[allow(deprecated)]
            let dk = MlKemDk::<MlKem1024>::from_expanded_bytes(dk_arr)
                .map_err(|_| CryptoError::InvalidKey)?;
            let ct_arr = <&MlKemCiphertext<MlKem1024>>::try_from(ciphertext)
                .map_err(|_| CryptoError::DecapsulationFailed)?;
            let mut k_pqc = dk.decapsulate(ct_arr);
            let mut ss_pqc = SecretBytes::<32>::zeroed();
            ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
            k_pqc.as_mut_slice().zeroize();
            combine_pure_pqc_kem_secret(suite, &ss_pqc, ciphertext, pk_pqc, ss_out);
            return Ok(());
        }

        let x_sk_seed = SecretBytes::<32>::try_from_slice(&secret_key[..32], "kem.x25519_sk")?;
        let x_sk = X25519Secret::from(*x_sk_seed.as_array());
        let x_pk = X25519PublicKey::from(&x_sk);

        let mut ct_ecdh = [0u8; 32];
        ct_ecdh.copy_from_slice(&ciphertext[..32]);
        let peer_eph_pk = X25519PublicKey::from(ct_ecdh);
        let shared_x = x_sk.diffie_hellman(&peer_eph_pk);
        if !shared_x.was_contributory() {
            return Err(CryptoError::DecapsulationFailed);
        }
        let ss_ecdh = SecretBytes::<32>::new(shared_x.to_bytes());

        match suite {
            KemSuite::ClassicalX25519 | KemSuite::MlKem768 | KemSuite::MlKem1024 => {
                combine_classical_kem_secret(suite, &ss_ecdh, &ct_ecdh, x_pk.as_bytes(), ss_out);
                Ok(())
            }
            KemSuite::X25519MlKem768 => {
                let pk_pqc = validate_and_extract_mlkem_ek(suite, &secret_key[32..])?;
                let dk_arr = <&MlKemExpandedDk<MlKem768>>::try_from(&secret_key[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                #[allow(deprecated)]
                let dk = MlKemDk::<MlKem768>::from_expanded_bytes(dk_arr)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let ct_arr = <&MlKemCiphertext<MlKem768>>::try_from(&ciphertext[32..])
                    .map_err(|_| CryptoError::DecapsulationFailed)?;

                let mut k_pqc = dk.decapsulate(ct_arr);
                let mut ss_pqc = SecretBytes::<32>::zeroed();
                ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
                k_pqc.as_mut_slice().zeroize();

                combine_hybrid_kem_secret(
                    suite,
                    &ss_pqc,
                    &ss_ecdh,
                    &ct_ecdh,
                    &ciphertext[32..],
                    x_pk.as_bytes(),
                    pk_pqc,
                    ss_out,
                );
                Ok(())
            }
            KemSuite::X25519MlKem1024 => {
                let pk_pqc = validate_and_extract_mlkem_ek(suite, &secret_key[32..])?;
                let dk_arr = <&MlKemExpandedDk<MlKem1024>>::try_from(&secret_key[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                #[allow(deprecated)]
                let dk = MlKemDk::<MlKem1024>::from_expanded_bytes(dk_arr)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let ct_arr = <&MlKemCiphertext<MlKem1024>>::try_from(&ciphertext[32..])
                    .map_err(|_| CryptoError::DecapsulationFailed)?;

                let mut k_pqc = dk.decapsulate(ct_arr);
                let mut ss_pqc = SecretBytes::<32>::zeroed();
                ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_slice());
                k_pqc.as_mut_slice().zeroize();

                combine_hybrid_kem_secret(
                    suite,
                    &ss_pqc,
                    &ss_ecdh,
                    &ct_ecdh,
                    &ciphertext[32..],
                    x_pk.as_bytes(),
                    pk_pqc,
                    ss_out,
                );
                Ok(())
            }
        }
    }
}

impl SignaturePort for RustCryptoBackend {
    /// @notice Generates a fresh signing seed via CSPRNG and derives its matching public verification key.
    /// @dev Delegates deterministic derivation to `sig_public_key_from_seed_into`.
    /// @param suite Target `SigSuite`.
    /// @param pk_out Destination public key slice.
    /// @param sk_out Destination secret seed slice.
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn sig_keygen_into(
        &self,
        suite: SigSuite,
        pk_out: &mut [u8],
        sk_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        check_len(pk_out.len(), suite.public_key_len(), "sig.pk_out")?;
        check_len(sk_out.len(), suite.secret_key_len(), "sig.sk_out")?;

        fill_entropy(sk_out)?;
        self.sig_public_key_from_seed_into(suite, sk_out, pk_out)
    }

    /// @notice Deterministically expands `seed` into the public verification key `pk_out`.
    /// @dev Identical output to `AwsLcBackend::sig_public_key_from_seed_into` per RFC 8032 and FIPS 204 Algorithm 6.
    /// @param suite Target `SigSuite`.
    /// @param seed Input secret seed (`64` bytes for hybrid, `32` bytes for classical).
    /// @param pk_out Destination public verification key slice.
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn sig_public_key_from_seed_into(
        &self,
        suite: SigSuite,
        seed: &[u8],
        pk_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        check_len(seed.len(), suite.secret_key_len(), "sig.seed")?;
        check_len(pk_out.len(), suite.public_key_len(), "sig.pk_out")?;

        if suite == SigSuite::MlDsa65 {
            let pq_seed = <&ml_dsa::Seed>::try_from(seed).map_err(|_| CryptoError::InvalidKey)?;
            let pq_sk = MlDsaSigningKey::<MlDsa65>::from_seed(pq_seed);
            let vk_enc = pq_sk.verifying_key().encode();
            pk_out.copy_from_slice(vk_enc.as_slice());
            return Ok(());
        }
        if suite == SigSuite::MlDsa87 {
            let pq_seed = <&ml_dsa::Seed>::try_from(seed).map_err(|_| CryptoError::InvalidKey)?;
            let pq_sk = MlDsaSigningKey::<MlDsa87>::from_seed(pq_seed);
            let vk_enc = pq_sk.verifying_key().encode();
            pk_out.copy_from_slice(vk_enc.as_slice());
            return Ok(());
        }

        let ed_seed = SecretBytes::<32>::try_from_slice(&seed[..32], "sig.ed25519_seed")?;
        let ed_sk = EdSigningKey::from_bytes(ed_seed.as_array());
        pk_out[..32].copy_from_slice(ed_sk.verifying_key().as_bytes());

        match suite {
            SigSuite::ClassicalEd25519 | SigSuite::MlDsa65 | SigSuite::MlDsa87 => Ok(()),
            SigSuite::Ed25519MlDsa65 => {
                let pq_seed = <&ml_dsa::Seed>::try_from(&seed[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                let pq_sk = MlDsaSigningKey::<MlDsa65>::from_seed(pq_seed);
                let vk_enc = pq_sk.verifying_key().encode();
                pk_out[32..].copy_from_slice(vk_enc.as_slice());
                Ok(())
            }
            SigSuite::Ed25519MlDsa87 => {
                let pq_seed = <&ml_dsa::Seed>::try_from(&seed[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                let pq_sk = MlDsaSigningKey::<MlDsa87>::from_seed(pq_seed);
                let vk_enc = pq_sk.verifying_key().encode();
                pk_out[32..].copy_from_slice(vk_enc.as_slice());
                Ok(())
            }
        }
    }

    /// @notice Signs `message` with `secret_key` into `sig_out` using stack-resident public key binding.
    /// @dev `EdSigningKey` and `MlDsaSigningKey` both implement `ZeroizeOnDrop`.
    /// @param suite Target `SigSuite`.
    /// @param secret_key Secret signing seed slice.
    /// @param message Arbitrary-length message payload.
    /// @param sig_out Destination signature slice (`suite.signature_len()` bytes).
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn sign_into(
        &self,
        suite: SigSuite,
        secret_key: &[u8],
        message: &[u8],
        sig_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        check_len(secret_key.len(), suite.secret_key_len(), "sig.secret_key")?;
        check_len(sig_out.len(), suite.signature_len(), "sig.sig_out")?;

        let mut pk_stack = [0u8; MAX_SIG_PK_LEN];
        let pk_slice = &mut pk_stack[..suite.public_key_len()];

        if suite == SigSuite::MlDsa65 {
            let pq_seed =
                <&ml_dsa::Seed>::try_from(secret_key).map_err(|_| CryptoError::InvalidKey)?;
            let pq_sk = MlDsaSigningKey::<MlDsa65>::from_seed(pq_seed);
            let vk_enc = pq_sk.verifying_key().encode();
            pk_slice.copy_from_slice(vk_enc.as_slice());
            let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
            let pq_sig = pq_sk
                .try_sign(&rep)
                .map_err(|_| CryptoError::BackendFailure)?;
            sig_out.copy_from_slice(pq_sig.encode().as_slice());
            return Ok(());
        }
        if suite == SigSuite::MlDsa87 {
            let pq_seed =
                <&ml_dsa::Seed>::try_from(secret_key).map_err(|_| CryptoError::InvalidKey)?;
            let pq_sk = MlDsaSigningKey::<MlDsa87>::from_seed(pq_seed);
            let vk_enc = pq_sk.verifying_key().encode();
            pk_slice.copy_from_slice(vk_enc.as_slice());
            let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
            let pq_sig = pq_sk
                .try_sign(&rep)
                .map_err(|_| CryptoError::BackendFailure)?;
            sig_out.copy_from_slice(pq_sig.encode().as_slice());
            return Ok(());
        }

        let ed_seed = SecretBytes::<32>::try_from_slice(&secret_key[..32], "sig.ed25519_seed")?;
        let ed_sk = EdSigningKey::from_bytes(ed_seed.as_array());
        pk_slice[..32].copy_from_slice(ed_sk.verifying_key().as_bytes());

        match suite {
            SigSuite::ClassicalEd25519 | SigSuite::MlDsa65 | SigSuite::MlDsa87 => {
                let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
                let ed_sig = ed_sk.sign(&rep);
                sig_out[..64].copy_from_slice(&ed_sig.to_bytes());
                Ok(())
            }
            SigSuite::Ed25519MlDsa65 => {
                let pq_seed = <&ml_dsa::Seed>::try_from(&secret_key[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                let pq_sk = MlDsaSigningKey::<MlDsa65>::from_seed(pq_seed);
                let vk_enc = pq_sk.verifying_key().encode();
                pk_slice[32..].copy_from_slice(vk_enc.as_slice());

                let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
                let ed_sig = ed_sk.sign(&rep);
                let pq_sig = pq_sk
                    .try_sign(&rep)
                    .map_err(|_| CryptoError::BackendFailure)?;
                let pq_sig_enc = pq_sig.encode();

                sig_out[..64].copy_from_slice(&ed_sig.to_bytes());
                sig_out[64..].copy_from_slice(pq_sig_enc.as_slice());
                Ok(())
            }
            SigSuite::Ed25519MlDsa87 => {
                let pq_seed = <&ml_dsa::Seed>::try_from(&secret_key[32..])
                    .map_err(|_| CryptoError::InvalidKey)?;
                let pq_sk = MlDsaSigningKey::<MlDsa87>::from_seed(pq_seed);
                let vk_enc = pq_sk.verifying_key().encode();
                pk_slice[32..].copy_from_slice(vk_enc.as_slice());

                let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
                let ed_sig = ed_sk.sign(&rep);
                let pq_sig = pq_sk
                    .try_sign(&rep)
                    .map_err(|_| CryptoError::BackendFailure)?;
                let pq_sig_enc = pq_sig.encode();

                sig_out[..64].copy_from_slice(&ed_sig.to_bytes());
                sig_out[64..].copy_from_slice(pq_sig_enc.as_slice());
                Ok(())
            }
        }
    }

    /// @notice Verifies a hybrid or classical `signature` over `message` against `public_key`.
    /// @dev Evaluates both Ed25519 and ML-DSA verifiers and combines results with non-short-circuiting bitwise `&`.
    /// @param suite Target `SigSuite`.
    /// @param public_key Public verification key slice.
    /// @param message Message payload slice.
    /// @param signature Concatenated signature slice.
    /// @return `Ok(())` iff both components verify, otherwise `Err(CryptoError::VerificationFailed)`.
    fn verify(
        &self,
        suite: SigSuite,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        check_len(public_key.len(), suite.public_key_len(), "sig.public_key")?;
        check_len(signature.len(), suite.signature_len(), "sig.signature")?;

        let rep = compute_hybrid_sig_representative(suite, public_key, message);

        if suite == SigSuite::MlDsa65 {
            let vk_enc = <&MlDsaEncodedVk<MlDsa65>>::try_from(public_key)
                .map_err(|_| CryptoError::VerificationFailed)?;
            let pq_vk = MlDsaVerifyingKey::<MlDsa65>::decode(vk_enc);
            let sig_enc = <&MlDsaEncodedSig<MlDsa65>>::try_from(signature)
                .map_err(|_| CryptoError::VerificationFailed)?;
            return match MlDsaSignature::<MlDsa65>::decode(sig_enc) {
                Some(pq_sig) if pq_vk.verify(&rep, &pq_sig).is_ok() => Ok(()),
                _ => Err(CryptoError::VerificationFailed),
            };
        }
        if suite == SigSuite::MlDsa87 {
            let vk_enc = <&MlDsaEncodedVk<MlDsa87>>::try_from(public_key)
                .map_err(|_| CryptoError::VerificationFailed)?;
            let pq_vk = MlDsaVerifyingKey::<MlDsa87>::decode(vk_enc);
            let sig_enc = <&MlDsaEncodedSig<MlDsa87>>::try_from(signature)
                .map_err(|_| CryptoError::VerificationFailed)?;
            return match MlDsaSignature::<MlDsa87>::decode(sig_enc) {
                Some(pq_sig) if pq_vk.verify(&rep, &pq_sig).is_ok() => Ok(()),
                _ => Err(CryptoError::VerificationFailed),
            };
        }

        let mut ed_pk_arr = [0u8; 32];
        ed_pk_arr.copy_from_slice(&public_key[..32]);
        let ed_vk = EdVerifyingKey::from_bytes(&ed_pk_arr)
            .map_err(|_| CryptoError::VerificationFailed)?;
        let ed_sig = EdSignature::from_slice(&signature[..64])
            .map_err(|_| CryptoError::VerificationFailed)?;
        let ed_ok = ed_vk.verify_strict(&rep, &ed_sig).is_ok();

        let pq_ok = match suite {
            SigSuite::ClassicalEd25519 | SigSuite::MlDsa65 | SigSuite::MlDsa87 => true,
            SigSuite::Ed25519MlDsa65 => {
                let vk_enc = <&MlDsaEncodedVk<MlDsa65>>::try_from(&public_key[32..])
                    .map_err(|_| CryptoError::VerificationFailed)?;
                let pq_vk = MlDsaVerifyingKey::<MlDsa65>::decode(vk_enc);
                let sig_enc = <&MlDsaEncodedSig<MlDsa65>>::try_from(&signature[64..])
                    .map_err(|_| CryptoError::VerificationFailed)?;
                match MlDsaSignature::<MlDsa65>::decode(sig_enc) {
                    Some(pq_sig) => pq_vk.verify(&rep, &pq_sig).is_ok(),
                    None => false,
                }
            }
            SigSuite::Ed25519MlDsa87 => {
                let vk_enc = <&MlDsaEncodedVk<MlDsa87>>::try_from(&public_key[32..])
                    .map_err(|_| CryptoError::VerificationFailed)?;
                let pq_vk = MlDsaVerifyingKey::<MlDsa87>::decode(vk_enc);
                let sig_enc = <&MlDsaEncodedSig<MlDsa87>>::try_from(&signature[64..])
                    .map_err(|_| CryptoError::VerificationFailed)?;
                match MlDsaSignature::<MlDsa87>::decode(sig_enc) {
                    Some(pq_sig) => pq_vk.verify(&rep, &pq_sig).is_ok(),
                    None => false,
                }
            }
        };

        if ed_ok & pq_ok {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }

    fn sign_raw_pkix(
        &self,
        suite: SigSuite,
        secret_key: &[u8],
        raw_message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        check_len(secret_key.len(), suite.secret_key_len(), "sig.secret_key")?;
        match suite {
            SigSuite::MlDsa65 => {
                let pq_seed =
                    <&ml_dsa::Seed>::try_from(secret_key).map_err(|_| CryptoError::InvalidKey)?;
                let pq_sk = MlDsaSigningKey::<MlDsa65>::from_seed(pq_seed);
                let pq_sig = pq_sk
                    .try_sign(raw_message)
                    .map_err(|_| CryptoError::BackendFailure)?;
                Ok(pq_sig.encode().as_slice().to_vec())
            }
            SigSuite::MlDsa87 => {
                let pq_seed =
                    <&ml_dsa::Seed>::try_from(secret_key).map_err(|_| CryptoError::InvalidKey)?;
                let pq_sk = MlDsaSigningKey::<MlDsa87>::from_seed(pq_seed);
                let pq_sig = pq_sk
                    .try_sign(raw_message)
                    .map_err(|_| CryptoError::BackendFailure)?;
                Ok(pq_sig.encode().as_slice().to_vec())
            }
            SigSuite::ClassicalEd25519 => {
                let ed_seed = SecretBytes::<32>::try_from_slice(secret_key, "sig.ed25519_seed")?;
                let ed_sk = EdSigningKey::from_bytes(ed_seed.as_array());
                Ok(ed_sk.sign(raw_message).to_bytes().to_vec())
            }
            SigSuite::Ed25519MlDsa65 | SigSuite::Ed25519MlDsa87 => Err(CryptoError::InvalidKey),
        }
    }

    fn verify_raw_pkix(
        &self,
        suite: SigSuite,
        public_key: &[u8],
        raw_message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        check_len(public_key.len(), suite.public_key_len(), "sig.public_key")?;
        check_len(signature.len(), suite.signature_len(), "sig.signature")?;
        match suite {
            SigSuite::MlDsa65 => {
                let vk_enc = <&MlDsaEncodedVk<MlDsa65>>::try_from(public_key)
                    .map_err(|_| CryptoError::VerificationFailed)?;
                let pq_vk = MlDsaVerifyingKey::<MlDsa65>::decode(vk_enc);
                let sig_enc = <&MlDsaEncodedSig<MlDsa65>>::try_from(signature)
                    .map_err(|_| CryptoError::VerificationFailed)?;
                match MlDsaSignature::<MlDsa65>::decode(sig_enc) {
                    Some(pq_sig) if pq_vk.verify(raw_message, &pq_sig).is_ok() => Ok(()),
                    _ => Err(CryptoError::VerificationFailed),
                }
            }
            SigSuite::MlDsa87 => {
                let vk_enc = <&MlDsaEncodedVk<MlDsa87>>::try_from(public_key)
                    .map_err(|_| CryptoError::VerificationFailed)?;
                let pq_vk = MlDsaVerifyingKey::<MlDsa87>::decode(vk_enc);
                let sig_enc = <&MlDsaEncodedSig<MlDsa87>>::try_from(signature)
                    .map_err(|_| CryptoError::VerificationFailed)?;
                match MlDsaSignature::<MlDsa87>::decode(sig_enc) {
                    Some(pq_sig) if pq_vk.verify(raw_message, &pq_sig).is_ok() => Ok(()),
                    _ => Err(CryptoError::VerificationFailed),
                }
            }
            SigSuite::ClassicalEd25519 => {
                let mut ed_pk_arr = [0u8; 32];
                ed_pk_arr.copy_from_slice(public_key);
                let ed_vk = EdVerifyingKey::from_bytes(&ed_pk_arr)
                    .map_err(|_| CryptoError::VerificationFailed)?;
                let ed_sig = EdSignature::from_slice(signature)
                    .map_err(|_| CryptoError::VerificationFailed)?;
                ed_vk
                    .verify_strict(raw_message, &ed_sig)
                    .map_err(|_| CryptoError::VerificationFailed)
            }
            SigSuite::Ed25519MlDsa65 | SigSuite::Ed25519MlDsa87 => {
                Err(CryptoError::VerificationFailed)
            }
        }
    }
}

impl AeadPort for RustCryptoBackend {
    /// @notice Encrypts and authenticates `plaintext` with `AES-256-GCM` or `ChaCha20-Poly1305`.
    /// @dev Emits `ciphertext || 16-byte tag` matching RFC 5116 / RFC 8439 wire format.
    /// @param suite Target `AeadSuite`.
    /// @param key Zeroizing 32-byte symmetric key.
    /// @param nonce 12-byte unique AEAD nonce.
    /// @param aad Associated authenticated data slice.
    /// @param plaintext Input plaintext slice.
    /// @return `Ok(Vec<u8>)` with encrypted payload and tag, or `Err(CryptoError)`.
    fn seal(
        &self,
        suite: AeadSuite,
        key: &SecretBytes<32>,
        nonce: &[u8; AeadSuite::NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match suite {
            AeadSuite::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key.as_slice())
                    .map_err(|_| CryptoError::InvalidKey)?;
                cipher
                    .encrypt(AesNonce::from_slice(nonce), payload)
                    .map_err(|_| CryptoError::BackendFailure)
            }
            AeadSuite::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
                    .map_err(|_| CryptoError::InvalidKey)?;
                cipher
                    .encrypt(ChaChaNonce::from_slice(nonce), payload)
                    .map_err(|_| CryptoError::BackendFailure)
            }
        }
    }

    /// @notice Authenticates and decrypts `ciphertext_and_tag` into a zeroizing `SecretVec`.
    /// @dev Rejects truncated inputs (`< 16` bytes) or tag mismatches with `CryptoError::DecapsulationFailed`.
    /// @param suite Target `AeadSuite`.
    /// @param key Zeroizing 32-byte symmetric key.
    /// @param nonce 12-byte AEAD nonce.
    /// @param aad Associated authenticated data slice.
    /// @param ciphertext_and_tag Ciphertext suffixed with 16-byte authentication tag.
    /// @return `Ok(SecretVec)` holding verified plaintext, or `Err(CryptoError::DecapsulationFailed)`.
    fn open(
        &self,
        suite: AeadSuite,
        key: &SecretBytes<32>,
        nonce: &[u8; AeadSuite::NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<SecretVec, CryptoError> {
        if ciphertext_and_tag.len() < AeadSuite::TAG_LEN {
            return Err(CryptoError::DecapsulationFailed);
        }
        let payload = Payload {
            msg: ciphertext_and_tag,
            aad,
        };
        let pt = match suite {
            AeadSuite::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key.as_slice())
                    .map_err(|_| CryptoError::InvalidKey)?;
                cipher
                    .decrypt(AesNonce::from_slice(nonce), payload)
                    .map_err(|_| CryptoError::DecapsulationFailed)?
            }
            AeadSuite::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice())
                    .map_err(|_| CryptoError::InvalidKey)?;
                cipher
                    .decrypt(ChaChaNonce::from_slice(nonce), payload)
                    .map_err(|_| CryptoError::DecapsulationFailed)?
            }
        };
        Ok(SecretVec::new(pt))
    }
}
