//! @title CrypShift Native High-Performance Backend (`aws-lc-rs`)
//! @author CrypShift Contributors
//! @notice Implements `KemPort`, `SignaturePort`, and `AeadPort` backed by AWS-LC (`aws-lc-rs`) C/Assembly primitives.
//! @dev Aligned with NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) implementations and 100% binary wire-compatible with `RustCryptoBackend`.
//! @custom:security Zeroizes intermediate stack secrets (`SecretBytes<32>`) and wipes in-place AEAD buffers immediately on tag failure.

use crate::combiner::{
    combine_classical_kem_secret, combine_hybrid_kem_secret, combine_pure_pqc_kem_secret,
    compute_hybrid_sig_representative, validate_and_extract_mlkem_ek,
};
use crate::error::CryptoError;
use crate::ports::{AeadPort, KemPort, SignaturePort};
use crate::secret::{SecretBytes, SecretVec, SharedSecret};
use crate::suite::{AeadSuite, KemSuite, MAX_SIG_PK_LEN, SigSuite};

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, EphemeralPrivateKey, PrivateKey as EcdhPrivateKey},
    encoding::{AsBigEndian, Curve25519SeedBin},
    kem::{
        Ciphertext as AwsKemCiphertext, DecapsulationKey as AwsKemDk, EncapsulationKey as AwsKemEk,
        ML_KEM_768, ML_KEM_1024,
    },
    rand::{SecureRandom, SystemRandom},
    signature::{
        ED25519, Ed25519KeyPair, KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
        ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey as SigUnparsedPk,
    },
};
use zeroize::Zeroize;

/// @title AwsLcBackend
/// @notice Stateless high-performance native cryptographic adapter powered by `aws-lc-rs`.
/// @dev Thread-safe zero-sized adapter selectable via `BackendKind::AwsLc` or `BackendKind::Auto`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AwsLcBackend;

impl AwsLcBackend {
    /// @notice Constructs a stateless `AwsLcBackend` instance.
    /// @dev Zero-cost `const` constructor.
    /// @return `AwsLcBackend` adapter.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

/// @notice Validates that `actual` buffer byte length equals `expected`.
/// @dev Emits `CryptoError::InvalidLength` without panicking.
/// @param actual Observed byte length.
/// @param expected Expected exact byte length.
/// @param context Static buffer identifier for error diagnostics.
/// @return `Ok(())` when lengths match, else `Err(CryptoError::InvalidLength)`.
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

impl KemPort for AwsLcBackend {
    /// @notice Returns the canonical provider identifier `"aws-lc-rs"`.
    /// @return Static string `"aws-lc-rs"`.
    fn backend_name(&self) -> &'static str {
        "aws-lc-rs"
    }

    /// @notice Generates a hybrid or classical KEM keypair using AWS-LC X25519 and FIPS 203 ML-KEM.
    /// @dev Writes raw 32-byte X25519 private scalar followed by raw FIPS 203 expanded decapsulation key bytes.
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

        if matches!(suite, KemSuite::MlKem768 | KemSuite::MlKem1024) {
            let alg = if suite == KemSuite::MlKem768 {
                &ML_KEM_768
            } else {
                &ML_KEM_1024
            };
            let dk = AwsKemDk::generate(alg).map_err(|_| CryptoError::EntropyFailure)?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| CryptoError::BackendFailure)?;
            let ek_bytes = ek.key_bytes().map_err(|_| CryptoError::BackendFailure)?;
            let dk_bytes = dk.key_bytes().map_err(|_| CryptoError::BackendFailure)?;
            pk_out.copy_from_slice(ek_bytes.as_ref());
            sk_out.copy_from_slice(dk_bytes.as_ref());
            return Ok(());
        }

        let x_priv = EcdhPrivateKey::generate(&agreement::X25519)
            .map_err(|_| CryptoError::EntropyFailure)?;
        let x_pub = x_priv
            .compute_public_key()
            .map_err(|_| CryptoError::BackendFailure)?;
        let x_seed: Curve25519SeedBin<'_> = AsBigEndian::as_be_bytes(&x_priv)
            .map_err(|_| CryptoError::BackendFailure)?;
        pk_out[..32].copy_from_slice(x_pub.as_ref());
        sk_out[..32].copy_from_slice(x_seed.as_ref());

        let alg = match suite {
            KemSuite::ClassicalX25519 => return Ok(()),
            KemSuite::X25519MlKem768 | KemSuite::MlKem768 => &ML_KEM_768,
            KemSuite::X25519MlKem1024 | KemSuite::MlKem1024 => &ML_KEM_1024,
        };

        let dk = AwsKemDk::generate(alg).map_err(|_| CryptoError::EntropyFailure)?;
        let ek = dk
            .encapsulation_key()
            .map_err(|_| CryptoError::BackendFailure)?;
        let ek_bytes = ek.key_bytes().map_err(|_| CryptoError::BackendFailure)?;
        let dk_bytes = dk.key_bytes().map_err(|_| CryptoError::BackendFailure)?;

        pk_out[32..].copy_from_slice(ek_bytes.as_ref());
        sk_out[32..].copy_from_slice(dk_bytes.as_ref());
        Ok(())
    }

    /// @notice Encapsulates a hybrid shared secret to `public_key` using AWS-LC X25519 and ML-KEM.
    /// @dev Rejects RFC 7748 all-zero ECDH results and invalid FIPS 203 encapsulation keys.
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

        if matches!(suite, KemSuite::MlKem768 | KemSuite::MlKem1024) {
            let alg = if suite == KemSuite::MlKem768 {
                &ML_KEM_768
            } else {
                &ML_KEM_1024
            };
            let ek = AwsKemEk::new(alg, public_key).map_err(|_| CryptoError::InvalidKey)?;
            let (ct_pqc, k_pqc) = ek.encapsulate().map_err(|_| CryptoError::BackendFailure)?;
            ct_out.copy_from_slice(ct_pqc.as_ref());
            let mut ss_pqc = SecretBytes::<32>::zeroed();
            ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_ref());
            combine_pure_pqc_kem_secret(suite, &ss_pqc, ct_out, public_key, ss_out);
            return Ok(());
        }

        let rng = SystemRandom::new();
        let eph_sk = EphemeralPrivateKey::generate(&agreement::X25519, &rng)
            .map_err(|_| CryptoError::EntropyFailure)?;
        let eph_pk = eph_sk
            .compute_public_key()
            .map_err(|_| CryptoError::BackendFailure)?;

        let mut ct_ecdh = [0u8; 32];
        ct_ecdh.copy_from_slice(eph_pk.as_ref());
        ct_out[..32].copy_from_slice(&ct_ecdh);

        let mut peer_x_arr = [0u8; 32];
        peer_x_arr.copy_from_slice(&public_key[..32]);
        let peer_upk = agreement::UnparsedPublicKey::new(&agreement::X25519, &peer_x_arr);

        let mut ss_ecdh = SecretBytes::<32>::zeroed();
        agreement::agree_ephemeral(
            eph_sk,
            peer_upk,
            CryptoError::InvalidKey,
            |key_material| {
                if key_material.len() != 32 {
                    return Err(CryptoError::BackendFailure);
                }
                ss_ecdh.as_mut_slice().copy_from_slice(key_material);
                Ok(())
            },
        )?;

        let alg = match suite {
            KemSuite::ClassicalX25519 => {
                combine_classical_kem_secret(suite, &ss_ecdh, &ct_ecdh, &peer_x_arr, ss_out);
                return Ok(());
            }
            KemSuite::X25519MlKem768 | KemSuite::MlKem768 => &ML_KEM_768,
            KemSuite::X25519MlKem1024 | KemSuite::MlKem1024 => &ML_KEM_1024,
        };

        let ek = AwsKemEk::new(alg, &public_key[32..]).map_err(|_| CryptoError::InvalidKey)?;
        let (ct_pqc, k_pqc) = ek
            .encapsulate()
            .map_err(|_| CryptoError::BackendFailure)?;
        ct_out[32..].copy_from_slice(ct_pqc.as_ref());

        let mut ss_pqc = SecretBytes::<32>::zeroed();
        ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_ref());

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

    /// @notice Decapsulates `ciphertext` using `secret_key` via AWS-LC X25519 and ML-KEM.
    /// @dev Recomputes recipient X25519 public key in stack memory for transcript-bound SHA3-256 combination.
    /// @param suite Target `KemSuite`.
    /// @param secret_key Recipient raw secret key slice.
    /// @param ciphertext Raw KEM ciphertext slice.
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

        if matches!(suite, KemSuite::MlKem768 | KemSuite::MlKem1024) {
            let alg = if suite == KemSuite::MlKem768 {
                &ML_KEM_768
            } else {
                &ML_KEM_1024
            };
            let pk_pqc = validate_and_extract_mlkem_ek(suite, secret_key)?;
            let dk = AwsKemDk::new(alg, secret_key).map_err(|_| CryptoError::InvalidKey)?;
            let k_pqc = dk
                .decapsulate(AwsKemCiphertext::from(ciphertext))
                .map_err(|_| CryptoError::DecapsulationFailed)?;
            let mut ss_pqc = SecretBytes::<32>::zeroed();
            ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_ref());
            combine_pure_pqc_kem_secret(suite, &ss_pqc, ciphertext, pk_pqc, ss_out);
            return Ok(());
        }

        let x_priv = EcdhPrivateKey::from_private_key(&agreement::X25519, &secret_key[..32])
            .map_err(|_| CryptoError::InvalidKey)?;
        let x_pub = x_priv
            .compute_public_key()
            .map_err(|_| CryptoError::InvalidKey)?;
        let mut pk_ecdh = [0u8; 32];
        pk_ecdh.copy_from_slice(x_pub.as_ref());

        let mut ct_ecdh = [0u8; 32];
        ct_ecdh.copy_from_slice(&ciphertext[..32]);
        let peer_eph = agreement::UnparsedPublicKey::new(&agreement::X25519, &ct_ecdh);

        let mut ss_ecdh = SecretBytes::<32>::zeroed();
        agreement::agree(
            &x_priv,
            peer_eph,
            CryptoError::DecapsulationFailed,
            |key_material| {
                if key_material.len() != 32 {
                    return Err(CryptoError::DecapsulationFailed);
                }
                ss_ecdh.as_mut_slice().copy_from_slice(key_material);
                Ok(())
            },
        )?;

        let alg = match suite {
            KemSuite::ClassicalX25519 => {
                combine_classical_kem_secret(suite, &ss_ecdh, &ct_ecdh, &pk_ecdh, ss_out);
                return Ok(());
            }
            KemSuite::X25519MlKem768 | KemSuite::MlKem768 => &ML_KEM_768,
            KemSuite::X25519MlKem1024 | KemSuite::MlKem1024 => &ML_KEM_1024,
        };

        let pk_pqc = validate_and_extract_mlkem_ek(suite, &secret_key[32..])?;
        let dk = AwsKemDk::new(alg, &secret_key[32..]).map_err(|_| CryptoError::InvalidKey)?;
        let k_pqc = dk
            .decapsulate(AwsKemCiphertext::from(&ciphertext[32..]))
            .map_err(|_| CryptoError::DecapsulationFailed)?;

        let mut ss_pqc = SecretBytes::<32>::zeroed();
        ss_pqc.as_mut_slice().copy_from_slice(k_pqc.as_ref());

        combine_hybrid_kem_secret(
            suite,
            &ss_pqc,
            &ss_ecdh,
            &ct_ecdh,
            &ciphertext[32..],
            &pk_ecdh,
            pk_pqc,
            ss_out,
        );
        Ok(())
    }
}

impl SignaturePort for AwsLcBackend {
    /// @notice Generates a fresh signing seed using `SystemRandom` and derives its public verification key.
    /// @dev Delegates deterministic key expansion to `sig_public_key_from_seed_into`.
    /// @param suite Target `SigSuite`.
    /// @param pk_out Destination public verification key slice.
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

        let rng = SystemRandom::new();
        rng.fill(sk_out).map_err(|_| CryptoError::EntropyFailure)?;
        self.sig_public_key_from_seed_into(suite, sk_out, pk_out)
    }

    /// @notice Deterministically expands `seed` into the public verification key `pk_out` using AWS-LC Ed25519 and FIPS 204 ML-DSA.
    /// @dev Produces identical public key bytes to `RustCryptoBackend::sig_public_key_from_seed_into`.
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

        if matches!(suite, SigSuite::MlDsa65 | SigSuite::MlDsa87) {
            let pq_alg = if suite == SigSuite::MlDsa65 {
                &ML_DSA_65_SIGNING
            } else {
                &ML_DSA_87_SIGNING
            };
            let pq_kp =
                PqdsaKeyPair::from_seed(pq_alg, seed).map_err(|_| CryptoError::InvalidKey)?;
            pk_out.copy_from_slice(pq_kp.public_key().as_ref());
            return Ok(());
        }

        let ed_kp =
            Ed25519KeyPair::from_seed_unchecked(&seed[..32]).map_err(|_| CryptoError::InvalidKey)?;
        pk_out[..32].copy_from_slice(ed_kp.public_key().as_ref());

        let pq_alg = match suite {
            SigSuite::ClassicalEd25519 => return Ok(()),
            SigSuite::Ed25519MlDsa65 | SigSuite::MlDsa65 => &ML_DSA_65_SIGNING,
            SigSuite::Ed25519MlDsa87 | SigSuite::MlDsa87 => &ML_DSA_87_SIGNING,
        };

        let pq_kp = PqdsaKeyPair::from_seed(pq_alg, &seed[32..])
            .map_err(|_| CryptoError::InvalidKey)?;
        pk_out[32..].copy_from_slice(pq_kp.public_key().as_ref());
        Ok(())
    }

    /// @notice Signs `message` using `secret_key` into `sig_out` via AWS-LC Ed25519 and ML-DSA.
    /// @dev Binds the full hybrid public key and suite tag into a 120-byte stack representative prior to dual signing.
    /// @param suite Target `SigSuite`.
    /// @param secret_key Secret signing seed slice.
    /// @param message Message payload slice.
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

        if matches!(suite, SigSuite::MlDsa65 | SigSuite::MlDsa87) {
            let pq_alg = if suite == SigSuite::MlDsa65 {
                &ML_DSA_65_SIGNING
            } else {
                &ML_DSA_87_SIGNING
            };
            let pq_kp = PqdsaKeyPair::from_seed(pq_alg, secret_key)
                .map_err(|_| CryptoError::InvalidKey)?;
            pk_slice.copy_from_slice(pq_kp.public_key().as_ref());
            let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
            let written = pq_kp
                .sign(&rep, sig_out)
                .map_err(|_| CryptoError::BackendFailure)?;
            if written != suite.signature_len() {
                return Err(CryptoError::BackendFailure);
            }
            return Ok(());
        }

        let ed_kp = Ed25519KeyPair::from_seed_unchecked(&secret_key[..32])
            .map_err(|_| CryptoError::InvalidKey)?;
        pk_slice[..32].copy_from_slice(ed_kp.public_key().as_ref());

        let pq_alg = match suite {
            SigSuite::ClassicalEd25519 => {
                let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
                let ed_sig = ed_kp.sign(&rep);
                sig_out[..64].copy_from_slice(ed_sig.as_ref());
                return Ok(());
            }
            SigSuite::Ed25519MlDsa65 | SigSuite::MlDsa65 => &ML_DSA_65_SIGNING,
            SigSuite::Ed25519MlDsa87 | SigSuite::MlDsa87 => &ML_DSA_87_SIGNING,
        };

        let pq_kp = PqdsaKeyPair::from_seed(pq_alg, &secret_key[32..])
            .map_err(|_| CryptoError::InvalidKey)?;
        pk_slice[32..].copy_from_slice(pq_kp.public_key().as_ref());

        let rep = compute_hybrid_sig_representative(suite, pk_slice, message);
        let ed_sig = ed_kp.sign(&rep);
        sig_out[..64].copy_from_slice(ed_sig.as_ref());

        let written = pq_kp
            .sign(&rep, &mut sig_out[64..])
            .map_err(|_| CryptoError::BackendFailure)?;
        if written != suite.signature_len() - 64 {
            return Err(CryptoError::BackendFailure);
        }
        Ok(())
    }

    /// @notice Verifies `signature` over `message` against `public_key` using AWS-LC Ed25519 and ML-DSA.
    /// @dev Evaluates both verifiers and requires non-short-circuiting conjunction `ed_ok & pq_ok`.
    /// @param suite Target `SigSuite`.
    /// @param public_key Public verification key slice.
    /// @param message Message payload slice.
    /// @param signature Concatenated signature slice.
    /// @return `Ok(())` iff both components verify, else `Err(CryptoError::VerificationFailed)`.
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

        if matches!(suite, SigSuite::MlDsa65 | SigSuite::MlDsa87) {
            let alg = if suite == SigSuite::MlDsa65 {
                &ML_DSA_65
            } else {
                &ML_DSA_87
            };
            let pq_upk = SigUnparsedPk::new(alg, public_key);
            return pq_upk
                .verify(&rep, signature)
                .map_err(|_| CryptoError::VerificationFailed);
        }

        let ed_upk = SigUnparsedPk::new(&ED25519, &public_key[..32]);
        let ed_ok = ed_upk.verify(&rep, &signature[..64]).is_ok();

        let pq_ok = match suite {
            SigSuite::ClassicalEd25519 => true,
            SigSuite::Ed25519MlDsa65 | SigSuite::MlDsa65 => {
                let pq_upk = SigUnparsedPk::new(&ML_DSA_65, &public_key[32..]);
                pq_upk.verify(&rep, &signature[64..]).is_ok()
            }
            SigSuite::Ed25519MlDsa87 | SigSuite::MlDsa87 => {
                let pq_upk = SigUnparsedPk::new(&ML_DSA_87, &public_key[32..]);
                pq_upk.verify(&rep, &signature[64..]).is_ok()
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
        let mut sig_out = vec![0u8; suite.signature_len()];
        match suite {
            SigSuite::MlDsa65 | SigSuite::MlDsa87 => {
                let pq_alg = if suite == SigSuite::MlDsa65 {
                    &ML_DSA_65_SIGNING
                } else {
                    &ML_DSA_87_SIGNING
                };
                let pq_kp = PqdsaKeyPair::from_seed(pq_alg, secret_key)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let written = pq_kp
                    .sign(raw_message, &mut sig_out)
                    .map_err(|_| CryptoError::BackendFailure)?;
                if written != suite.signature_len() {
                    return Err(CryptoError::BackendFailure);
                }
                Ok(sig_out)
            }
            SigSuite::ClassicalEd25519 => {
                let ed_kp = Ed25519KeyPair::from_seed_unchecked(secret_key)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let ed_sig = ed_kp.sign(raw_message);
                sig_out.copy_from_slice(ed_sig.as_ref());
                Ok(sig_out)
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
            SigSuite::MlDsa65 | SigSuite::MlDsa87 => {
                let alg = if suite == SigSuite::MlDsa65 {
                    &ML_DSA_65
                } else {
                    &ML_DSA_87
                };
                SigUnparsedPk::new(alg, public_key)
                    .verify(raw_message, signature)
                    .map_err(|_| CryptoError::VerificationFailed)
            }
            SigSuite::ClassicalEd25519 => SigUnparsedPk::new(&ED25519, public_key)
                .verify(raw_message, signature)
                .map_err(|_| CryptoError::VerificationFailed),
            SigSuite::Ed25519MlDsa65 | SigSuite::Ed25519MlDsa87 => {
                Err(CryptoError::VerificationFailed)
            }
        }
    }
}

impl AeadPort for AwsLcBackend {
    /// @notice Encrypts and authenticates `plaintext` using AWS-LC `AES-256-GCM` or `ChaCha20-Poly1305`.
    /// @dev Appends 16-byte authentication tag identically to `RustCryptoBackend::seal`.
    /// @param suite Target `AeadSuite`.
    /// @param key Zeroizing 32-byte symmetric key.
    /// @param nonce 12-byte unique AEAD nonce.
    /// @param aad Associated authenticated data slice.
    /// @param plaintext Input plaintext slice.
    /// @return `Ok(Vec<u8>)` containing `ciphertext || tag`, or `Err(CryptoError)`.
    fn seal(
        &self,
        suite: AeadSuite,
        key: &SecretBytes<32>,
        nonce: &[u8; AeadSuite::NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let alg = match suite {
            AeadSuite::Aes256Gcm => &AES_256_GCM,
            AeadSuite::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        };
        let unbound = UnboundKey::new(alg, key.as_slice()).map_err(|_| CryptoError::InvalidKey)?;
        let sealing_key = LessSafeKey::new(unbound);

        let mut in_out = Vec::with_capacity(plaintext.len() + AeadSuite::TAG_LEN);
        in_out.extend_from_slice(plaintext);
        sealing_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut in_out,
            )
            .map_err(|_| CryptoError::BackendFailure)?;
        Ok(in_out)
    }

    /// @notice Verifies authentication tag and decrypts `ciphertext_and_tag` in place into `SecretVec`.
    /// @dev Explicitly zeroizes working buffer on authentication failure and scrubs trailing tag bytes before truncation.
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
        let alg = match suite {
            AeadSuite::Aes256Gcm => &AES_256_GCM,
            AeadSuite::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        };
        let unbound = UnboundKey::new(alg, key.as_slice()).map_err(|_| CryptoError::InvalidKey)?;
        let opening_key = LessSafeKey::new(unbound);

        let mut buf = ciphertext_and_tag.to_vec();
        let pt_len = match opening_key.open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        ) {
            Ok(pt) => pt.len(),
            Err(_) => {
                buf.zeroize();
                return Err(CryptoError::DecapsulationFailed);
            }
        };
        buf[pt_len..].zeroize();
        buf.truncate(pt_len);
        Ok(SecretVec::new(buf))
    }
}
