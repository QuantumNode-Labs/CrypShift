//! @title CrypShift Core Hexagonal Cryptographic Domain
//! @author CrypShift Contributors
//! @notice Root module of the CrypShift cryptographic core enforcing memory zeroization, hybrid PQC combiners, and hexagonal ports.
//! @dev Compiles under `#![forbid(unsafe_code)]` across all domain types, combiners, key custody stores, and backend adapters.
//! @custom:security Zero-allocation hot paths (`*_into`) and mandatory `ZeroizeOnDrop` on all secret material.

#![forbid(unsafe_code)]

pub mod backends;
pub mod combiner;
pub mod custody;
pub mod error;
pub mod fs_atomic;
pub mod legacy;
pub mod ports;
pub mod secret;
pub mod suite;

pub use backends::{BackendKind, resolve_backend};
pub use fs_atomic::{atomic_rename_and_sync, atomic_write_0600, stage_atomic_0600, sync_parent_dir};
pub use combiner::{
    HYBRID_SIG_REPRESENTATIVE_LEN, combine_classical_kem_secret, combine_hybrid_kem_secret,
    combine_pure_pqc_kem_secret, compute_hybrid_sig_representative, derive_aead_key,
    validate_and_extract_mlkem_ek,
};
pub use custody::{InMemoryKeyStore, PersistentSealedVault, SealedKeyStore};
pub use error::CryptoError;
pub use legacy::{
    LegacyRsaOaepAlgorithm, LegacySignatureAlgorithm, decrypt_legacy_rsa_oaep,
    verify_legacy_signature,
};
pub use ports::{AeadPort, CryptoBackend, KemPort, KeyCustodyPort, KmsWrapPort, SignaturePort};
pub use secret::{SecretBytes, SecretVec, SharedSecret};
pub use suite::{
    AeadSuite, KemSuite, MAX_KEM_CT_LEN, MAX_KEM_PK_LEN, MAX_KEM_SK_LEN, MAX_SIG_LEN,
    MAX_SIG_PK_LEN, MAX_SIG_SK_LEN, SHARED_SECRET_LEN, SigSuite,
};

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    /// @notice Verifies `SecretBytes` redacts `Debug` output and overwrites memory with zeros on `zeroize()`.
    #[test]
    fn secret_bytes_redacts_debug_and_zeroizes() {
        let mut secret = SecretBytes::<32>::new([0xAA; 32]);
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "SecretBytes<32>([REDACTED])");
        assert!(!dbg.contains("aa") && !dbg.contains("170"));

        secret.zeroize();
        assert_eq!(secret.as_array(), &[0u8; 32]);
    }

    /// @notice Verifies zero-allocation stack `*_into` KEM and Signature roundtrips across all active backends.
    #[test]
    fn stack_hot_path_kem_and_sig_roundtrip_across_backends() {
        let backends_to_test = [
            #[cfg(feature = "backend-rustcrypto")]
            BackendKind::RustCrypto,
            #[cfg(feature = "backend-aws-lc")]
            BackendKind::AwsLc,
        ];

        for kind in backends_to_test {
            let backend = resolve_backend(kind).expect("backend enabled");

            let suite = KemSuite::X25519MlKem768;
            let mut pk = [0u8; MAX_KEM_PK_LEN];
            let mut sk = SecretBytes::<MAX_KEM_SK_LEN>::zeroed();
            let mut ct = [0u8; MAX_KEM_CT_LEN];
            let mut ss_alice = SharedSecret::zeroed();
            let mut ss_bob = SharedSecret::zeroed();

            backend
                .kem_keygen_into(
                    suite,
                    &mut pk[..suite.public_key_len()],
                    &mut sk.as_mut_slice()[..suite.secret_key_len()],
                )
                .expect("kem keygen");

            backend
                .encapsulate_into(
                    suite,
                    &pk[..suite.public_key_len()],
                    &mut ct[..suite.ciphertext_len()],
                    &mut ss_bob,
                )
                .expect("kem encap");

            backend
                .decapsulate_into(
                    suite,
                    &sk.as_slice()[..suite.secret_key_len()],
                    &ct[..suite.ciphertext_len()],
                    &mut ss_alice,
                )
                .expect("kem decap");

            assert_eq!(ss_alice, ss_bob);
            assert_ne!(ss_alice.as_array(), &[0u8; 32]);

            let sig_suite = SigSuite::Ed25519MlDsa65;
            let mut spk = [0u8; MAX_SIG_PK_LEN];
            let mut ssk = SecretBytes::<MAX_SIG_SK_LEN>::zeroed();
            let mut sig = [0u8; MAX_SIG_LEN];
            let msg = b"Shift-Left Post-Quantum Agility";

            backend
                .sig_keygen_into(
                    sig_suite,
                    &mut spk[..sig_suite.public_key_len()],
                    &mut ssk.as_mut_slice()[..sig_suite.secret_key_len()],
                )
                .expect("sig keygen");

            backend
                .sign_into(
                    sig_suite,
                    &ssk.as_slice()[..sig_suite.secret_key_len()],
                    msg,
                    &mut sig[..sig_suite.signature_len()],
                )
                .expect("sign");

            backend
                .verify(
                    sig_suite,
                    &spk[..sig_suite.public_key_len()],
                    msg,
                    &sig[..sig_suite.signature_len()],
                )
                .expect("verify");
        }
    }

    /// @notice Verifies legacy ECDSA P-256 and P-384 transition verification against genuine `aws-lc-rs` signatures
    ///         and confirms tampered messages are rejected.
    #[cfg(feature = "backend-aws-lc")]
    #[test]
    fn legacy_ecdsa_p256_and_p384_transition_verification() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair};

        let rng = SystemRandom::new();
        let pkcs8_256 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("p256 keygen");
        let kp_256 = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8_256.as_ref(),
        )
        .expect("p256 parse");
        let sig_256 = kp_256.sign(&rng, b"legacy-p256-doc").expect("p256 sign");

        verify_legacy_signature(
            LegacySignatureAlgorithm::EcdsaP256Sha256,
            kp_256.public_key().as_ref(),
            b"legacy-p256-doc",
            sig_256.as_ref(),
        )
        .expect("p256 verify");
        assert!(
            verify_legacy_signature(
                LegacySignatureAlgorithm::EcdsaP256Sha256,
                kp_256.public_key().as_ref(),
                b"tampered-doc",
                sig_256.as_ref(),
            )
            .is_err()
        );

        let pkcs8_384 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
            .expect("p384 keygen");
        let kp_384 = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
            pkcs8_384.as_ref(),
        )
        .expect("p384 parse");
        let sig_384 = kp_384.sign(&rng, b"legacy-p384-doc").expect("p384 sign");

        verify_legacy_signature(
            LegacySignatureAlgorithm::EcdsaP384Sha384,
            kp_384.public_key().as_ref(),
            b"legacy-p384-doc",
            sig_384.as_ref(),
        )
        .expect("p384 verify");
    }
}
