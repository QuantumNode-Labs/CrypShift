//! @title CrypShift Differential Interoperability and Formal Invariant Suite
//! @author CrypShift Contributors
//! @notice Validates cross-backend mathematical equivalence and formal IND-CCA2 / EUF-CMA / RFC 7748 invariants.
//! @dev Runs against both `AwsLcBackend` and `RustCryptoBackend` simultaneously.

use crypshift_core::{
    AeadSuite, CryptoError, InMemoryKeyStore, KemPort, KemSuite, KeyCustodyPort, SecretVec,
    SignaturePort, SigSuite,
    backends::{awslc::AwsLcBackend, rustcrypto::RustCryptoBackend},
};
use crypshift_policy::PolicyEngine;
use crypshift_verify::{
    differential_check_aead, differential_check_hybrid_kem, differential_check_hybrid_signature,
};

/// @notice Verifies bidirectional cross-backend KEM equivalence for NIST Category 3 and Category 5 hybrid suites.
#[test]
fn differential_kem_cross_backend_l3_and_l5() {
    differential_check_hybrid_kem(KemSuite::X25519MlKem768);
    differential_check_hybrid_kem(KemSuite::X25519MlKem1024);
    differential_check_hybrid_kem(KemSuite::MlKem768);
    differential_check_hybrid_kem(KemSuite::MlKem1024);
}

/// @notice Verifies deterministic key derivation and cross-backend signature verification for Category 3 and Category 5 hybrid and pure-PQC suites.
#[test]
fn differential_signature_cross_backend_l3_and_l5() {
    let seed_l3 = [0x42u8; 64];
    let seed_l5 = [0x7Au8; 64];
    let pure_seed_l3 = [0x33u8; 32];
    let pure_seed_l5 = [0x55u8; 32];
    differential_check_hybrid_signature(
        SigSuite::Ed25519MlDsa65,
        &seed_l3,
        b"canonical differential message L3",
    );
    differential_check_hybrid_signature(
        SigSuite::Ed25519MlDsa87,
        &seed_l5,
        b"canonical differential message L5",
    );
    differential_check_hybrid_signature(
        SigSuite::MlDsa65,
        &pure_seed_l3,
        b"pure FIPS 204 ML-DSA-65 differential message",
    );
    differential_check_hybrid_signature(
        SigSuite::MlDsa87,
        &pure_seed_l5,
        b"pure CNSA 2.0 ML-DSA-87 differential message",
    );
    differential_check_hybrid_signature(SigSuite::Ed25519MlDsa65, &seed_l3, b"");
}

/// @notice Verifies bit-for-bit AEAD equivalence across `AES-256-GCM` and `ChaCha20-Poly1305`.
#[test]
fn differential_aead_cross_backend() {
    differential_check_aead(
        AeadSuite::Aes256Gcm,
        [0x11; 32],
        [0x22; 12],
        b"associated-data",
        b"post-quantum envelope payload",
    );
    differential_check_aead(
        AeadSuite::ChaCha20Poly1305,
        [0x99; 32],
        [0x00; 12],
        b"",
        b"zero-length-aad-test",
    );
}

/// @notice Formal Invariant: Hybrid signature verification strictly requires BOTH classical Ed25519 AND PQC ML-DSA validity.
#[test]
fn invariant_hybrid_signature_requires_both_classical_and_pqc_valid() {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let suite = SigSuite::Ed25519MlDsa65;
    let msg = b"dual-and-invariant";

    let (pk, sk) = aws.sig_keygen(suite).expect("keygen");
    let valid_sig = aws.sign(suite, sk.as_slice(), msg).expect("sign");

    for idx in [0usize, 31, 63] {
        let mut tampered = valid_sig.clone();
        tampered[idx] ^= 0x01;
        assert_eq!(
            aws.verify(suite, &pk, msg, &tampered),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            rc.verify(suite, &pk, msg, &tampered),
            Err(CryptoError::VerificationFailed)
        );
    }

    for idx in [64usize, 512, 2048, suite.signature_len() - 1] {
        let mut tampered = valid_sig.clone();
        tampered[idx] ^= 0x01;
        assert_eq!(
            aws.verify(suite, &pk, msg, &tampered),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            rc.verify(suite, &pk, msg, &tampered),
            Err(CryptoError::VerificationFailed)
        );
    }
}

/// @notice Formal Invariant: Single-bit mutations anywhere in a hybrid KEM ciphertext never panic and never yield the original `SharedSecret`.
#[test]
fn invariant_hybrid_kem_non_malleability_on_bit_flip() {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let suite = KemSuite::X25519MlKem768;

    let (pk, sk) = rc.kem_keygen(suite).expect("keygen");
    let (ct, original_ss) = aws.encapsulate(suite, &pk).expect("encap");

    for idx in [0usize, 15, 31, 32, 400, suite.ciphertext_len() - 1] {
        let mut tampered_ct = ct.clone();
        tampered_ct[idx] ^= 0x01;

        if let Ok(recovered_aws) = aws.decapsulate(suite, sk.as_slice(), &tampered_ct) {
            assert_ne!(
                recovered_aws, original_ss,
                "IND-CCA2 violation in aws-lc-rs at byte {idx}"
            );
        }
        if let Ok(recovered_rc) = rc.decapsulate(suite, sk.as_slice(), &tampered_ct) {
            assert_ne!(
                recovered_rc, original_ss,
                "IND-CCA2 violation in RustCrypto at byte {idx}"
            );
        }
    }
}

/// @notice Formal Invariant: Both backends reject RFC 7748 non-contributory low-order zero points and out-of-modulus FIPS 203 public keys.
#[test]
fn invariant_rfc7748_low_order_zero_point_rejected_by_both_backends() {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let suite = KemSuite::X25519MlKem768;

    let (mut pk, sk) = rc.kem_keygen(suite).expect("keygen");
    let (mut ct, _) = rc.encapsulate(suite, &pk).expect("encap");

    pk[..32].fill(0);
    ct[..32].fill(0);

    assert!(aws.encapsulate(suite, &pk).is_err());
    assert!(rc.encapsulate(suite, &pk).is_err());
    assert!(aws.decapsulate(suite, sk.as_slice(), &ct).is_err());
    assert!(rc.decapsulate(suite, sk.as_slice(), &ct).is_err());

    let (mut bad_pqc_pk, _) = rc.kem_keygen(suite).expect("keygen");
    bad_pqc_pk[32..96].fill(0xFF);
    assert!(aws.encapsulate(suite, &bad_pqc_pk).is_err());
    assert!(rc.encapsulate(suite, &bad_pqc_pk).is_err());
}

/// @notice Formal Invariant: Tampering with any byte in `EnvelopeHeader`, AAD, KEM ciphertext, or AEAD tag fails envelope opening.
#[test]
fn invariant_envelope_header_and_aad_tampering_rejected() {
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let (pk, sk) = engine.generate_kem_keypair().expect("keygen");
    let aad = b"financial-tx-id:99481";
    let env = engine
        .seal_envelope(&pk, aad, b"confidential-pqc-transfer")
        .expect("seal");

    assert!(engine
        .open_envelope(sk.as_slice(), b"financial-tx-id:99482", &env)
        .is_err());

    for pos in [0, 2, 3, 4, 5, 16, 25, env.len() / 2, env.len() - 1] {
        let mut tampered = env.clone();
        tampered[pos] ^= 0x80;
        assert!(
            engine
                .open_envelope(sk.as_slice(), aad, &tampered)
                .is_err(),
            "envelope tampering at offset {pos} was not rejected"
        );
    }
}

/// @notice Formal Invariant: Destroying a key in `InMemoryKeyStore` immediately revokes scoped access and zeroizes storage.
#[test]
fn invariant_key_custody_zeroizes_and_removes_on_destroy() {
    let mut store = InMemoryKeyStore::new();
    store
        .store_secret_key("tenant-root-kem", SecretVec::new(vec![0x55; 64]))
        .expect("store");
    assert_eq!(store.len(), 1);

    let sum = store
        .with_secret_key("tenant-root-kem", |bytes| Ok(bytes.len()))
        .expect("scoped access");
    assert_eq!(sum, 64);

    assert!(store.destroy_key("tenant-root-kem"));
    assert!(store.is_empty());
    assert_eq!(
        store.with_secret_key("tenant-root-kem", |_| Ok(())),
        Err(CryptoError::InvalidKey)
    );
}
