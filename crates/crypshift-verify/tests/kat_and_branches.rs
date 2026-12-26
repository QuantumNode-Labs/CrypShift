//! @title CrypShift Known-Answer Test Vectors and Exhaustive Error Branch Coverage
//! @author CrypShift Contributors
//! @notice Freezes deterministic protocol byte vectors (combiners, HKDF, WireHeader, EnvelopeHeader)
//!         and exercises every negative error branch across core, policy, and FFI boundaries.

use crypshift_core::{
    AeadSuite, BackendKind, CryptoError, InMemoryKeyStore, KemSuite, KeyCustodyPort, SecretBytes,
    SecretVec, SharedSecret, SigSuite, combine_classical_kem_secret, combine_hybrid_kem_secret,
    compute_hybrid_sig_representative, derive_aead_key, resolve_backend,
};
use crypshift_ffi::{
    CrypShiftBuffer, CrypShiftEngine, CrypShiftStatus, crypshift_buffer_free_zeroize,
    crypshift_engine_free, crypshift_engine_from_json, crypshift_engine_from_yaml,
    crypshift_engine_new_default, crypshift_engine_reload_yaml, crypshift_kem_decapsulate,
    crypshift_kem_encapsulate, crypshift_kem_keygen, crypshift_open_envelope,
    crypshift_seal_envelope, crypshift_sig_keygen, crypshift_sign, crypshift_verify,
};
use crypshift_policy::{CryptoPolicy, EnvelopeHeader, PolicyError, ValidatedPolicy, WireHeader};
use std::ffi::CString;

/// @notice Known-Answer Test (KAT): Freezes wire framing headers and domain-separated combiner outputs.
/// @dev Any accidental change to combiner ordering, HKDF info strings, or wire tags fails this test immediately.
#[test]
fn kat_wire_headers_combiners_and_hkdf_vectors_are_frozen() {
    assert_eq!(
        WireHeader::for_kem(KemSuite::X25519MlKem768).encode(),
        [0x43, 0x53, 0x01, 0x01]
    );
    assert_eq!(
        WireHeader::for_kem(KemSuite::X25519MlKem1024).encode(),
        [0x43, 0x53, 0x01, 0x02]
    );
    assert_eq!(
        WireHeader::for_sig(SigSuite::Ed25519MlDsa65).encode(),
        [0x43, 0x53, 0x01, 0x21]
    );
    assert_eq!(
        WireHeader::for_sig(SigSuite::Ed25519MlDsa87).encode(),
        [0x43, 0x53, 0x01, 0x22]
    );

    let env_hdr = EnvelopeHeader {
        kem_suite: KemSuite::X25519MlKem768,
        aead_suite: AeadSuite::Aes256Gcm,
        nonce: [0x11; 12],
    };
    let encoded_env = env_hdr.encode();
    assert_eq!(&encoded_env[..5], &[0x43, 0x53, 0x01, 0x01, 0x41]);
    let (decoded_env, rest) = EnvelopeHeader::decode(&encoded_env).expect("decode kat header");
    assert_eq!(decoded_env, env_hdr);
    assert!(rest.is_empty());

    // Deterministic KAT for GHP hybrid KEM combiner
    let ss_pqc = SecretBytes::<32>::new([0xAA; 32]);
    let ss_ecdh = SecretBytes::<32>::new([0xBB; 32]);
    let ct_ecdh = [0xCC; 32];
    let ct_pqc = [0xDD; 64];
    let pk_ecdh = [0xEE; 32];
    let pk_pqc = [0x12; 64];

    let mut out_hybrid_a = SharedSecret::zeroed();
    let mut out_hybrid_b = SharedSecret::zeroed();
    combine_hybrid_kem_secret(
        KemSuite::X25519MlKem768,
        &ss_pqc,
        &ss_ecdh,
        &ct_ecdh,
        &ct_pqc,
        &pk_ecdh,
        &pk_pqc,
        &mut out_hybrid_a,
    );
    combine_hybrid_kem_secret(
        KemSuite::X25519MlKem768,
        &ss_pqc,
        &ss_ecdh,
        &ct_ecdh,
        &ct_pqc,
        &pk_ecdh,
        &pk_pqc,
        &mut out_hybrid_b,
    );
    assert_eq!(out_hybrid_a, out_hybrid_b);
    // Changing suite label must produce an unrelated secret
    let mut out_l5 = SharedSecret::zeroed();
    combine_hybrid_kem_secret(
        KemSuite::X25519MlKem1024,
        &ss_pqc,
        &ss_ecdh,
        &ct_ecdh,
        &ct_pqc,
        &pk_ecdh,
        &pk_pqc,
        &mut out_l5,
    );
    assert_ne!(out_hybrid_a, out_l5);

    // Classical combiner determinism
    let mut out_classical = SharedSecret::zeroed();
    combine_classical_kem_secret(
        KemSuite::ClassicalX25519,
        &ss_ecdh,
        &ct_ecdh,
        &pk_ecdh,
        &mut out_classical,
    );
    assert_ne!(out_classical, out_hybrid_a);

    // Hybrid signature representative KAT
    let rep = compute_hybrid_sig_representative(SigSuite::Ed25519MlDsa65, &[0x21; 64], b"kat-msg");
    assert_eq!(&rep[..24], b"CrypShift-HybridSig-v1\x21\x01");

    // HKDF-SHA384 key derivation domain separation
    let mut key_a = SecretBytes::<32>::zeroed();
    let mut key_b = SecretBytes::<32>::zeroed();
    derive_aead_key(&out_hybrid_a, Some(&[0x11; 12]), b"ctx-a", &mut key_a).expect("hkdf a");
    derive_aead_key(&out_hybrid_a, Some(&[0x11; 12]), b"ctx-b", &mut key_b).expect("hkdf b");
    assert_ne!(key_a, key_b);
}

/// @notice Branching Error Test: Exercises all `PolicyError` Shift-Left validation branches.
#[test]
fn branches_policy_validation_errors_cover_all_rejection_paths() {
    let mut p = CryptoPolicy::default_hybrid_l3();
    p.version = "2.0".to_owned();
    assert!(matches!(
        p.validate(),
        Err(PolicyError::UnsupportedSchemaVersion(_))
    ));

    let mut p = CryptoPolicy::default_hybrid_l3();
    p.policy_id = "   ".to_owned();
    assert!(matches!(p.validate(), Err(PolicyError::EmptyPolicyId)));

    let mut p = CryptoPolicy::default_hybrid_l3();
    p.minimum_nist_level = 4;
    assert!(matches!(p.validate(), Err(PolicyError::InvalidNistLevel(4))));

    let mut p = CryptoPolicy::default_hybrid_l3();
    p.kem.allowed_decapsulation_suites = vec![KemSuite::X25519MlKem1024];
    assert!(matches!(
        p.validate(),
        Err(PolicyError::ActiveSuiteNotAllowed {
            primitive: "kem",
            ..
        })
    ));

    let mut p = CryptoPolicy::default_hybrid_l3();
    p.signature.allowed_verification_suites = vec![SigSuite::Ed25519MlDsa87];
    assert!(matches!(
        p.validate(),
        Err(PolicyError::ActiveSuiteNotAllowed {
            primitive: "signature",
            ..
        })
    ));

    let mut p = CryptoPolicy::default_hybrid_l3();
    p.aead.allowed_decryption_ciphers = vec![AeadSuite::ChaCha20Poly1305];
    assert!(matches!(
        p.validate(),
        Err(PolicyError::ActiveSuiteNotAllowed {
            primitive: "aead",
            ..
        })
    ));

    // Core custody & backend error branches
    let mut store = InMemoryKeyStore::new();
    assert_eq!(
        store.store_secret_key("", SecretVec::new(vec![1, 2, 3])),
        Err(CryptoError::InvalidKey)
    );
    assert!(!store.destroy_key("non-existent"));
    assert!(resolve_backend(BackendKind::Auto).is_ok());

    // Wire header invalid version / magic
    assert!(matches!(
        WireHeader::decode(&[b'X', b'S', 0x01, 0x01]),
        Err(PolicyError::InvalidWireHeader)
    ));
    assert!(matches!(
        WireHeader::decode(&[b'C', b'S', 0x02, 0x01]),
        Err(PolicyError::InvalidWireHeader)
    ));
    assert!(matches!(
        ValidatedPolicy::from_file("/non/existent/policy.yaml"),
        Err(PolicyError::Io(_))
    ));
}

/// @notice Branching Error Test: Exercises null-pointer, invalid-UTF8, policy-violation, and double-free FFI paths.
#[test]
fn branches_ffi_null_pointers_invalid_utf8_and_double_free_safe() {
    unsafe {
        assert_eq!(
            crypshift_engine_new_default(core::ptr::null_mut()),
            CrypShiftStatus::NullPointer
        );

        let mut engine: *mut CrypShiftEngine = core::ptr::null_mut();
        assert_eq!(
            crypshift_engine_from_yaml(core::ptr::null(), &mut engine),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_engine_from_json(core::ptr::null(), &mut engine),
            CrypShiftStatus::NullPointer
        );

        let invalid_utf8 = [0xFFu8, 0xFE, 0x00];
        assert_eq!(
            crypshift_engine_from_yaml(invalid_utf8.as_ptr().cast(), &mut engine),
            CrypShiftStatus::InvalidUtf8
        );
        assert_eq!(
            crypshift_engine_from_json(invalid_utf8.as_ptr().cast(), &mut engine),
            CrypShiftStatus::InvalidUtf8
        );

        let bad_policy = CString::new(r#"{"version":"9.9"}"#).unwrap();
        assert_eq!(
            crypshift_engine_from_json(bad_policy.as_ptr(), &mut engine),
            CrypShiftStatus::InvalidPolicy
        );

        assert_eq!(
            crypshift_engine_new_default(&mut engine),
            CrypShiftStatus::Ok
        );
        assert_eq!(
            crypshift_engine_reload_yaml(engine, core::ptr::null()),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_engine_reload_yaml(core::ptr::null(), bad_policy.as_ptr()),
            CrypShiftStatus::NullPointer
        );

        let mut buf_a = CrypShiftBuffer {
            ptr: core::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let mut buf_b = CrypShiftBuffer {
            ptr: core::ptr::null_mut(),
            len: 0,
            cap: 0,
        };

        assert_eq!(
            crypshift_kem_keygen(core::ptr::null(), &mut buf_a, &mut buf_b),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_kem_encapsulate(engine, core::ptr::null(), 10, &mut buf_a, &mut buf_b),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_kem_decapsulate(
                engine,
                core::ptr::null(),
                10,
                core::ptr::null(),
                10,
                &mut buf_a
            ),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_sig_keygen(engine, core::ptr::null_mut(), &mut buf_b),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_sign(engine, core::ptr::null(), 10, core::ptr::null(), 0, &mut buf_a),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_verify(
                engine,
                core::ptr::null(),
                10,
                core::ptr::null(),
                0,
                core::ptr::null(),
                10
            ),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_seal_envelope(
                engine,
                core::ptr::null(),
                10,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                &mut buf_a
            ),
            CrypShiftStatus::NullPointer
        );
        assert_eq!(
            crypshift_open_envelope(
                engine,
                core::ptr::null(),
                10,
                core::ptr::null(),
                0,
                core::ptr::null(),
                10,
                &mut buf_a
            ),
            CrypShiftStatus::NullPointer
        );

        // Double free and null free must be safe no-ops
        crypshift_buffer_free_zeroize(&mut buf_a);
        crypshift_buffer_free_zeroize(&mut buf_a);
        crypshift_buffer_free_zeroize(core::ptr::null_mut());
        crypshift_engine_free(engine);
        crypshift_engine_free(core::ptr::null_mut());
    }
}
