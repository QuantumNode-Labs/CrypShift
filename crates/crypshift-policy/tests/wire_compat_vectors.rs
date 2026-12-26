//! @title Frozen Wire Format Compatibility Vectors, SigningKeySet, and Migration Telemetry Tests
//! @author CrypShift Contributors
//! @notice Freezes canonical byte layouts for CrypShift v1/v2 wire headers so future releases
//!         never silently break backward compatibility, and validates `SigningKeySet`, `PublicTrustBundle`,
//!         and `MigrationMetricsObserver` end-to-end.

use crypshift_core::{AeadSuite, BackendKind, KemSuite, SecretBytes, SigSuite, resolve_backend};
use crypshift_policy::{
    EnvelopeHeader, EnvelopeHeaderV2, KemKeySet, KeyId, MigrationMetricsObserver, PolicyEngine,
    PolicyError, PublicTrustBundle, SignatureHeaderV2, SigningKeySet, SigningKeyStatus,
    StreamHeader, WireHeader, inspect_envelope,
};
use std::sync::Arc;

/// @notice Frozen byte-level compatibility vectors for v1 `WireHeader`, v1 `EnvelopeHeader`,
///         v2 `EnvelopeHeaderV2`, `StreamHeader`, and `SignatureHeaderV2`.
#[test]
fn frozen_wire_format_compatibility_vectors() {
    // 1. Frozen WireHeader v1 (X25519-MLKEM768 = 0x01)
    let wh_bytes: [u8; 4] = [0x43, 0x53, 0x01, 0x01];
    assert_eq!(
        WireHeader::for_kem(KemSuite::X25519MlKem768).encode(),
        wh_bytes
    );
    let (wh, rest) = WireHeader::decode(&wh_bytes).expect("decode frozen WireHeader v1");
    assert_eq!(wh.version, 0x01);
    assert_eq!(wh.suite_id, 0x01);
    assert!(rest.is_empty());

    // 2. Frozen EnvelopeHeader v1 (17 bytes)
    let env_v1_bytes: [u8; 17] = [
        0x43, 0x53, 0x01, 0x01, 0x41, // "CS", v1, X25519-MLKEM768, AES-256-GCM
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, // nonce
    ];
    let (hdr1, _) = EnvelopeHeader::decode(&env_v1_bytes).expect("decode frozen EnvelopeHeader v1");
    assert_eq!(hdr1.kem_suite, KemSuite::X25519MlKem768);
    assert_eq!(hdr1.aead_suite, AeadSuite::Aes256Gcm);
    assert_eq!(hdr1.encode(), env_v1_bytes);
    let meta1 = inspect_envelope(&env_v1_bytes).expect("inspect frozen v1");
    assert_eq!(meta1.version, 1);
    assert_eq!(meta1.key_id, None);

    // 3. Frozen EnvelopeHeaderV2 (25 bytes with KeyId)
    let env_v2_bytes: [u8; 25] = [
        0x43, 0x53, 0x02, 0x02, 0x42, // "CS", v2, X25519-MLKEM1024, ChaCha20-Poly1305
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, // KeyId
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, // nonce
    ];
    let (hdr2, _) =
        EnvelopeHeaderV2::decode(&env_v2_bytes).expect("decode frozen EnvelopeHeaderV2");
    assert_eq!(hdr2.kem_suite, KemSuite::X25519MlKem1024);
    assert_eq!(hdr2.aead_suite, AeadSuite::ChaCha20Poly1305);
    assert_eq!(hdr2.key_id.to_hex(), "deadbeefcafebabe");
    assert_eq!(hdr2.encode(), env_v2_bytes);
    let meta2 = inspect_envelope(&env_v2_bytes).expect("inspect frozen v2");
    assert_eq!(meta2.version, 2);
    assert_eq!(meta2.key_id, Some(hdr2.key_id));

    // 4. Frozen StreamHeader (32 bytes)
    let stream_bytes: [u8; 32] = [
        0x43, 0x53, 0x53, 0x54, 0x01, 0x01, 0x41, 0x00, // "CSST", v1, L3, AES-256-GCM, reserved
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, // KeyId
        0x00, 0x01, 0x00, 0x00, // chunk_size = 65536
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // salt
    ];
    let sh = StreamHeader::decode(&stream_bytes).expect("decode frozen StreamHeader");
    assert_eq!(sh.chunk_size, 65_536);
    assert_eq!(sh.key_id.to_hex(), "0123456789abcdef");
    assert_eq!(sh.encode(), stream_bytes);

    // 5. Frozen SignatureHeaderV2 (12 bytes)
    let sig_v2_bytes: [u8; 12] = [
        0x43, 0x53, 0x02, 0x21, // "CS", v2, Ed25519-MLDSA65
        0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x01, // KeyId
    ];
    let (sigh, _) =
        SignatureHeaderV2::decode(&sig_v2_bytes).expect("decode frozen SignatureHeaderV2");
    assert_eq!(sigh.sig_suite, SigSuite::Ed25519MlDsa65);
    assert_eq!(sigh.key_id, KeyId::from_hex("feedface00000001").expect("hex"));
    assert_eq!(sigh.encode(), sig_v2_bytes);
}

/// @notice Verifies `SigningKeySet` rotation, `PublicTrustBundle` JSON distribution, sealed persistence,
///         revocation enforcement, and `MigrationMetricsObserver` telemetry counters.
#[test]
fn signing_keyset_trust_bundle_and_migration_telemetry() {
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let observer = Arc::new(MigrationMetricsObserver::new());
    engine
        .set_observer(Some(observer.clone()))
        .expect("attach observer");

    let mut sks = SigningKeySet::new();
    let kid1 = sks.generate_and_set_primary(&engine).expect("kid1");
    let sig1 = engine
        .sign_with_keyset(&sks, b"webhook-event-1")
        .expect("sign1");

    // Rotate to kid2; kid1 becomes VerifyOnly.
    let kid2 = sks.generate_and_set_primary(&engine).expect("kid2");
    assert_eq!(sks.status(kid1), Some(SigningKeyStatus::VerifyOnly));
    assert_eq!(sks.status(kid2), Some(SigningKeyStatus::Primary));
    let sig2 = engine
        .sign_with_keyset(&sks, b"webhook-event-2")
        .expect("sign2");

    // Export public-only trust bundle as JSON and verify on a separate verifier service.
    let json = sks
        .export_public_trust_bundle()
        .to_json_string()
        .expect("bundle json");
    let bundle = PublicTrustBundle::from_json_str(&json).expect("parse bundle");
    let (s1, k1) = engine
        .verify_with_trust_bundle(&bundle, b"webhook-event-1", &sig1)
        .expect("verify sig1");
    assert_eq!(s1, SigSuite::Ed25519MlDsa65);
    assert_eq!(k1, kid1);

    let (s2, k2) = engine
        .verify_with_trust_bundle(&bundle, b"webhook-event-2", &sig2)
        .expect("verify sig2");
    assert_eq!(s2, SigSuite::Ed25519MlDsa65);
    assert_eq!(k2, kid2);

    // Revoke kid1 -> exported bundle rejects sig1 with KeyRevoked while sig2 still verifies.
    sks.revoke(kid1).expect("revoke kid1");
    let revoked_bundle = sks.export_public_trust_bundle();
    assert!(matches!(
        engine.verify_with_trust_bundle(&revoked_bundle, b"webhook-event-1", &sig1),
        Err(PolicyError::KeyRevoked { .. })
    ));
    engine
        .verify_with_trust_bundle(&revoked_bundle, b"webhook-event-2", &sig2)
        .expect("sig2 still valid");

    // Sealed persistence roundtrip for SigningKeySet.
    let backend = resolve_backend(BackendKind::Auto).expect("backend");
    let kek = SecretBytes::<32>::new([0x77; 32]);
    let sealed = sks
        .to_sealed_bytes(&kek, backend.as_ref())
        .expect("seal signing keyset");
    let restored = SigningKeySet::from_sealed_bytes(&sealed, &kek, backend.as_ref())
        .expect("restore signing keyset");
    assert_eq!(restored.primary_key_id(), Some(kid2));
    assert_eq!(restored.status(kid1), Some(SigningKeyStatus::Revoked));

    // Also exercise re_seal_envelope telemetry via KemKeySet.
    let mut kks = KemKeySet::new();
    let k_id1 = kks.generate_and_set_primary(&engine).expect("k_id1");
    let env1 = engine
        .seal_envelope_with_keyset(&kks, b"aad", b"data")
        .expect("seal env1");
    let _k_id2 = kks.generate_and_set_primary(&engine).expect("k_id2");
    let (_, did_migrate) = engine
        .re_seal_envelope(&kks, b"aad", &env1)
        .expect("re-seal");
    assert!(did_migrate);
    assert_eq!(kks.status(k_id1), Some(crypshift_policy::KeyStatus::DecryptOnly));

    let snap = observer.snapshot();
    assert!(snap.total_ops >= 6);
    assert_eq!(snap.migrated_ops, 1);
    assert_eq!(snap.rejected_ops, 1);
    assert_eq!(snap.legacy_ops, 0);
    assert_eq!(snap.pqc_readiness_percent, 100.0);
}

/// @notice Verifies Shift-Left policy gating and end-to-end unwrap-and-reseal migration from
///         a legacy RSA-2048-OAEP-SHA256 ciphertext directly into a Version 2 Hybrid PQC envelope.
#[test]
fn legacy_rsa_oaep_sha256_unwrap_to_pqc_envelope_migration() {
    use aws_lc_rs::{
        encoding::{AsDer, Pkcs8V1Der},
        rsa::{KeySize, OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PrivateDecryptingKey},
    };
    use crypshift_policy::{LegacyRsaOaepAlgorithm, ValidatedPolicy};

    // Simulate an existing enterprise RSA-2048 encrypted database column.
    let rsa_sk = PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("rsa2048 keygen");
    let rsa_pkcs8_der = AsDer::<Pkcs8V1Der>::as_der(&rsa_sk).expect("pkcs8 der");
    let rsa_oaep_pk = OaepPublicEncryptingKey::new(rsa_sk.public_key()).expect("oaep pk");
    let mut legacy_ct_buf = vec![0u8; rsa_oaep_pk.ciphertext_size()];
    let legacy_ct = rsa_oaep_pk
        .encrypt(
            &OAEP_SHA256_MGF1SHA256,
            b"legacy-rsa-ssn-998877",
            &mut legacy_ct_buf,
            None,
        )
        .expect("rsa oaep encrypt");

    let engine = PolicyEngine::default_hybrid().expect("default strict engine");
    let observer = Arc::new(MigrationMetricsObserver::new());
    engine
        .set_observer(Some(observer.clone()))
        .expect("observer");
    let mut keyset = KemKeySet::new();
    let pqc_kid = keyset.generate_and_set_primary(&engine).expect("pqc key");

    // 1. Default strict policy (`allow_legacy_rsa_oaep_unwrap = false`) MUST reject unwrap.
    let denied = engine.re_seal_from_legacy_rsa_oaep(
        LegacyRsaOaepAlgorithm::RsaOaepSha256,
        rsa_pkcs8_der.as_ref(),
        None,
        legacy_ct,
        &keyset,
        b"table:users|col:ssn|id:1",
    );
    assert!(matches!(
        denied,
        Err(PolicyError::SuiteDisallowedByPolicy { .. })
    ));

    // 2. Enable explicit migration window in YAML policy and migrate directly into PQC v2 envelope.
    let migration_yaml = r#"
version: "1.0"
policy_id: "rsa-to-pqc-migration-window"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem768"
  allowed_decapsulation_suites: ["x25519-mlkem768"]
  allow_legacy_rsa_oaep_unwrap: true
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65"]
aead:
  active_cipher: "aes-256-gcm"
"#;
    engine
        .reload_policy(ValidatedPolicy::from_yaml_str(migration_yaml).expect("valid yaml"))
        .expect("reload migration policy");

    let pqc_env = engine
        .re_seal_from_legacy_rsa_oaep(
            LegacyRsaOaepAlgorithm::RsaOaepSha256,
            rsa_pkcs8_der.as_ref(),
            None,
            legacy_ct,
            &keyset,
            b"table:users|col:ssn|id:1",
        )
        .expect("migrate rsa-oaep -> pqc");

    let meta = PolicyEngine::inspect_envelope(&pqc_env).expect("inspect migrated pqc");
    assert_eq!(meta.version, WireHeader::VERSION_V2);
    assert_eq!(meta.kem_suite, KemSuite::X25519MlKem768);
    assert_eq!(meta.key_id, Some(pqc_kid));

    let recovered = engine
        .open_envelope_with_keyset(&keyset, b"table:users|col:ssn|id:1", &pqc_env)
        .expect("open migrated pqc");
    assert_eq!(recovered.as_slice(), b"legacy-rsa-ssn-998877");

    let snap = observer.snapshot();
    assert_eq!(snap.migrated_ops, 1);
    assert_eq!(snap.rejected_ops, 1);
}

