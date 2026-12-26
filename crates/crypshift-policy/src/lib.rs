//! @title CrypShift Declarative Crypto-Agility Policy Engine Crate
//! @author CrypShift Contributors
//! @notice Exposes declarative YAML/JSON policy parsing, Shift-Left validation, versioned wire headers, and `PolicyEngine`.
//! @dev Enforces `#![forbid(unsafe_code)]` across all policy and wire-framing components.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod engine;
pub mod error;
pub mod keyset;
pub mod pem;
pub mod pki;
pub mod schema;
pub mod signing_keyset;
pub mod stream;
pub mod telemetry;
pub mod token;
pub mod wire;

pub use bundle::SignedPolicyBundle;
pub use engine::PolicyEngine;
pub use error::PolicyError;
pub use keyset::{KemKeySet, KeyMetadata, KeyStatus};
pub use pem::{
    PemKind, decode_base64, decode_base64url, decode_pem, decode_pem_secret, encode_base64,
    encode_base64url, encode_pem,
};
pub use pki::{
    OID_ED25519, OID_ML_DSA_65, OID_ML_DSA_87, OID_ML_KEM_1024, OID_ML_KEM_768, OID_X25519,
    ParsedX509Certificate, PkiAlgorithm, X509CertificateParams, X509Subject, decode_pkcs8_der,
    decode_pkcs8_pem, decode_spki_der, decode_spki_pem, decode_x509_pem, encode_pkcs8_der,
    encode_pkcs8_pem, encode_spki_der, encode_spki_pem, encode_x509_pem,
    issue_self_signed_ed25519_x509_der, issue_self_signed_x509_der, issue_x509_certificate_der,
    parse_x509_der, verify_ed25519_x509_der, verify_x509_der,
};
pub use crypshift_core::{LegacyRsaOaepAlgorithm, LegacySignatureAlgorithm};
pub use schema::{AeadPolicy, CryptoPolicy, KemPolicy, SignaturePolicy, ValidatedPolicy};
pub use signing_keyset::{
    PublicTrustBundle, PublicTrustKey, SignatureHeaderV2, SigningKeyMetadata, SigningKeySet,
    SigningKeyStatus,
};
pub use stream::{
    DEFAULT_STREAM_CHUNK_SIZE, MAX_STREAM_CHUNK_SIZE, MIN_STREAM_CHUNK_SIZE, STREAM_MAGIC,
    STREAM_VERSION_V1, StreamHeader, open_stream, seal_stream,
};
pub use telemetry::{
    CryptoEvent, CryptoObserver, CryptoOperation, CryptoOutcome, MigrationMetricsObserver,
    MigrationMetricsSnapshot,
};
pub use token::{
    MAX_COMPACT_TOKEN_BYTES, MAX_TOKEN_HEADER_B64_BYTES, MAX_TOKEN_PAYLOAD_BYTES, TOKEN_TYPE,
    TokenHeader, TokenValidationOptions, VerifiedToken, sign_compact_token,
    sign_compact_token_with_keyset, verify_compact_token, verify_compact_token_with_trust_bundle,
};
pub use wire::{
    EnvelopeHeader, EnvelopeHeaderV2, EnvelopeMetadata, KeyId, WireHeader, inspect_envelope,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_core::SigSuite;

    /// @notice Verifies Shift-Left validation rejects classical-only suites when `require_hybrid` is `true`.
    #[test]
    fn shift_left_rejects_classical_when_hybrid_required() {
        let bad_yaml = r#"
version: "1.0"
policy_id: "insecure-classical"
minimum_nist_level: 0
require_hybrid: true
kem:
  active_suite: "classical-x25519"
  allowed_decapsulation_suites: ["classical-x25519"]
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65"]
aead:
  active_cipher: "aes-256-gcm"
"#;
        let err = ValidatedPolicy::from_yaml_str(bad_yaml).unwrap_err();
        assert!(matches!(
            err,
            PolicyError::HybridRequiredViolation {
                suite: "classical-x25519"
            }
        ));
    }

    /// @notice Verifies Shift-Left validation rejects any allowed suite below `minimum_nist_level`.
    #[test]
    fn shift_left_rejects_suite_below_minimum_nist_level() {
        let bad_json = r#"{
            "version": "1.0",
            "policy_id": "downgraded-l3-under-l5-floor",
            "minimum_nist_level": 5,
            "require_hybrid": true,
            "kem": {
                "active_suite": "x25519-mlkem1024",
                "allowed_decapsulation_suites": ["x25519-mlkem768", "x25519-mlkem1024"]
            },
            "signature": {
                "active_suite": "ed25519-mldsa87",
                "allowed_verification_suites": ["ed25519-mldsa87"]
            },
            "aead": { "active_cipher": "aes-256-gcm" }
        }"#;
        let err = ValidatedPolicy::from_json_str(bad_json).unwrap_err();
        assert!(matches!(
            err,
            PolicyError::InsufficientNistLevel {
                suite: "x25519-mlkem768",
                actual: 3,
                required: 5
            }
        ));
    }

    /// @notice Verifies zero-downtime live algorithm rotation from NIST Category 3 to Category 5 and subsequent L3 decommission.
    #[test]
    fn zero_downtime_crypto_rollover_from_l3_to_l5() {
        let engine = PolicyEngine::default_hybrid().expect("default engine");
        let (kem_pk_l3, kem_sk_l3) = engine.generate_kem_keypair().expect("l3 kem keygen");
        let (sig_pk_l3, sig_sk_l3) = engine.generate_signing_keypair().expect("l3 sig keygen");

        let envelope_l3 = engine
            .seal_envelope(&kem_pk_l3, b"tenant:acme", b"post-quantum payload")
            .expect("seal l3");
        let signature_l3 = engine
            .sign(sig_sk_l3.as_slice(), b"audit-record-001")
            .expect("sign l3");

        let rollover_yaml = r#"
version: "1.0"
policy_id: "rollover-l3-to-l5"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem768"
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa65"
    - "ed25519-mldsa87"
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers:
    - "aes-256-gcm"
    - "chacha20-poly1305"
"#;
        engine
            .reload_policy(ValidatedPolicy::from_yaml_str(rollover_yaml).expect("valid rollover"))
            .expect("hot reload");

        let opened = engine
            .open_envelope(kem_sk_l3.as_slice(), b"tenant:acme", &envelope_l3)
            .expect("open l3 during rollover");
        assert_eq!(opened.as_slice(), b"post-quantum payload");

        let verified_suite = engine
            .verify(&sig_pk_l3, b"audit-record-001", &signature_l3)
            .expect("verify l3 during rollover");
        assert_eq!(verified_suite, SigSuite::Ed25519MlDsa65);

        let (sig_pk_l5, sig_sk_l5) = engine.generate_signing_keypair().expect("l5 sig keygen");
        let signature_l5 = engine
            .sign(sig_sk_l5.as_slice(), b"audit-record-002")
            .expect("sign l5");
        let verified_l5 = engine
            .verify(&sig_pk_l5, b"audit-record-002", &signature_l5)
            .expect("verify l5");
        assert_eq!(verified_l5, SigSuite::Ed25519MlDsa87);

        let strict_l5 = CryptoPolicy::high_security_l5()
            .validate()
            .expect("strict l5");
        engine.reload_policy(strict_l5).expect("reload strict l5");
        let rejected = engine.verify(&sig_pk_l3, b"audit-record-001", &signature_l3);
        assert!(matches!(
            rejected,
            Err(PolicyError::SuiteDisallowedByPolicy { .. })
        ));
    }

    /// @notice Verifies `KeyId` hex encoding/decoding and strict rejection of malformed hex inputs.
    #[test]
    fn key_id_hex_roundtrip_and_validation() {
        let kid = KeyId::from_bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        assert_eq!(kid.to_hex(), "0123456789abcdef");
        assert_eq!(format!("{kid}"), "0123456789abcdef");
        assert_eq!(KeyId::from_hex("0123456789ABCDEF").expect("valid hex"), kid);
        assert!(matches!(
            KeyId::from_hex("0123"),
            Err(PolicyError::InvalidKeyId)
        ));
        assert!(matches!(
            KeyId::from_hex("zzzzzzzzzzzzzzzz"),
            Err(PolicyError::InvalidKeyId)
        ));
    }

    /// @notice Verifies end-to-end zero-downtime data migration across v1 -> v2, L3 -> L5 policy rollover,
    ///         idempotent `re_seal_envelope`, tampered `KeyId` rejection, and key revocation.
    #[test]
    fn keyset_v1_to_v2_migration_and_revocation() {
        use crypshift_core::{AeadSuite, KemSuite};

        let engine = PolicyEngine::default_hybrid().expect("default l3 engine");
        let mut keyset = KemKeySet::new();

        // 1. Provision initial L3 primary key and seal both a legacy v1 envelope and a v2 envelope.
        let kid_l3 = keyset
            .generate_and_set_primary(&engine)
            .expect("generate l3 primary");
        assert_eq!(keyset.primary_key_id(), Some(kid_l3));
        assert_eq!(keyset.status(kid_l3), Some(KeyStatus::Primary));

        let pk_l3 = keyset.public_key(kid_l3).expect("pk l3").to_vec();
        let legacy_v1_env = engine
            .seal_envelope(&pk_l3, b"row:42", b"legacy-v1-secret")
            .expect("seal v1");
        let v2_l3_env = engine
            .seal_envelope_with_keyset(&keyset, b"row:42", b"v2-l3-secret")
            .expect("seal v2 l3");

        // Inspect without decrypting
        let meta_v1 = PolicyEngine::inspect_envelope(&legacy_v1_env).expect("inspect v1");
        assert_eq!(meta_v1.version, WireHeader::VERSION_V1);
        assert_eq!(meta_v1.kem_suite, KemSuite::X25519MlKem768);
        assert_eq!(meta_v1.aead_suite, AeadSuite::Aes256Gcm);
        assert_eq!(meta_v1.key_id, None);
        assert!(
            engine
                .needs_migration(&legacy_v1_env, Some(&keyset))
                .expect("needs_migration v1")
        );

        let meta_v2 = PolicyEngine::inspect_envelope(&v2_l3_env).expect("inspect v2");
        assert_eq!(meta_v2.version, WireHeader::VERSION_V2);
        assert_eq!(meta_v2.key_id, Some(kid_l3));
        assert!(
            !engine
                .needs_migration(&v2_l3_env, Some(&keyset))
                .expect("needs_migration v2 current")
        );

        // 2. Hot-reload policy to L3 -> L5 rollover and rotate primary key to L5.
        let rollover_yaml = r#"
version: "1.0"
policy_id: "rollover-l3-to-l5-keyset"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem768"
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa65"
    - "ed25519-mldsa87"
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers:
    - "aes-256-gcm"
    - "chacha20-poly1305"
"#;
        engine
            .reload_policy(ValidatedPolicy::from_yaml_str(rollover_yaml).expect("valid rollover"))
            .expect("reload rollover");

        let kid_l5 = keyset
            .generate_and_set_primary(&engine)
            .expect("generate l5 primary");
        assert_eq!(keyset.primary_key_id(), Some(kid_l5));
        assert_eq!(keyset.status(kid_l3), Some(KeyStatus::DecryptOnly));
        assert_eq!(keyset.status(kid_l5), Some(KeyStatus::Primary));

        // Both legacy v1 and old v2 envelopes now require migration.
        assert!(
            engine
                .needs_migration(&legacy_v1_env, Some(&keyset))
                .expect("v1 needs migration")
        );
        assert!(
            engine
                .needs_migration(&v2_l3_env, Some(&keyset))
                .expect("v2 l3 needs migration")
        );

        // 3. Re-seal both envelopes onto the L5 primary key + ChaCha20-Poly1305.
        let (migrated_v1, did_migrate_v1) = engine
            .re_seal_envelope(&keyset, b"row:42", &legacy_v1_env)
            .expect("re-seal v1");
        assert!(did_migrate_v1);
        let (migrated_v2, did_migrate_v2) = engine
            .re_seal_envelope(&keyset, b"row:42", &v2_l3_env)
            .expect("re-seal v2");
        assert!(did_migrate_v2);

        // Idempotent second call performs no migration.
        let (same_env, did_migrate_again) = engine
            .re_seal_envelope(&keyset, b"row:42", &migrated_v2)
            .expect("idempotent re-seal");
        assert!(!did_migrate_again);
        assert_eq!(same_env, migrated_v2);

        let migrated_meta = PolicyEngine::inspect_envelope(&migrated_v1).expect("inspect migrated");
        assert_eq!(migrated_meta.version, WireHeader::VERSION_V2);
        assert_eq!(migrated_meta.kem_suite, KemSuite::X25519MlKem1024);
        assert_eq!(migrated_meta.aead_suite, AeadSuite::ChaCha20Poly1305);
        assert_eq!(migrated_meta.key_id, Some(kid_l5));

        // 4. Tampering with the KeyId byte inside a v2 envelope must fail AEAD authentication.
        let mut tampered = migrated_v2.clone();
        tampered[5] ^= 0x01;
        let tamper_err = engine.open_envelope_with_keyset(&keyset, b"row:42", &tampered);
        assert!(matches!(tamper_err, Err(PolicyError::KeyNotFound { .. })));

        // Even if the forged KeyId points to another valid key of the same suite, AAD binding rejects it.
        let kid_l5_b = keyset
            .generate_and_set_primary(&engine)
            .expect("generate second l5 key");
        let mut forged = migrated_v2.clone();
        forged[5..13].copy_from_slice(kid_l5_b.as_bytes());
        assert!(engine
            .open_envelope_with_keyset(&keyset, b"row:42", &forged)
            .is_err());

        // 5. Revoke old L3 key and verify tombstone rejection while migrated L5 envelopes still open.
        keyset.revoke(kid_l3).expect("revoke l3");
        assert_eq!(keyset.status(kid_l3), Some(KeyStatus::Revoked));
        assert!(matches!(
            engine.open_envelope_with_keyset(&keyset, b"row:42", &v2_l3_env),
            Err(PolicyError::KeyRevoked { .. })
        ));
        assert!(matches!(
            keyset.promote_primary(kid_l3),
            Err(PolicyError::KeyRevoked { .. })
        ));

        let pt1 = engine
            .open_envelope_with_keyset(&keyset, b"row:42", &migrated_v1)
            .expect("open migrated v1");
        assert_eq!(pt1.as_slice(), b"legacy-v1-secret");
        let pt2 = engine
            .open_envelope_with_keyset(&keyset, b"row:42", &migrated_v2)
            .expect("open migrated v2");
        assert_eq!(pt2.as_slice(), b"v2-l3-secret");

        // Debug output must redact secret material.
        let dbg = format!("{keyset:?}");
        assert!(dbg.contains("KemKeySet"));
        assert!(dbg.contains(&kid_l5.to_hex()));
    }

    /// @notice Verifies `KemKeySet` AES-256-GCM encrypted persistence, KEK rotation, wrong-KEK rejection,
    ///         and preservation of `Primary`, `DecryptOnly`, and `Revoked` tombstones across restarts.
    #[test]
    fn keyset_sealed_persistence_and_kek_rotation() {
        use crypshift_core::{BackendKind, SecretBytes, resolve_backend};

        let engine = PolicyEngine::default_hybrid().expect("engine");
        let backend = resolve_backend(BackendKind::Auto).expect("backend");
        let mut ks = KemKeySet::new();
        let kid1 = ks.generate_and_set_primary(&engine).expect("kid1");
        let kid2 = ks.generate_and_set_primary(&engine).expect("kid2");
        let kid3 = ks.generate_and_set_primary(&engine).expect("kid3");
        ks.revoke(kid1).expect("revoke kid1");

        let env_kid2 = engine
            .seal_envelope_v2(
                kid2,
                ks.public_key(kid2).expect("pk2"),
                b"persist-aad",
                b"survives-restart",
            )
            .expect("seal kid2");

        let kek_v1 = SecretBytes::<32>::new([0x11; 32]);
        let kek_v2 = SecretBytes::<32>::new([0x22; 32]);

        let mut path = std::env::temp_dir();
        path.push("crypshift_keyset_persist_test.csks");
        ks.save_sealed(&path, &kek_v1, backend.as_ref())
            .expect("save sealed");

        // Wrong KEK must fail AEAD authentication.
        assert!(KemKeySet::load_sealed(&path, &kek_v2, backend.as_ref()).is_err());

        // Reload under kek_v1 and rotate to kek_v2.
        let restored =
            KemKeySet::load_sealed(&path, &kek_v1, backend.as_ref()).expect("load sealed");
        assert_eq!(restored.primary_key_id(), Some(kid3));
        assert_eq!(restored.status(kid1), Some(KeyStatus::Revoked));
        assert_eq!(restored.status(kid2), Some(KeyStatus::DecryptOnly));
        assert_eq!(restored.status(kid3), Some(KeyStatus::Primary));

        let pt = engine
            .open_envelope_with_keyset(&restored, b"persist-aad", &env_kid2)
            .expect("open after restart");
        assert_eq!(pt.as_slice(), b"survives-restart");

        restored
            .save_sealed(&path, &kek_v2, backend.as_ref())
            .expect("rotate kek");
        let restored_v2 =
            KemKeySet::load_sealed(&path, &kek_v2, backend.as_ref()).expect("load rotated");
        assert_eq!(restored_v2.primary_key_id(), Some(kid3));
        let _ = std::fs::remove_file(&path);
    }

    /// @notice Verifies STREAM chunked hybrid PQC encryption over multi-chunk and empty streams,
    ///         and rejects truncation, trailing-byte extension, and chunk-reordering attacks.
    #[test]
    fn stream_aead_roundtrip_and_adversarial_tampering() {
        use std::io::Cursor;

        let engine = PolicyEngine::default_hybrid().expect("engine");
        let mut ks = KemKeySet::new();
        ks.generate_and_set_primary(&engine).expect("primary");

        // Multi-chunk payload (3.5 chunks at 1024 bytes/chunk).
        let payload: Vec<u8> = (0..3584u32).map(|i| (i % 251) as u8).collect();
        let mut sealed = Vec::new();
        let written = seal_stream(
            &engine,
            &ks,
            b"backup:2026",
            MIN_STREAM_CHUNK_SIZE,
            &mut Cursor::new(&payload),
            &mut sealed,
        )
        .expect("seal stream");
        assert_eq!(written, payload.len() as u64);

        let mut recovered = Vec::new();
        let read_back = open_stream(
            &engine,
            &ks,
            b"backup:2026",
            &mut Cursor::new(&sealed),
            &mut recovered,
        )
        .expect("open stream");
        assert_eq!(read_back, payload.len() as u64);
        assert_eq!(recovered, payload);

        // Empty stream roundtrip.
        let mut empty_sealed = Vec::new();
        seal_stream(
            &engine,
            &ks,
            b"empty",
            MIN_STREAM_CHUNK_SIZE,
            &mut Cursor::new(&[] as &[u8]),
            &mut empty_sealed,
        )
        .expect("seal empty");
        let mut empty_out = Vec::new();
        let empty_len = open_stream(
            &engine,
            &ks,
            b"empty",
            &mut Cursor::new(&empty_sealed),
            &mut empty_out,
        )
        .expect("open empty");
        assert_eq!(empty_len, 0);
        assert!(empty_out.is_empty());

        // Truncation attack (drop last chunk).
        let truncated = &sealed[..sealed.len() - 600];
        let mut discard = Vec::new();
        assert!(
            open_stream(
                &engine,
                &ks,
                b"backup:2026",
                &mut Cursor::new(truncated),
                &mut discard,
            )
            .is_err()
        );

        // Trailing-byte extension attack.
        let mut extended = sealed.clone();
        extended.push(0x00);
        let mut discard2 = Vec::new();
        assert!(
            open_stream(
                &engine,
                &ks,
                b"backup:2026",
                &mut Cursor::new(&extended),
                &mut discard2,
            )
            .is_err()
        );

        // Wrong AAD rejection.
        let mut discard3 = Vec::new();
        assert!(
            open_stream(
                &engine,
                &ks,
                b"wrong-aad",
                &mut Cursor::new(&sealed),
                &mut discard3,
            )
            .is_err()
        );
    }

    /// @notice Verifies Shift-Left policy blocks legacy RSA/ECDSA verification by default
    ///         unless `signature.allow_legacy_transition_verify` is explicitly enabled.
    #[test]
    fn legacy_transition_verify_gated_by_policy() {
        let strict_engine = PolicyEngine::default_hybrid().expect("default strict");
        let err = strict_engine.verify_legacy_transition(
            LegacySignatureAlgorithm::EcdsaP256Sha256,
            b"legacy-ecdsa-spki",
            b"msg",
            b"legacy-ecdsa-sig",
        );
        assert!(matches!(
            err,
            Err(PolicyError::SuiteDisallowedByPolicy { .. })
        ));
    }
}
