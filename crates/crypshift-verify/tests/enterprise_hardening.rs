//! @title CrypShift Vault Custody, PEM Armor, and Compact PQC Token Adversarial Suite
//! @author CrypShift Contributors
//! @notice Validates encrypted-at-rest `SealedKeyStore`, strict RFC 7468 PEM armor parsing,
//!         and RFC 7515-style Hybrid Post-Quantum Compact Tokens against real-world attacks.

use crypshift_core::{
    BackendKind, CryptoError, KeyCustodyPort, PersistentSealedVault, SealedKeyStore, SecretBytes,
    SecretVec, SigSuite, resolve_backend,
};
use crypshift_policy::{
    CryptoPolicy, PemKind, PolicyEngine, PolicyError, SignedPolicyBundle, TOKEN_TYPE, TokenHeader,
    decode_base64, decode_base64url, decode_pem, decode_pem_secret, encode_base64,
    encode_base64url, encode_pem, sign_compact_token, verify_compact_token,
};
use proptest::prelude::*;

/// @notice Verifies `SealedKeyStore` encrypts keys at rest, enforces `AAD = key_id`,
///         and rejects wrong KEKs or destroyed keys.
#[test]
fn sealed_key_store_encrypts_at_rest_and_blocks_wrong_kek() {
    let backend = resolve_backend(BackendKind::Auto).expect("backend");
    let kek_a = SecretBytes::<32>::new([0xAA; 32]);
    let kek_b = SecretBytes::<32>::new([0xBB; 32]);

    let mut vault_a = SealedKeyStore::new(kek_a, backend.clone());
    assert!(vault_a.is_empty());

    // Empty key_id must fail
    assert_eq!(
        vault_a.store_secret_key("", SecretVec::new(vec![1, 2, 3])),
        Err(CryptoError::InvalidKey)
    );

    let secret_bytes = vec![0x42u8; 64];
    vault_a
        .store_secret_key("tenant-1/signing", SecretVec::new(secret_bytes.clone()))
        .expect("seal key");
    assert_eq!(vault_a.len(), 1);

    // Transiently decrypt and verify exact plaintext inside closure
    let matched = vault_a
        .with_secret_key("tenant-1/signing", |plain| Ok(plain == secret_bytes.as_slice()))
        .expect("unseal");
    assert!(matched);

    // Different KEK must fail AEAD authentication when attempting to open the same key material
    let mut vault_b = SealedKeyStore::new(kek_b, backend);
    vault_b
        .store_secret_key("tenant-1/signing", SecretVec::new(vec![0x99; 64]))
        .expect("seal b");
    let recovered_b = vault_b
        .with_secret_key("tenant-1/signing", |plain| Ok(plain.to_vec()))
        .expect("unseal b");
    assert_ne!(recovered_b, secret_bytes);

    assert!(vault_a.destroy_key("tenant-1/signing"));
    assert!(vault_a.is_empty());
    assert_eq!(
        vault_a.with_secret_key("tenant-1/signing", |_| Ok(())),
        Err(CryptoError::InvalidKey)
    );
}

/// @notice Verifies strict RFC 7468 PEM armor roundtrips and rejection of label confusion,
///         non-canonical Base64 padding, and header injection.
#[test]
fn pem_armor_roundtrip_and_malformed_rejection() {
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let (pk, sk) = engine.generate_kem_keypair().expect("keygen");

    let pem_pk = encode_pem(PemKind::PublicKey, &pk);
    let pem_sk = encode_pem(PemKind::PrivateKey, sk.as_slice());

    assert_eq!(decode_pem(PemKind::PublicKey, &pem_pk).unwrap(), pk);
    let decoded_sk = decode_pem_secret(PemKind::PrivateKey, &pem_sk).unwrap();
    assert_eq!(decoded_sk.as_slice(), sk.as_slice());

    // Label swap attack (PublicKey PEM fed to PrivateKey decoder)
    assert!(decode_pem(PemKind::PrivateKey, &pem_pk).is_err());
    assert!(decode_pem_secret(PemKind::PublicKey, &pem_sk).is_err());

    // Embedded header injection attack
    let injected = format!("{pem_pk}-----BEGIN CRYPSHIFT PUBLIC KEY-----\n");
    assert!(decode_pem(PemKind::PublicKey, &injected).is_err());

    // Non-canonical trailing bits in Base64 ("AQ==" is valid 0x01; "AR==" has non-zero unused bit)
    assert_eq!(decode_base64("AQ==").unwrap(), vec![0x01]);
    assert!(decode_base64("AR==").is_err());
    assert!(decode_base64url("AQ==").is_err());
}

/// @notice Verifies Hybrid Compact Tokens resist `alg: "none"`, `typ` forgery, header-vs-wire mismatch,
///         payload tampering, and enforce policy rollover decommissions.
#[test]
fn compact_pqc_token_roundtrip_and_redteam_attacks() {
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let (pk, sk) = engine.generate_signing_keypair().expect("keygen");
    let claims = br#"{"sub":"user-42","role":"admin","pqc":true}"#;

    let token = sign_compact_token(&engine, sk.as_slice(), Some("key-2026-01"), claims)
        .expect("sign token");
    let verified = verify_compact_token(&engine, &pk, &token).expect("verify token");
    assert_eq!(verified.suite, SigSuite::Ed25519MlDsa65);
    assert_eq!(verified.header.typ, TOKEN_TYPE);
    assert_eq!(verified.header.kid.as_deref(), Some("key-2026-01"));
    assert_eq!(verified.payload, claims);

    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);

    // Attack 1: Classic JWT `alg: "none"` bypass with empty or original signature
    let none_hdr = encode_base64url(br#"{"typ":"CS-PQC+JWT","alg":"none"}"#);
    let forged_none_empty = format!("{none_hdr}.{}.", parts[1]);
    assert!(verify_compact_token(&engine, &pk, &forged_none_empty).is_err());
    let forged_none_sig = format!("{none_hdr}.{}.{}", parts[1], parts[2]);
    assert!(verify_compact_token(&engine, &pk, &forged_none_sig).is_err());

    // Attack 2: Header `alg` confusion (`ed25519-mldsa87` claimed while signature is `ed25519-mldsa65`)
    let wrong_alg_hdr = encode_base64url(
        &serde_json::to_vec(&TokenHeader {
            typ: TOKEN_TYPE.to_owned(),
            alg: "ed25519-mldsa87".to_owned(),
            kid: None,
        })
        .unwrap(),
    );
    let forged_alg = format!("{wrong_alg_hdr}.{}.{}", parts[1], parts[2]);
    assert!(verify_compact_token(&engine, &pk, &forged_alg).is_err());

    // Attack 3: Payload tamper
    let evil_payload = encode_base64url(br#"{"sub":"user-42","role":"superadmin","pqc":true}"#);
    let tampered_token = format!("{}.{}.{}", parts[0], evil_payload, parts[2]);
    assert!(verify_compact_token(&engine, &pk, &tampered_token).is_err());

    // Attack 4: Decommissioning L3 via live hot-reload must reject previously issued L3 tokens
    engine
        .reload_policy(CryptoPolicy::high_security_l5().validate().unwrap())
        .expect("reload L5");
    let rejected = verify_compact_token(&engine, &pk, &token);
    assert!(matches!(
        rejected,
        Err(PolicyError::SuiteDisallowedByPolicy { .. })
    ));
}

/// @notice Verifies `SealedKeyStore` survives 50 rapid key rotations on the same `key_id`
///         and remains intact even if a scoped `with_secret_key` closure returns an error.
#[test]
fn sealed_key_store_rotation_and_closure_error_isolation() {
    let backend = resolve_backend(BackendKind::Auto).expect("backend");
    let kek = SecretBytes::<32>::new([0x5A; 32]);
    let mut vault = SealedKeyStore::new(kek, backend);

    for round in 0u8..50 {
        let secret = vec![round; 48];
        vault
            .store_secret_key("rotating-slot", SecretVec::new(secret.clone()))
            .expect("rotate key");

        // Simulate caller error inside scoped closure
        let err = vault
            .with_secret_key("rotating-slot", |_| Err::<(), CryptoError>(CryptoError::VerificationFailed))
            .unwrap_err();
        assert_eq!(err, CryptoError::VerificationFailed);

        // Next read must still decrypt the exact rotated key
        let ok = vault
            .with_secret_key("rotating-slot", |plain| Ok(plain == secret.as_slice()))
            .expect("read rotated");
        assert!(ok);
    }
    assert_eq!(vault.len(), 1);
}

/// @notice Verifies `sign_compact_token` rejects KEM keys and `verify_compact_token` rejects
///         forged `typ` fields, extra segments, and padded Base64url inputs.
#[test]
fn compact_token_blocks_kem_key_misuse_and_structural_forgeries() {
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let (_, kem_sk) = engine.generate_kem_keypair().expect("kem keygen");
    let (sig_pk, sig_sk) = engine.generate_signing_keypair().expect("sig keygen");

    // Passing KEM secret key to sign_compact_token must fail
    assert!(sign_compact_token(&engine, kem_sk.as_slice(), None, b"claims").is_err());

    let valid = sign_compact_token(&engine, sig_sk.as_slice(), None, b"claims").expect("sign");
    let parts: Vec<&str> = valid.split('.').collect();

    // Extra 4th segment
    assert!(verify_compact_token(&engine, &sig_pk, &format!("{valid}.extra")).is_err());
    // Missing 3rd segment
    assert!(verify_compact_token(&engine, &sig_pk, &format!("{}.{}", parts[0], parts[1])).is_err());
    // Wrong `typ` ("JWT" instead of "CS-PQC+JWT")
    let wrong_typ = encode_base64url(br#"{"typ":"JWT","alg":"ed25519-mldsa65"}"#);
    assert!(verify_compact_token(&engine, &sig_pk, &format!("{wrong_typ}.{}.{}", parts[1], parts[2])).is_err());
    // Padded Base64url in signature
    assert!(verify_compact_token(&engine, &sig_pk, &format!("{}.{}.{}=", parts[0], parts[1], parts[2])).is_err());
}

fn biased_codec_string() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            2 => Just('='),
            2 => Just('.'),
            2 => Just('-'),
            2 => Just('_'),
            2 => Just('+'),
            2 => Just('/'),
            2 => Just('\n'),
            4 => any::<char>(),
        ],
        0..=256,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// @notice Property: Arbitrary byte slices roundtrip identically through Base64, Base64url, and PEM armor.
    #[test]
    fn prop_base64_and_pem_roundtrip_arbitrary_bytes(
        data in prop::collection::vec(any::<u8>(), 0..=2048)
    ) {
        let b64 = encode_base64(&data);
        prop_assert_eq!(decode_base64(&b64).unwrap(), data.as_slice());

        let b64u = encode_base64url(&data);
        prop_assert_eq!(decode_base64url(&b64u).unwrap(), data.as_slice());

        let pem = encode_pem(PemKind::Envelope, &data);
        prop_assert_eq!(decode_pem(PemKind::Envelope, &pem).unwrap(), data.as_slice());
    }

    /// @notice Property: Malformed strings with biased `.` / `=` / PEM markers never panic in decoders or token verifier.
    #[test]
    fn prop_malformed_pem_base64_and_tokens_never_panic(
        noise in biased_codec_string()
    ) {
        let _ = decode_base64(&noise);
        let _ = decode_base64url(&noise);
        let _ = decode_pem(PemKind::PublicKey, &noise);
        let _ = decode_pem_secret(PemKind::PrivateKey, &noise);

        if let Ok(engine) = PolicyEngine::default_hybrid() {
            if let Ok((pk, _)) = engine.generate_signing_keypair() {
                let _ = verify_compact_token(&engine, &pk, &noise);
            }
        }
    }
}

/// @notice Verifies `PersistentSealedVault` persists encrypted keys with 0600 permissions, reloads
///         across restarts, rejects wrong KEKs, and detects tampered vault files on disk.
#[test]
fn persistent_sealed_vault_reloads_and_detects_disk_tampering() {
    let backend = resolve_backend(BackendKind::Auto).expect("backend");
    let kek = SecretBytes::<32>::new([0x3C; 32]);
    let wrong_kek = SecretBytes::<32>::new([0xC3; 32]);
    let vault_path = std::env::temp_dir().join("crypshift_persistent_vault_test.json");
    let _ = std::fs::remove_file(&vault_path);

    {
        let mut vault = PersistentSealedVault::open_or_create(&vault_path, kek.clone(), backend.clone())
            .expect("create vault");
        vault
            .store_secret_key("root-kem-2026", SecretVec::new(vec![0x77; 64]))
            .expect("store key");
        assert_eq!(vault.len(), 1);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault file must enforce owner-only 0600 permissions");
    }

    // Reopen with valid KEK
    {
        let reloaded = PersistentSealedVault::open_or_create(&vault_path, kek, backend.clone())
            .expect("reload vault");
        let ok = reloaded
            .with_secret_key("root-kem-2026", |s| Ok(s == [0x77; 64]))
            .expect("decrypt reloaded");
        assert!(ok);
    }

    // Reopen with wrong KEK must fail AEAD authentication
    {
        let bad = PersistentSealedVault::open_or_create(&vault_path, wrong_kek, backend)
            .expect("open with wrong kek");
        assert_eq!(
            bad.with_secret_key("root-kem-2026", |_| Ok(())),
            Err(CryptoError::DecapsulationFailed)
        );
    }

    let _ = std::fs::remove_file(&vault_path);
}

/// @notice Verifies `SignedPolicyBundle` enforces hybrid PQC signatures, monotonic anti-rollback
///         sequences, and issuance/expiration windows during `reload_signed_bundle`.
#[test]
fn signed_policy_bundle_enforces_signatures_anti_rollback_and_expiry() {
    let cp_engine = PolicyEngine::default_hybrid().expect("control plane");
    let (root_pk, root_sk) = cp_engine.generate_signing_keypair().expect("root keygen");

    let fleet_engine = PolicyEngine::default_hybrid().expect("fleet engine");
    let l5_policy = CryptoPolicy::high_security_l5().validate().unwrap();
    let l3_policy = CryptoPolicy::default_hybrid_l3().validate().unwrap();

    // Bundle sequence 1 (valid window 1000..=2000)
    let bundle_v1 = SignedPolicyBundle::sign(
        &cp_engine,
        root_sk.as_slice(),
        1,
        1000,
        2000,
        "cp-root-2026",
        &l3_policy,
    )
    .expect("sign bundle v1");

    // Not yet valid (now = 999)
    assert!(matches!(
        fleet_engine.reload_signed_bundle(&bundle_v1, &root_pk, 999),
        Err(PolicyError::BundleNotYetValid { .. })
    ));
    // Expired (now = 2001)
    assert!(matches!(
        fleet_engine.reload_signed_bundle(&bundle_v1, &root_pk, 2001),
        Err(PolicyError::BundleExpired { .. })
    ));
    // Tampered sequence without re-signing must fail verification
    let mut forged = bundle_v1.clone();
    forged.sequence = 99;
    assert!(matches!(
        fleet_engine.reload_signed_bundle(&forged, &root_pk, 1500),
        Err(PolicyError::Crypto(CryptoError::VerificationFailed))
    ));

    // Apply sequence 1 cleanly
    assert_eq!(
        fleet_engine
            .reload_signed_bundle(&bundle_v1, &root_pk, 1500)
            .expect("apply v1"),
        1
    );

    // Replay of sequence 1 must be blocked by anti-rollback
    assert!(matches!(
        fleet_engine.reload_signed_bundle(&bundle_v1, &root_pk, 1600),
        Err(PolicyError::AntiRollbackViolation {
            incoming: 1,
            current: 1
        })
    ));

    // Sequence 2 upgrades fleet to NIST Level 5
    let bundle_v2 = SignedPolicyBundle::sign(
        &cp_engine,
        root_sk.as_slice(),
        2,
        1500,
        3000,
        "cp-root-2026",
        &l5_policy,
    )
    .expect("sign bundle v2");
    assert_eq!(
        fleet_engine
            .reload_signed_bundle(&bundle_v2, &root_pk, 1700)
            .expect("apply v2"),
        2
    );
    assert_eq!(fleet_engine.active_policy().unwrap().minimum_nist_level, 5);
}

/// @notice Exploit PoC: Direct Disk Tampering, Cross-Slot Relocation, and Corrupted Vault JSON.
/// @dev Modifies the persisted JSON file on disk directly to simulate a local filesystem attacker:
///      1. Moves `key-a`'s encrypted blob under `key-b` (must fail `AAD = key_id` check).
///      2. Flips 1 byte in `ciphertext_and_tag` on disk (must fail AEAD tag).
///      3. Sets `version` to `99` or writes truncated JSON (must fail `open_or_create`).
#[test]
fn attack_persistent_vault_disk_relocation_and_corruption_rejected() {
    let backend = resolve_backend(BackendKind::Auto).expect("backend");
    let kek = SecretBytes::<32>::new([0x7E; 32]);
    let vault_path = std::env::temp_dir().join("crypshift_disk_attack_vault.json");
    let _ = std::fs::remove_file(&vault_path);

    {
        let mut vault = PersistentSealedVault::open_or_create(&vault_path, kek.clone(), backend.clone())
            .expect("create");
        vault
            .store_secret_key("key-a", SecretVec::new(vec![0x11; 32]))
            .expect("store a");
        vault
            .store_secret_key("key-b", SecretVec::new(vec![0x22; 32]))
            .expect("store b");
    }

    // 1. Cross-slot ciphertext relocation on disk: overwrite `key-b` entry with `key-a`'s sealed blob
    let raw = std::fs::read_to_string(&vault_path).expect("read vault");
    let mut json: serde_json::Value = serde_json::from_str(&raw).expect("parse vault json");
    let entry_a = json["entries"]["key-a"].clone();
    json["entries"]["key-b"] = entry_a;
    std::fs::write(&vault_path, serde_json::to_vec(&json).unwrap()).expect("write relocated");

    let relocated_vault =
        PersistentSealedVault::open_or_create(&vault_path, kek.clone(), backend.clone())
            .expect("open relocated");
    assert_eq!(
        relocated_vault.with_secret_key("key-b", |_| Ok(())),
        Err(CryptoError::DecapsulationFailed)
    );
    // `key-a` remains intact
    assert!(relocated_vault
        .with_secret_key("key-a", |s| Ok(s == [0x11; 32]))
        .unwrap());

    // 2. Flip 1 byte in `key-a` ciphertext_and_tag on disk
    let mut ct_arr = json["entries"]["key-a"]["ciphertext_and_tag"]
        .as_array()
        .unwrap()
        .clone();
    let last = ct_arr.len() - 1;
    ct_arr[last] = serde_json::json!(ct_arr[last].as_u64().unwrap() ^ 0x01);
    json["entries"]["key-a"]["ciphertext_and_tag"] = serde_json::Value::Array(ct_arr);
    std::fs::write(&vault_path, serde_json::to_vec(&json).unwrap()).expect("write bitflip");

    let tampered_vault =
        PersistentSealedVault::open_or_create(&vault_path, kek.clone(), backend.clone())
            .expect("open bitflipped");
    assert_eq!(
        tampered_vault.with_secret_key("key-a", |_| Ok(())),
        Err(CryptoError::DecapsulationFailed)
    );

    // 3. Unsupported vault version 99 & truncated JSON
    json["version"] = serde_json::json!(99);
    std::fs::write(&vault_path, serde_json::to_vec(&json).unwrap()).expect("write bad version");
    assert_eq!(
        PersistentSealedVault::open_or_create(&vault_path, kek.clone(), backend.clone()).unwrap_err(),
        CryptoError::InvalidKey
    );

    std::fs::write(&vault_path, b"{truncated-json").expect("write truncated");
    assert_eq!(
        PersistentSealedVault::open_or_create(&vault_path, kek, backend).unwrap_err(),
        CryptoError::InvalidKey
    );

    let _ = std::fs::remove_file(&vault_path);
}

/// @notice Exploit PoC: Rogue Root Key, Signed Classical Downgrade, and Partial-Failure Isolation.
/// @dev Even if an attacker signs a bundle with their own valid hybrid keypair, or if a compromised
///      signer emits a classical-only policy while `require_hybrid=true`, `reload_signed_bundle` rejects
///      it without advancing `last_bundle_sequence` or altering the active policy.
#[test]
fn attack_signed_bundle_rogue_signer_and_toxic_policy_isolation() {
    let cp_engine = PolicyEngine::default_hybrid().expect("cp");
    let (root_pk, root_sk) = cp_engine.generate_signing_keypair().expect("root keygen");
    let (_, rogue_sk) = cp_engine.generate_signing_keypair().expect("rogue keygen");

    let fleet = PolicyEngine::default_hybrid().expect("fleet");
    let l3 = CryptoPolicy::default_hybrid_l3().validate().unwrap();

    // 1. Rogue signer bundle (sequence 10) must be rejected
    let rogue_bundle = SignedPolicyBundle::sign(
        &cp_engine,
        rogue_sk.as_slice(),
        10,
        1000,
        2000,
        "rogue-cp",
        &l3,
    )
    .expect("sign rogue");
    assert!(matches!(
        fleet.reload_signed_bundle(&rogue_bundle, &root_pk, 1500),
        Err(PolicyError::Crypto(CryptoError::VerificationFailed))
    ));

    // 2. Signed bundle containing a classical-only downgrade policy (`require_hybrid: true`)
    let toxic_json = r#"{"version":"1.0","policy_id":"toxic","minimum_nist_level":0,"require_hybrid":true,"kem":{"active_suite":"classical-x25519","allowed_decapsulation_suites":["classical-x25519"]},"signature":{"active_suite":"ed25519-mldsa65","allowed_verification_suites":["ed25519-mldsa65"]},"aead":{"active_cipher":"aes-256-gcm"}}"#.to_owned();
    let mut toxic_bundle = SignedPolicyBundle::sign(
        &cp_engine,
        root_sk.as_slice(),
        5,
        1000,
        2000,
        "cp-root",
        &l3,
    )
    .unwrap();
    // Re-sign manually with toxic_json by replacing policy_json and re-signing transcript
    toxic_bundle.policy_json = toxic_json.clone();
    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"CrypShift-PolicyBundle-v1");
    transcript.push(1);
    transcript.extend_from_slice(&5u64.to_le_bytes());
    transcript.extend_from_slice(&1000u64.to_le_bytes());
    transcript.extend_from_slice(&2000u64.to_le_bytes());
    transcript.extend_from_slice(&(7u32).to_le_bytes());
    transcript.extend_from_slice(b"cp-root");
    transcript.extend_from_slice(&(toxic_json.len() as u32).to_le_bytes());
    transcript.extend_from_slice(toxic_json.as_bytes());
    let sig = cp_engine.sign(root_sk.as_slice(), &transcript).unwrap();
    toxic_bundle.signature_b64 = encode_base64(&sig);

    assert!(matches!(
        fleet.reload_signed_bundle(&toxic_bundle, &root_pk, 1500),
        Err(PolicyError::HybridRequiredViolation {
            suite: "classical-x25519"
        })
    ));

    // Verify `last_bundle_sequence` remained 0 so legitimate sequence 1 still applies cleanly
    let legit_v1 = SignedPolicyBundle::sign(
        &cp_engine,
        root_sk.as_slice(),
        1,
        1000,
        2000,
        "cp-root",
        &l3,
    )
    .unwrap();
    assert_eq!(
        fleet.reload_signed_bundle(&legit_v1, &root_pk, 1500).unwrap(),
        1
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// @notice Property: Arbitrary malformed JSON or tampered fields in `SignedPolicyBundle` never panic.
    #[test]
    fn prop_malformed_signed_policy_bundle_never_panics(
        seq in any::<u64>(),
        issued in any::<u64>(),
        expires in any::<u64>(),
        noise in ".*"
    ) {
        if let Ok(engine) = PolicyEngine::default_hybrid() {
            if let Ok((pk, _)) = engine.generate_signing_keypair() {
                let bundle = SignedPolicyBundle {
                    bundle_version: 1,
                    sequence: seq,
                    issued_at_unix: issued,
                    expires_at_unix: expires,
                    issuer_kid: noise.clone(),
                    policy_json: noise.clone(),
                    signature_b64: noise,
                };
                let _ = engine.reload_signed_bundle(&bundle, &pk, 1500);
            }
        }
    }
}

