//! @title CrypShift Enterprise Cross-Backend Differential & Stateful Invariant Fuzzing Suite
//! @author CrypShift Contributors
//! @notice Exercises bidirectional differential interoperability (`AwsLcBackend` vs `RustCryptoBackend`)
//!         and property-based invariant fuzzing across `crypshift-kms`, `crypshift-control-plane`,
//!         `KemKeySet` (`CSKS`), `SigningKeySet` (`CSSK` / `PublicTrustBundle`), `STREAM` (`CSST`), and PKI DER.

#[cfg(feature = "enterprise")]
use crypshift_control_plane::{ControlPlaneServer, PublishPolicyRequest};
#[cfg(feature = "enterprise")]
use crypshift_core::{CryptoBackend, KeyCustodyPort, SecretVec};
use crypshift_core::{
    AeadPort, AeadSuite, BackendKind, SecretBytes,
    backends::{awslc::AwsLcBackend, rustcrypto::RustCryptoBackend},
};
#[cfg(feature = "enterprise")]
use crypshift_kms::{
    KmsWrappedVault, VaultTransitKms, load_kem_keyset_with_kms, save_kem_keyset_with_kms,
};
#[cfg(feature = "enterprise")]
use crypshift_policy::{KeyStatus, SignedPolicyBundle};
use crypshift_policy::{
    CryptoPolicy, KemKeySet, PkiAlgorithm, PolicyEngine, SigningKeySet, SigningKeyStatus,
    X509CertificateParams, X509Subject, decode_pkcs8_pem, decode_spki_pem, encode_base64,
    encode_pkcs8_pem, encode_spki_pem, issue_self_signed_ed25519_x509_der, open_stream,
    parse_x509_der, seal_stream, verify_ed25519_x509_der,
};
use crypshift_verify::fuzz_untrusted_enterprise_inputs;
use proptest::prelude::*;
use std::io::Cursor;
#[cfg(feature = "enterprise")]
use std::sync::Arc;
#[cfg(feature = "enterprise")]
use std::time::{SystemTime, UNIX_EPOCH};

fn engine_for(mut policy: CryptoPolicy, backend: BackendKind) -> PolicyEngine {
    policy.backend = backend;
    PolicyEngine::new(policy.validate().expect("valid policy")).expect("engine")
}

/// @notice Differential Test 1: `KmsWrappedVault`, `VaultTransitKms` (real AES-256-GCM wrapping), and
///         `save_kem_keyset_with_kms` interoperate seamlessly when written by `AwsLcBackend` and opened
///         by `RustCryptoBackend` (and vice versa).
#[cfg(feature = "enterprise")]
#[test]
fn differential_kms_wrapped_vault_and_keyset_custody_across_backends() {
    use crypshift_policy::decode_base64;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let aws_arc: Arc<dyn CryptoBackend> = Arc::new(AwsLcBackend::new());
    let rc_arc: Arc<dyn CryptoBackend> = Arc::new(RustCryptoBackend::new());

    // Real AES-256-GCM Vault Transit conformance listener (wraps with AwsLcBackend, unwraps with RustCryptoBackend).
    let transit_kek = SecretBytes::new([0xA7u8; 32]);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback transit");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let srv_aws = Arc::clone(&aws_arc);
    let srv_rc = Arc::clone(&rc_arc);

    let srv_handle = thread::spawn(move || {
        // 5 KMS calls: vault create (wrap), vault reopen on RC (unwrap), vault reopen on AwsLc (unwrap),
        // CSKS save on AwsLc (wrap), CSKS load on RC (unwrap).
        for seq in 0..5u64 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut clen = 0usize;
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(p + 4);
                        for line in String::from_utf8_lossy(&raw[..p]).lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    clen = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if raw.len() >= end + clen {
                        break;
                    }
                }
            }
            let end = header_end.unwrap();
            let hdr = String::from_utf8_lossy(&raw[..end - 4]);
            assert!(hdr.contains("X-Vault-Token: hvs.diff-conformance"));
            let v: serde_json::Value = serde_json::from_slice(&raw[end..end + clen]).unwrap();
            let aad = b"diff-transit:corp-kek-2026";
            let resp_body = if hdr.contains("/v1/transit/encrypt/corp-kek-2026") {
                let pt = decode_base64(v["plaintext"].as_str().unwrap()).unwrap();
                let mut nonce = [0u8; AeadSuite::NONCE_LEN];
                nonce[4..].copy_from_slice(&seq.to_be_bytes());
                let ct = srv_aws
                    .seal(AeadSuite::Aes256Gcm, &transit_kek, &nonce, aad, &pt)
                    .unwrap();
                let mut blob = Vec::with_capacity(12 + ct.len());
                blob.extend_from_slice(&nonce);
                blob.extend_from_slice(&ct);
                serde_json::json!({
                    "data": { "ciphertext": format!("vault:v1:{}", encode_base64(&blob)) }
                })
                .to_string()
            } else {
                let b64 = v["ciphertext"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("vault:v1:")
                    .unwrap();
                let blob = decode_base64(b64).unwrap();
                let mut nonce = [0u8; AeadSuite::NONCE_LEN];
                nonce.copy_from_slice(&blob[..12]);
                let pt = srv_rc
                    .open(AeadSuite::Aes256Gcm, &transit_kek, &nonce, aad, &blob[12..])
                    .unwrap();
                serde_json::json!({
                    "data": { "plaintext": encode_base64(pt.as_slice()) }
                })
                .to_string()
            };
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(http.as_bytes()).unwrap();
        }
    });

    let kms_aws = VaultTransitKms::new(&endpoint, "corp-kek-2026", "hvs.diff-conformance");
    let kms_rc = VaultTransitKms::new(&endpoint, "corp-kek-2026", "hvs.diff-conformance");

    let dir = std::env::temp_dir().join(format!(
        "crypshift_diff_kms_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let vault_path = dir.join("cross_backend.vault");
    let csks_path = dir.join("cross_backend.csks");

    // 1. Seal secret in KmsWrappedVault on AwsLcBackend -> reopen & verify on RustCryptoBackend.
    {
        let mut vault_aws =
            KmsWrappedVault::open_or_create_with_kms(&vault_path, &kms_aws, Arc::clone(&aws_arc))
                .expect("create vault on aws-lc");
        vault_aws
            .store_secret_key(
                "custody-slot-1",
                SecretVec::new(b"cross-backend-hsm-secret-material".to_vec()),
            )
            .expect("store on aws-lc");
    }
    {
        let mut vault_rc =
            KmsWrappedVault::open_or_create_with_kms(&vault_path, &kms_rc, Arc::clone(&rc_arc))
                .expect("reopen vault on rustcrypto");
        vault_rc
            .with_secret_key("custody-slot-1", |sk| {
                assert_eq!(sk, b"cross-backend-hsm-secret-material");
                Ok(())
            })
            .expect("read on rustcrypto");
        vault_rc
            .store_secret_key(
                "custody-slot-2",
                SecretVec::new(b"written-by-rustcrypto".to_vec()),
            )
            .expect("store on rustcrypto");
    }
    {
        let vault_aws2 =
            KmsWrappedVault::open_or_create_with_kms(&vault_path, &kms_aws, Arc::clone(&aws_arc))
                .expect("reopen vault on aws-lc");
        vault_aws2
            .with_secret_key("custody-slot-2", |sk| {
                assert_eq!(sk, b"written-by-rustcrypto");
                Ok(())
            })
            .expect("read on aws-lc");
    }

    // 2. Generate KemKeySet (L3 DecryptOnly + L5 Primary + Revoked) on AwsLcBackend, seal with KMS,
    //    reload on RustCryptoBackend, and decrypt + re-seal v2 envelopes across backends.
    let eng_aws_l3 = engine_for(CryptoPolicy::default_hybrid_l3(), BackendKind::AwsLc);
    let mut rollover = CryptoPolicy::high_security_l5();
    rollover.minimum_nist_level = 3;
    rollover.kem.allowed_decapsulation_suites = vec![
        crypshift_core::KemSuite::X25519MlKem768,
        crypshift_core::KemSuite::X25519MlKem1024,
    ];
    rollover.aead.allowed_decryption_ciphers =
        vec![AeadSuite::Aes256Gcm, AeadSuite::ChaCha20Poly1305];
    let eng_aws_roll = engine_for(rollover.clone(), BackendKind::AwsLc);
    let eng_rc_roll = engine_for(rollover, BackendKind::RustCrypto);

    let mut ks = KemKeySet::new();
    let kid_revoked = ks.generate_and_set_primary(&eng_aws_l3).unwrap();
    let kid_l3 = ks.generate_and_set_primary(&eng_aws_l3).unwrap();
    let env_l3 = eng_aws_l3
        .seal_envelope_with_keyset(&ks, b"diff-aad", b"cross-backend-v2-payload")
        .unwrap();
    let kid_l5 = ks.generate_and_set_primary(&eng_aws_roll).unwrap();
    ks.revoke(kid_revoked).unwrap();

    save_kem_keyset_with_kms(&ks, &csks_path, &kms_aws, aws_arc.as_ref())
        .expect("save CSKS on aws-lc");

    let ks_rc = load_kem_keyset_with_kms(&csks_path, &kms_rc, rc_arc.as_ref())
        .expect("load CSKS on rustcrypto");
    assert_eq!(ks_rc.primary_key_id(), Some(kid_l5));
    assert_eq!(ks_rc.status(kid_l3), Some(KeyStatus::DecryptOnly));
    assert_eq!(ks_rc.status(kid_revoked), Some(KeyStatus::Revoked));

    // RustCrypto opens AwsLc L3 v2 envelope and re-seals it to L5; AwsLc opens the migrated L5 envelope!
    let pt_rc = eng_rc_roll
        .open_envelope_with_keyset(&ks_rc, b"diff-aad", &env_l3)
        .expect("rc open aws v2");
    assert_eq!(pt_rc.as_slice(), b"cross-backend-v2-payload");

    let (env_l5_from_rc, migrated) = eng_rc_roll
        .re_seal_envelope(&ks_rc, b"diff-aad", &env_l3)
        .expect("rc re-seal to L5");
    assert!(migrated);

    let pt_aws = eng_aws_roll
        .open_envelope_with_keyset(&ks, b"diff-aad", &env_l5_from_rc)
        .expect("aws open rc re-sealed L5");
    assert_eq!(pt_aws.as_slice(), b"cross-backend-v2-payload");

    srv_handle.join().expect("transit conformance thread");
    let _ = std::fs::remove_dir_all(&dir);
}

/// @notice Differential Test 2: `ControlPlaneServer` running on `AwsLcBackend` signs monotonic
///         `SignedPolicyBundle`s verified and hot-reloaded by `RustCryptoBackend` fleet nodes (and vice versa).
#[cfg(feature = "enterprise")]
#[test]
fn differential_control_plane_bundle_signing_and_fleet_verification() {
    for (cp_kind, fleet_kind) in [
        (BackendKind::AwsLc, BackendKind::RustCrypto),
        (BackendKind::RustCrypto, BackendKind::AwsLc),
    ] {
        let cp_eng = engine_for(CryptoPolicy::high_security_l5(), cp_kind);
        let (root_pk, root_sk) = cp_eng.generate_signing_keypair().expect("cp keygen");
        let srv = ControlPlaneServer::new(
            cp_eng,
            root_sk.as_slice().to_vec(),
            root_pk.clone(),
            "diff-cp-root",
        )
        .with_api_tokens("adm", "ing");

        let mut fleet_init = CryptoPolicy::default_hybrid_l3();
        fleet_init.signature.allowed_verification_suites = vec![
            crypshift_core::SigSuite::Ed25519MlDsa65,
            crypshift_core::SigSuite::Ed25519MlDsa87,
        ];
        let fleet_eng = engine_for(fleet_init, fleet_kind);

        let mut target_l5 = CryptoPolicy::high_security_l5();
        target_l5.backend = fleet_kind;
        let req_body = serde_json::to_vec(&PublishPolicyRequest {
            policy_json: serde_json::to_string(&target_l5).unwrap(),
            ttl_secs: 3600,
        })
        .unwrap();

        let (st, _, resp) = srv.handle_authenticated_http_request(
            "POST",
            "/api/v1/policies/publish",
            Some("Bearer adm"),
            &req_body,
        );
        assert_eq!(st, 200);
        let bundle: SignedPolicyBundle = serde_json::from_slice(&resp).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let seq = fleet_eng
            .reload_signed_bundle(&bundle, &root_pk, now)
            .expect("cross-backend signed bundle verification");
        assert_eq!(seq, 1);
        assert_eq!(fleet_eng.active_policy().unwrap().minimum_nist_level, 5);
    }
}

/// @notice Differential Test 3: `SigningKeySet` (`CSSK`), `SignatureHeaderV2`, `PublicTrustBundle`,
///         and X.509/PKCS#8/SPKI DER/PEM codecs interoperate across `AwsLcBackend` and `RustCryptoBackend`.
#[test]
fn differential_signing_keyset_cssk_trust_bundle_and_pki_across_backends() {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let kek = SecretBytes::<32>::new([0x39u8; 32]);

    let mut pol = CryptoPolicy::high_security_l5();
    pol.minimum_nist_level = 3;
    pol.signature.allowed_verification_suites = vec![
        crypshift_core::SigSuite::Ed25519MlDsa65,
        crypshift_core::SigSuite::Ed25519MlDsa87,
    ];
    let eng_aws_l3 = engine_for(CryptoPolicy::default_hybrid_l3(), BackendKind::AwsLc);
    let eng_aws_l5 = engine_for(pol.clone(), BackendKind::AwsLc);
    let eng_rc_l5 = engine_for(pol, BackendKind::RustCrypto);

    let mut sks = SigningKeySet::new();
    let kid_rev = sks.generate_and_set_primary(&eng_aws_l3).unwrap();
    let sig_rev = eng_aws_l3
        .sign_with_keyset(&sks, b"revoked-msg")
        .expect("sign before revoke");

    let kid_l3 = sks.generate_and_set_primary(&eng_aws_l3).unwrap();
    let sig_l3 = eng_aws_l3
        .sign_with_keyset(&sks, b"rollover-msg")
        .expect("sign l3");

    let kid_l5 = sks.generate_and_set_primary(&eng_aws_l5).unwrap();
    sks.revoke(kid_rev).unwrap();

    // Seal CSSK on AwsLc -> unseal on RustCrypto -> sign on RustCrypto -> verify both via PublicTrustBundle!
    let cssk_bytes = sks.to_sealed_bytes(&kek, &aws).expect("seal CSSK on aws");
    let sks_rc =
        SigningKeySet::from_sealed_bytes(&cssk_bytes, &kek, &rc).expect("unseal CSSK on rc");
    assert_eq!(sks_rc.primary_key_id(), Some(kid_l5));
    assert_eq!(sks_rc.status(kid_l3), Some(SigningKeyStatus::VerifyOnly));
    assert_eq!(sks_rc.status(kid_rev), Some(SigningKeyStatus::Revoked));

    let sig_l5_from_rc = eng_rc_l5
        .sign_with_keyset(&sks_rc, b"l5-from-rc")
        .expect("rc sign v2");
    let trust_bundle = sks_rc.export_public_trust_bundle();

    // Trust bundle must never leak any secret key bytes, and must verify across both backends.
    let (_, verified_kid_l3) = eng_rc_l5
        .verify_with_trust_bundle(&trust_bundle, b"rollover-msg", &sig_l3)
        .expect("rc verify aws l3 v2 sig");
    assert_eq!(verified_kid_l3, kid_l3);

    let (_, verified_kid_l5) = eng_aws_l5
        .verify_with_trust_bundle(&trust_bundle, b"l5-from-rc", &sig_l5_from_rc)
        .expect("aws verify rc l5 v2 sig");
    assert_eq!(verified_kid_l5, kid_l5);

    // Revoked signature must be rejected on both backends.
    assert!(
        eng_aws_l5
            .verify_with_trust_bundle(&trust_bundle, b"revoked-msg", &sig_rev)
            .is_err()
    );
    assert!(
        eng_rc_l5
            .verify_with_trust_bundle(&trust_bundle, b"revoked-msg", &sig_rev)
            .is_err()
    );

    // PKI X.509 + PKCS#8 + SPKI cross-backend differential issuance & verification
    use crypshift_core::{SigSuite, SignaturePort};
    let ed_seed = [0x6Bu8; 32];
    let mut ed_pk_aws = [0u8; 32];
    let mut ed_pk_rc = [0u8; 32];
    aws.sig_public_key_from_seed_into(SigSuite::ClassicalEd25519, &ed_seed, &mut ed_pk_aws)
        .unwrap();
    rc.sig_public_key_from_seed_into(SigSuite::ClassicalEd25519, &ed_seed, &mut ed_pk_rc)
        .unwrap();
    assert_eq!(ed_pk_aws, ed_pk_rc);

    let x509_params = X509CertificateParams {
        serial_number: vec![1, 2, 3, 4, 5, 6, 7, 8],
        issuer: X509Subject {
            common_name: "CrypShift Root".into(),
            organization: Some("QuantumNode".into()),
        },
        subject: X509Subject {
            common_name: "CrypShift Root".into(),
            organization: Some("QuantumNode".into()),
        },
        not_before_utc: "260101000000Z".into(),
        not_after_utc: "360101000000Z".into(),
        is_ca: true,
    };
    let cert_aws =
        issue_self_signed_ed25519_x509_der(&ed_pk_aws, &ed_seed, &aws, &x509_params).expect("aws x509");
    let cert_rc =
        issue_self_signed_ed25519_x509_der(&ed_pk_rc, &ed_seed, &rc, &x509_params).expect("rc x509");
    assert_eq!(cert_aws, cert_rc, "X.509 DER must match bit-for-bit across backends");

    let parsed = parse_x509_der(&cert_aws).expect("parse x509");
    verify_ed25519_x509_der(&cert_aws, &parsed.subject_public_key, &rc).expect("rc verify aws x509");
    verify_ed25519_x509_der(&cert_rc, &parsed.subject_public_key, &aws).expect("aws verify rc x509");

    let spki_pem = encode_spki_pem(PkiAlgorithm::Ed25519, &parsed.subject_public_key);
    let (alg_pk, raw_pk) = decode_spki_pem(&spki_pem).expect("decode spki");
    assert_eq!(alg_pk, PkiAlgorithm::Ed25519);
    assert_eq!(raw_pk, parsed.subject_public_key);

    let pkcs8_pem = encode_pkcs8_pem(PkiAlgorithm::Ed25519, &ed_seed);
    let (alg_sk, raw_sk) = decode_pkcs8_pem(&pkcs8_pem).expect("decode pkcs8");
    assert_eq!(alg_sk, PkiAlgorithm::Ed25519);
    assert_eq!(raw_sk.as_slice(), &ed_seed);
}

/// @notice Invariant Test 4: `KemKeySet::from_sealed_bytes` (`CSKS`) and `SigningKeySet::from_sealed_bytes` (`CSSK`)
///         reject forged AEAD-authenticated payloads containing multiple `Primary` keys, orphaned `Primary` keys
///         with `primary_key_id_hex = null`, or duplicate `key_id_hex` entries.
#[test]
fn invariant_sealed_keysets_reject_multi_primary_orphan_primary_and_duplicate_kids() {
    let rc = RustCryptoBackend::new();
    let kek = SecretBytes::<32>::new([0xE1u8; 32]);
    let eng = engine_for(CryptoPolicy::default_hybrid_l3(), BackendKind::RustCrypto);
    let (kem_pk1, kem_sk1) = eng.generate_kem_keypair().unwrap();
    let (kem_pk2, kem_sk2) = eng.generate_kem_keypair().unwrap();
    let (sig_pk1, sig_sk1) = eng.generate_signing_keypair().unwrap();
    let (sig_pk2, sig_sk2) = eng.generate_signing_keypair().unwrap();

    let seal_raw_blob = |magic: &[u8; 4], json_val: serde_json::Value| -> Vec<u8> {
        let nonce = [0x24u8; 12];
        let mut header = [0u8; 17];
        header[..4].copy_from_slice(magic);
        header[4] = 0x01;
        header[5..17].copy_from_slice(&nonce);
        let pt = serde_json::to_vec(&json_val).unwrap();
        let ct = rc.seal(AeadSuite::Aes256Gcm, &kek, &nonce, &header, &pt).unwrap();
        let mut out = header.to_vec();
        out.extend_from_slice(&ct);
        out
    };

    let kid1 = "0102030405060708";
    let kid2 = "1112131415161718";

    // Case A: Two Primary keys simultaneously in CSKS and CSSK
    let two_primaries_csks = seal_raw_blob(
        b"CSKS",
        serde_json::json!({
            "version": 1,
            "primary_key_id_hex": kid1,
            "entries": [
                {
                    "key_id_hex": kid1,
                    "status": "primary",
                    "tagged_pk_b64": encode_base64(&kem_pk1),
                    "tagged_sk_b64": encode_base64(kem_sk1.as_slice())
                },
                {
                    "key_id_hex": kid2,
                    "status": "primary",
                    "tagged_pk_b64": encode_base64(&kem_pk2),
                    "tagged_sk_b64": encode_base64(kem_sk2.as_slice())
                }
            ]
        }),
    );
    assert!(KemKeySet::from_sealed_bytes(&two_primaries_csks, &kek, &rc).is_err());

    let two_primaries_cssk = seal_raw_blob(
        b"CSSK",
        serde_json::json!({
            "version": 1,
            "primary_key_id_hex": kid1,
            "entries": [
                {
                    "key_id_hex": kid1,
                    "status": "primary",
                    "tagged_pk_b64": encode_base64(&sig_pk1),
                    "tagged_sk_b64": encode_base64(sig_sk1.as_slice())
                },
                {
                    "key_id_hex": kid2,
                    "status": "primary",
                    "tagged_pk_b64": encode_base64(&sig_pk2),
                    "tagged_sk_b64": encode_base64(sig_sk2.as_slice())
                }
            ]
        }),
    );
    assert!(SigningKeySet::from_sealed_bytes(&two_primaries_cssk, &kek, &rc).is_err());

    // Case B: Entry has status == "primary" while primary_key_id_hex is null
    let orphan_primary_csks = seal_raw_blob(
        b"CSKS",
        serde_json::json!({
            "version": 1,
            "primary_key_id_hex": null,
            "entries": [{
                "key_id_hex": kid1,
                "status": "primary",
                "tagged_pk_b64": encode_base64(&kem_pk1),
                "tagged_sk_b64": encode_base64(kem_sk1.as_slice())
            }]
        }),
    );
    assert!(KemKeySet::from_sealed_bytes(&orphan_primary_csks, &kek, &rc).is_err());

    // Case C: Duplicate key_id_hex entries
    let dup_kid_cssk = seal_raw_blob(
        b"CSSK",
        serde_json::json!({
            "version": 1,
            "primary_key_id_hex": null,
            "entries": [
                {
                    "key_id_hex": kid1,
                    "status": "verify_only",
                    "tagged_pk_b64": encode_base64(&sig_pk1),
                    "tagged_sk_b64": encode_base64(sig_sk1.as_slice())
                },
                {
                    "key_id_hex": kid1,
                    "status": "revoked",
                    "tagged_pk_b64": encode_base64(&sig_pk2),
                    "tagged_sk_b64": null
                }
            ]
        }),
    );
    assert!(SigningKeySet::from_sealed_bytes(&dup_kid_cssk, &kek, &rc).is_err());
}

fn biased_enterprise_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        2 => prop::collection::vec(any::<u8>(), 0..=512),
        2 => prop::collection::vec(any::<u8>(), 0..=256).prop_map(|mut v| {
            let mut out = b"CSKS\x01".to_vec();
            out.append(&mut v);
            out
        }),
        2 => prop::collection::vec(any::<u8>(), 0..=256).prop_map(|mut v| {
            let mut out = b"CSSK\x01".to_vec();
            out.append(&mut v);
            out
        }),
        2 => prop::collection::vec(any::<u8>(), 0..=256).prop_map(|mut v| {
            let mut out = b"CSST\x01\x01\x41\x00".to_vec();
            out.append(&mut v);
            out
        }),
        2 => prop::collection::vec(any::<u8>(), 0..=256).prop_map(|mut v| {
            let mut out = vec![0x30, 0x82, 0x01, 0x00];
            out.append(&mut v);
            out
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// @notice Differential Property 5: Multi-chunk `STREAM` (`CSST`) ciphertexts sealed on `AwsLcBackend`
    ///         decrypt identically on `RustCryptoBackend` (and vice versa), while truncation and trailing-byte
    ///         extension attacks are rejected identically by both backends.
    #[test]
    fn prop_differential_stream_csst_cross_backend_and_tamper_equivalence(
        payload in prop::collection::vec(any::<u8>(), 0..=16_384),
        aad in prop::collection::vec(any::<u8>(), 0..=128),
        chunk_size in 1024u32..=4096u32,
        use_l5 in any::<bool>(),
    ) {
        let pol = if use_l5 {
            CryptoPolicy::high_security_l5()
        } else {
            CryptoPolicy::default_hybrid_l3()
        };
        let eng_aws = engine_for(pol.clone(), BackendKind::AwsLc);
        let eng_rc = engine_for(pol, BackendKind::RustCrypto);

        let mut ks = KemKeySet::new();
        ks.generate_and_set_primary(&eng_aws).unwrap();

        // 1. Seal on AwsLc -> Open on RustCrypto
        let mut ct_from_aws = Vec::new();
        let written_aws = seal_stream(
            &eng_aws,
            &ks,
            &aad,
            chunk_size,
            &mut Cursor::new(&payload),
            &mut ct_from_aws,
        )
        .unwrap();
        prop_assert_eq!(written_aws, payload.len() as u64);

        let mut pt_on_rc = Vec::new();
        let read_rc = open_stream(
            &eng_rc,
            &ks,
            &aad,
            &mut Cursor::new(&ct_from_aws),
            &mut pt_on_rc,
        )
        .unwrap();
        prop_assert_eq!(read_rc, payload.len() as u64);
        prop_assert_eq!(&pt_on_rc, &payload);

        // 2. Seal on RustCrypto -> Open on AwsLc
        let mut ct_from_rc = Vec::new();
        seal_stream(
            &eng_rc,
            &ks,
            &aad,
            chunk_size,
            &mut Cursor::new(&payload),
            &mut ct_from_rc,
        )
        .unwrap();
        let mut pt_on_aws = Vec::new();
        open_stream(
            &eng_aws,
            &ks,
            &aad,
            &mut Cursor::new(&ct_from_rc),
            &mut pt_on_aws,
        )
        .unwrap();
        prop_assert_eq!(&pt_on_aws, &payload);

        // 3. Trailing-byte extension & truncation must fail identically on BOTH backends
        let mut extended = ct_from_aws.clone();
        extended.push(0x00);
        prop_assert!(open_stream(&eng_aws, &ks, &aad, &mut Cursor::new(&extended), &mut Vec::new()).is_err());
        prop_assert!(open_stream(&eng_rc, &ks, &aad, &mut Cursor::new(&extended), &mut Vec::new()).is_err());

        let truncated = &ct_from_aws[..ct_from_aws.len() - 1];
        prop_assert!(open_stream(&eng_aws, &ks, &aad, &mut Cursor::new(truncated), &mut Vec::new()).is_err());
        prop_assert!(open_stream(&eng_rc, &ks, &aad, &mut Cursor::new(truncated), &mut Vec::new()).is_err());
    }

    /// @notice Fuzzing Property 6: Biased untrusted inputs targeting `CSKS`, `CSSK`, `CSST`, ASN.1 DER,
    ///         v2 headers, and `ControlPlaneServer` HTTP routes never panic.
    #[test]
    fn prop_fuzz_enterprise_wire_pki_keysets_and_control_plane_never_panic(
        data in biased_enterprise_bytes()
    ) {
        fuzz_untrusted_enterprise_inputs(&data);
    }
}
