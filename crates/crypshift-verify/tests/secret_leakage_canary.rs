//! @title CrypShift Secret Leakage, Redaction, and At-Rest Encryption Canary Suite
//! @author CrypShift Contributors
//! @notice Injects high-entropy canary secrets (KEKs, KEM/Signature private keys, HSM PINs, Cloud KMS credentials,
//!         Control Plane RBAC tokens, and application plaintexts) across every CrypShift subsystem and verifies that
//!         no raw, hexadecimal, Base64, or Base64url representation ever leaks into `Debug`, `Display`, error messages,
//!         HTTP/HTML/Prometheus telemetry, `PublicTrustBundle`, or encrypted disk artifacts (`.csks`, `.cssk`, vault).

#[cfg(feature = "enterprise")]
use crypshift_control_plane::{CbomIngestRequest, ControlPlaneServer, PublishPolicyRequest};
use crypshift_core::{
    BackendKind, InMemoryKeyStore, KeyCustodyPort, PersistentSealedVault, SealedKeyStore,
    SecretBytes, SecretVec, resolve_backend,
};
#[cfg(feature = "enterprise")]
use crypshift_kms::{
    AwsKmsAdapter, AzureKeyVaultAdapter, GcpKmsAdapter, Pkcs11Config, Pkcs11HsmAdapter,
    VaultTransitKms,
};
#[cfg(feature = "enterprise")]
use crypshift_policy::{CryptoPolicy, SignedPolicyBundle};
use crypshift_policy::{
    KemKeySet, PolicyEngine, SigningKeySet, encode_base64, encode_base64url,
};

fn assert_no_canary_present(surface_name: &str, haystack: &[u8], forbidden: &[(&str, Vec<u8>)]) {
    for (label, needle) in forbidden {
        assert!(
            needle.len() >= 8,
            "canary '{label}' too short for deterministic substring scan"
        );
        let leaked = haystack.windows(needle.len()).any(|w| w == needle.as_slice());
        assert!(
            !leaked,
            "SECURITY LEAK: canary '{label}' was found inside observable surface '{surface_name}'"
        );
    }
}

fn register_secret_encodings(out: &mut Vec<(&'static str, Vec<u8>)>, label: &'static str, raw: &[u8]) {
    out.push((label, raw.to_vec()));
    out.push((label, hex::encode(raw).into_bytes()));
    out.push((label, hex::encode_upper(raw).into_bytes()));
    out.push((label, encode_base64(raw).into_bytes()));
    out.push((label, encode_base64url(raw).into_bytes()));
}

#[test]
fn canary_zero_secret_leakage_across_debug_errors_http_and_persisted_files() {
    let backend = resolve_backend(BackendKind::Auto).expect("backend");
    let engine = PolicyEngine::default_hybrid().expect("engine");

    let canary_kek_raw = *b"CANARY_SECRET_KEK_32_BYTES_01234";
    let canary_kek = SecretBytes::<32>::new(canary_kek_raw);
    let canary_plaintext = b"CANARY_TOP_SECRET_CUSTOMER_PII_999_88_7777";
    let canary_pin = "CANARY-PKCS11-HSM-PIN-998877";
    let canary_aws_sk = "CANARY-AWS-SECRET-ACCESS-KEY-XYZ987";
    let canary_aws_sts = "CANARY-AWS-STS-SESSION-TOKEN-654321";
    let canary_vault_tok = "hvs.CANARY-VAULT-TRANSIT-TOKEN-7777";
    let canary_gcp_tok = "ya29.CANARY-GCP-BEARER-TOKEN-8888";
    let canary_azure_tok = "eyJ.CANARY-AZURE-BEARER-TOKEN-9999";
    let canary_cp_admin = "CANARY-CP-ADMIN-RBAC-TOKEN-2026-BANK";
    let canary_cp_ingest = "CANARY-CP-INGEST-RBAC-TOKEN-2026-NODE";

    let (kem_pk, kem_sk) = engine.generate_kem_keypair().expect("kem keygen");
    let (sig_pk, sig_sk) = engine.generate_signing_keypair().expect("sig keygen");

    let mut forbidden: Vec<(&'static str, Vec<u8>)> = Vec::new();
    register_secret_encodings(&mut forbidden, "kek_32b", &canary_kek_raw);
    register_secret_encodings(&mut forbidden, "plaintext_pii", canary_plaintext);
    // Secret key bodies (excluding 4-byte public WireHeader)
    // Note: FIPS 203 expanded ML-KEM decapsulation keys embed the public encapsulation key `ek`
    // at `dk_pke_len..dk_pke_len + ek_len`; the secret polynomial `dk_pke` (`[4..1156]`) and
    // implicit-rejection seed `z` (`[len-32..]`) MUST never leak.
    register_secret_encodings(&mut forbidden, "kem_sk_dk_pke", &kem_sk.as_slice()[4..68]);
    register_secret_encodings(
        &mut forbidden,
        "kem_sk_implicit_z",
        &kem_sk.as_slice()[kem_sk.len() - 32..],
    );
    register_secret_encodings(&mut forbidden, "sig_sk_seed", &sig_sk.as_slice()[4..]);

    for (lbl, s) in [
        ("pkcs11_pin", canary_pin),
        ("aws_secret_key", canary_aws_sk),
        ("aws_session_token", canary_aws_sts),
        ("vault_token", canary_vault_tok),
        ("gcp_token", canary_gcp_tok),
        ("azure_token", canary_azure_tok),
        ("cp_admin_token", canary_cp_admin),
        ("cp_ingest_token", canary_cp_ingest),
    ] {
        register_secret_encodings(&mut forbidden, lbl, s.as_bytes());
    }

    // 1. KeySets, Envelopes, Compact Tokens, and Encrypted CSKS/CSSK blobs
    let mut kem_ks = KemKeySet::new();
    let kem_kid = crypshift_policy::KeyId::generate().unwrap();
    kem_ks
        .insert_key(
            kem_kid,
            kem_pk.clone(),
            SecretVec::new(kem_sk.as_slice().to_vec()),
            crypshift_policy::KeyStatus::Primary,
        )
        .unwrap();

    let mut sig_ks = SigningKeySet::new();
    let sig_kid = crypshift_policy::KeyId::generate().unwrap();
    sig_ks
        .insert_key(
            sig_kid,
            sig_pk.clone(),
            SecretVec::new(sig_sk.as_slice().to_vec()),
            crypshift_policy::SigningKeyStatus::Primary,
        )
        .unwrap();

    let envelope = engine
        .seal_envelope_with_keyset(&kem_ks, b"tenant:canary", canary_plaintext)
        .unwrap();
    let csks_bytes = kem_ks.to_sealed_bytes(&canary_kek, backend.as_ref()).unwrap();
    let cssk_bytes = sig_ks.to_sealed_bytes(&canary_kek, backend.as_ref()).unwrap();
    let trust_json = sig_ks.export_public_trust_bundle().to_json_string().unwrap();

    assert_no_canary_present("envelope_v2_ciphertext", &envelope, &forbidden);
    assert_no_canary_present("sealed_csks_blob", &csks_bytes, &forbidden);
    assert_no_canary_present("sealed_cssk_blob", &cssk_bytes, &forbidden);
    assert_no_canary_present("public_trust_bundle_json", trust_json.as_bytes(), &forbidden);

    // 2. Custody Vaults (InMemoryKeyStore, SealedKeyStore, PersistentSealedVault)
    let mut mem_vault = InMemoryKeyStore::new();
    mem_vault
        .store_secret_key("k1", SecretVec::new(kem_sk.as_slice().to_vec()))
        .unwrap();

    let mut sealed_store = SealedKeyStore::new(SecretBytes::<32>::new(canary_kek_raw), backend.clone());
    sealed_store
        .store_secret_key("k1", SecretVec::new(sig_sk.as_slice().to_vec()))
        .unwrap();

    let tmp_vault_path = std::env::temp_dir().join(format!(
        "crypshift_canary_vault_{}.bin",
        kem_kid.to_hex()
    ));
    let _ = std::fs::remove_file(&tmp_vault_path);
    let mut disk_vault = PersistentSealedVault::open_or_create(
        &tmp_vault_path,
        SecretBytes::<32>::new(canary_kek_raw),
        backend.clone(),
    )
    .unwrap();
    disk_vault
        .store_secret_key("k1", SecretVec::new(sig_sk.as_slice().to_vec()))
        .unwrap();
    let raw_vault_disk = std::fs::read(&tmp_vault_path).unwrap();
    let _ = std::fs::remove_file(&tmp_vault_path);
    assert_no_canary_present("persistent_sealed_vault_disk", &raw_vault_disk, &forbidden);

    let core_debug = format!(
        "{canary_kek:?}\n{kem_sk:?}\n{sig_sk:?}\n{kem_ks:?}\n{sig_ks:?}\n\
         {mem_vault:?}\n{sealed_store:?}\n{disk_vault:?}"
    );
    assert_no_canary_present("core_debug_impls", core_debug.as_bytes(), &forbidden);

    #[cfg(feature = "enterprise")]
    {
        // 3. KMS Adapters & Control Plane Debug Formatting
        let aws = AwsKmsAdapter::new(
            "https://kms.us-east-1.amazonaws.com",
            "us-east-1",
            "alias/test",
            "TESTKEYID000",
            canary_aws_sk,
        )
        .with_session_token(canary_aws_sts);
        let gcp = GcpKmsAdapter::new(
            "https://cloudkms.googleapis.com",
            "projects/p/locations/l/keyRings/r/cryptoKeys/k",
            canary_gcp_tok,
        );
        let azure = AzureKeyVaultAdapter::new(
            "https://myvault.vault.azure.net",
            "mykey",
            "v1",
            canary_azure_tok,
        );
        let vault_kms = VaultTransitKms::new("https://vault.internal:8200", "kek", canary_vault_tok);
        let p11_cfg =
            Pkcs11Config::new("/usr/lib/softhsm/libsofthsm2.so", Some(0), "tok", "kek", canary_pin);
        let p11 = Pkcs11HsmAdapter::new(p11_cfg.clone());

        let cp_engine =
            PolicyEngine::new(CryptoPolicy::high_security_l5().validate().unwrap()).unwrap();
        let mut cp_sig_ks = SigningKeySet::new();
        cp_sig_ks.generate_and_set_primary(&cp_engine).unwrap();
        let cp = ControlPlaneServer::new_with_signing_keyset(cp_engine, cp_sig_ks)
            .with_api_tokens(canary_cp_admin, canary_cp_ingest);

        let ent_debug_output =
            format!("{aws:?}\n{gcp:?}\n{azure:?}\n{vault_kms:?}\n{p11_cfg:?}\n{p11:?}\n{cp:?}");
        assert_no_canary_present("enterprise_debug_impls", ent_debug_output.as_bytes(), &forbidden);

        // 4. Control Plane HTTP/HTML/Prometheus/Bundle Responses and Error Paths
        let pub_req = serde_json::to_vec(&PublishPolicyRequest {
            policy_json: serde_json::to_string(&CryptoPolicy::default_hybrid_l3()).unwrap(),
            ttl_secs: 600,
        })
        .unwrap();
        let auth_adm = format!("Bearer {canary_cp_admin}");
        let auth_ing = format!("Bearer {canary_cp_ingest}");

        let (st_pub, _, body_pub) = cp.handle_authenticated_http_request(
            "POST",
            "/api/v1/policies/publish",
            Some(&auth_adm),
            &pub_req,
        );
        assert_eq!(st_pub, 200);
        let _: SignedPolicyBundle = serde_json::from_slice(&body_pub).unwrap();

        let cbom_req = serde_json::to_vec(&CbomIngestRequest {
            node_id: "canary-node-01".into(),
            service_name: "canary-svc".into(),
            active_sequence: 1,
            kem_suite: "x25519-mlkem768".into(),
            sig_suite: "ed25519-mldsa65".into(),
            cbom: serde_json::json!({ "bomFormat": "CycloneDX", "components": [] }),
        })
        .unwrap();
        let _ = cp.handle_authenticated_http_request(
            "POST",
            "/api/v1/cbom/ingest",
            Some(&auth_ing),
            &cbom_req,
        );

        let (_, _, html_body) = cp.handle_http_request("GET", "/", &[]);
        let (_, _, prom_body) = cp.handle_http_request("GET", "/metrics", &[]);
        let (_, _, sum_body) = cp.handle_http_request("GET", "/api/v1/fleet/summary", &[]);
        let (_, _, tb_body) = cp.handle_http_request("GET", "/api/v1/trust-bundle", &[]);
        let (_, _, unauth_body) = cp.handle_authenticated_http_request(
            "POST",
            "/api/v1/policies/publish",
            Some(&auth_ing),
            &pub_req,
        );

        for (name, buf) in [
            ("cp_signed_bundle", &body_pub),
            ("cp_dashboard_html", &html_body),
            ("cp_prometheus_metrics", &prom_body),
            ("cp_fleet_summary", &sum_body),
            ("cp_trust_bundle", &tb_body),
            ("cp_403_error_json", &unauth_body),
        ] {
            assert_no_canary_present(name, buf, &forbidden);
        }
    }

    // 5. Cryptographic Failure Error Messages (wrong KEK, wrong AAD, corrupted tag)
    let wrong_kek = SecretBytes::<32>::new([0x00; 32]);
    let err_wrong_kek = KemKeySet::from_sealed_bytes(&csks_bytes, &wrong_kek, backend.as_ref()).unwrap_err();
    let err_wrong_aad = engine
        .open_envelope_with_keyset(&kem_ks, b"wrong-aad", &envelope)
        .unwrap_err();
    let err_text = format!("{err_wrong_kek} | {err_wrong_kek:?} | {err_wrong_aad} | {err_wrong_aad:?}");
    assert_no_canary_present("error_diagnostics", err_text.as_bytes(), &forbidden);
}
