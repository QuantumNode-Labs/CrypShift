//! @title CrypShift Control Plane & Fleet Dashboard E2E Tests
//! @author CrypShift Contributors
//! @notice Verifies real TCP HTTP/1.1 bundle signing, fleet hot-reload via
//!         `PolicyEngine::reload_signed_bundle`, CycloneDX 1.6 CBOM ingestion,
//!         JSON fleet compliance aggregation, and 7-bit ASCII HTML dashboard rendering.

use crypshift_control_plane::{
    CbomIngestRequest, ControlPlaneServer, FleetSummary, PublishPolicyRequest,
    RevokeRootKeyRequest,
};
use crypshift_core::SecretBytes;
use crypshift_policy::{
    CryptoPolicy, PolicyEngine, PolicyError, PublicTrustBundle, SignedPolicyBundle, SigningKeySet,
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn http_request(addr: &str, method: &str, path: &str, body: Option<&[u8]>) -> (u16, String) {
    http_request_with_auth(addr, method, path, None, body)
}

fn http_request_with_auth(
    addr: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&[u8]>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to control plane");
    let payload = body.unwrap_or(&[]);
    let auth_line = bearer_token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).expect("write headers");
    if !payload.is_empty() {
        stream.write_all(payload).expect("write body");
    }
    stream.flush().expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let text = String::from_utf8(raw).expect("utf8 http response");
    let (hdr, body_str) = text.split_once("\r\n\r\n").expect("http separator");
    let hdr_lower = hdr.to_ascii_lowercase();
    assert!(
        hdr_lower.contains("x-content-type-options: nosniff"),
        "missing X-Content-Type-Options header"
    );
    assert!(
        hdr_lower.contains("x-frame-options: deny"),
        "missing X-Frame-Options header"
    );
    assert!(
        hdr_lower.contains("cache-control: no-store"),
        "missing Cache-Control: no-store header"
    );
    assert!(
        hdr_lower.contains("content-security-policy:"),
        "missing Content-Security-Policy header"
    );
    let status: u16 = hdr
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body_str.to_string())
}

/// @notice Full E2E: publish L5 policy -> fleet reloads signed bundle -> ingest L5 + legacy CBOM -> verify summary & HTML.
#[test]
fn test_control_plane_policy_push_and_cbom_fleet_dashboard() {
    let cp_engine =
        PolicyEngine::new(CryptoPolicy::high_security_l5().validate().unwrap()).expect("cp engine");
    let (root_pk, root_sk) = cp_engine.generate_signing_keypair().expect("root keypair");

    let server = Arc::new(ControlPlaneServer::new(
        cp_engine,
        root_sk.as_slice().to_vec(),
        root_pk.clone(),
        "cp-root-2026",
    ));
    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, handle) = Arc::clone(&server)
        .spawn("127.0.0.1:0", Arc::clone(&shutdown))
        .expect("spawn control plane");
    let addr_str = addr.to_string();

    // 1. Publish a NIST Level 5 hybrid policy via HTTP POST.
    let l5_policy = CryptoPolicy::high_security_l5();
    let publish_req = PublishPolicyRequest {
        policy_json: serde_json::to_string(&l5_policy).unwrap(),
        ttl_secs: 3600,
    };
    let (status, pub_resp) = http_request(
        &addr_str,
        "POST",
        "/api/v1/policies/publish",
        Some(serde_json::to_string(&publish_req).unwrap().as_bytes()),
    );
    assert_eq!(status, 200);
    let published: SignedPolicyBundle = serde_json::from_str(&pub_resp).unwrap();
    assert_eq!(published.sequence, 1);

    // 2. Fleet microservice pulls GET /api/v1/policies/latest and hot-reloads it.
    let (status, latest_resp) = http_request(&addr_str, "GET", "/api/v1/policies/latest", None);
    assert_eq!(status, 200);
    let pulled: SignedPolicyBundle = serde_json::from_str(&latest_resp).unwrap();

    let fleet_engine = PolicyEngine::default_hybrid().expect("fleet engine");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let new_seq = fleet_engine
        .reload_signed_bundle(&pulled, &root_pk, now)
        .expect("fleet reload signed bundle");
    assert_eq!(new_seq, 1);
    assert_eq!(
        fleet_engine.active_policy().unwrap().minimum_nist_level,
        l5_policy.minimum_nist_level
    );

    // 3. Fleet node 1 reports CycloneDX 1.6 CBOM at NIST Level 5.
    let cbom_l5 = CbomIngestRequest {
        node_id: "payments-pod-01".into(),
        service_name: "payments-api".into(),
        active_sequence: new_seq,
        kem_suite: "HybridX25519MlKem1024".into(),
        sig_suite: "HybridEd25519MlDsa87".into(),
        cbom: serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "cryptographic-asset",
                "name": "ML-KEM-1024",
                "cryptoProperties": {
                    "algorithmProperties": { "nistQuantumSecurityLevel": 5 }
                }
            }]
        }),
    };
    let (st1, _) = http_request(
        &addr_str,
        "POST",
        "/api/v1/cbom/ingest",
        Some(serde_json::to_string(&cbom_l5).unwrap().as_bytes()),
    );
    assert_eq!(st1, 200);

    // 4. Fleet node 2 reports legacy RSA-2048 CBOM (NIST Quantum Level 0 -> non-compliant).
    let cbom_legacy = CbomIngestRequest {
        node_id: "legacy-auth-02".into(),
        service_name: "legacy-sso".into(),
        active_sequence: 0,
        kem_suite: "RSA-2048".into(),
        sig_suite: "RSA-PKCS1-SHA256".into(),
        cbom: serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "cryptographic-asset",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "algorithmProperties": { "nistQuantumSecurityLevel": 0 }
                }
            }]
        }),
    };
    let (st2, _) = http_request(
        &addr_str,
        "POST",
        "/api/v1/cbom/ingest",
        Some(serde_json::to_string(&cbom_legacy).unwrap().as_bytes()),
    );
    assert_eq!(st2, 200);

    // 5. Verify fleet summary KPIs and HTML dashboard.
    let (st_sum, sum_body) = http_request(&addr_str, "GET", "/api/v1/fleet/summary", None);
    assert_eq!(st_sum, 200);
    let summary: FleetSummary = serde_json::from_str(&sum_body).unwrap();
    assert_eq!(summary.total_nodes, 2);
    assert_eq!(summary.compliant_l3_l5_nodes, 1);
    assert_eq!(summary.legacy_or_non_compliant_nodes, 1);
    assert!((summary.compliance_percent - 50.0).abs() < 0.01);

    let (st_html, html_body) = http_request(&addr_str, "GET", "/", None);
    assert_eq!(st_html, 200);
    assert!(html_body.is_ascii(), "HTML dashboard must be 7-bit ASCII");
    assert!(html_body.contains("payments-pod-01"));
    assert!(html_body.contains("legacy-auth-02"));
    assert!(html_body.contains("50.0%"));
    assert!(html_body.contains("/metrics"));

    // 5b. Verify Prometheus / OpenMetrics endpoint (/metrics).
    let (st_prom, prom_body) = http_request(&addr_str, "GET", "/metrics", None);
    assert_eq!(st_prom, 200);
    assert!(prom_body.is_ascii(), "Prometheus exposition must be 7-bit ASCII");
    assert!(prom_body.contains("crypshift_fleet_nodes_total 2\n"));
    assert!(prom_body.contains("crypshift_fleet_compliant_nodes 1\n"));
    assert!(prom_body.contains("crypshift_fleet_non_compliant_nodes 1\n"));
    assert!(prom_body.contains("crypshift_fleet_compliance_percent 50.00\n"));
    assert!(prom_body.contains("crypshift_control_plane_policy_sequence 1\n"));
    assert!(prom_body.contains("node_id=\"payments-pod-01\""));
    assert!(prom_body.contains("node_id=\"legacy-auth-02\""));

    // 6. Adversarial: malformed CBOM without CycloneDX bomFormat must be rejected with 400.
    let bad_cbom = serde_json::json!({
        "node_id": "bad-node",
        "service_name": "bad-svc",
        "active_sequence": 0,
        "kem_suite": "X",
        "sig_suite": "Y",
        "cbom": { "bomFormat": "SPDX" }
    });
    let (st_bad, _) = http_request(
        &addr_str,
        "POST",
        "/api/v1/cbom/ingest",
        Some(bad_cbom.to_string().as_bytes()),
    );
    assert_eq!(st_bad, 400);

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("shutdown server");
}

/// @notice Verifies constant-time RBAC Bearer token enforcement (`401`/`403`) and atomic disk persistence
///         preserving monotonic anti-rollback sequence numbers across Control Plane restarts.
#[test]
fn test_control_plane_rbac_auth_and_restart_sequence_persistence() {
    let cp_l5 = CryptoPolicy::high_security_l5().validate().unwrap();
    let cp_engine = PolicyEngine::new(cp_l5.clone()).expect("cp engine");
    let (root_pk, root_sk) = cp_engine.generate_signing_keypair().expect("root keypair");

    let state_dir = std::env::temp_dir().join(format!(
        "crypshift_cp_state_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let state_path = state_dir.join("control_plane_state.json");

    let admin_tok = "cp-admin-secret-token-2026";
    let ingest_tok = "cp-ingest-node-token-2026";

    let l3_req = PublishPolicyRequest {
        policy_json: serde_json::to_string(&CryptoPolicy::default_hybrid_l3()).unwrap(),
        ttl_secs: 3600,
    };
    let l3_body = serde_json::to_vec(&l3_req).unwrap();

    let fleet_engine = PolicyEngine::default_hybrid().expect("fleet engine");

    // --- Instance 1: publish seq 1 + ingest CBOM, then shut down ---
    {
        let srv1 = Arc::new(
            ControlPlaneServer::new(
                PolicyEngine::new(cp_l5).unwrap(),
                root_sk.as_slice().to_vec(),
                root_pk.clone(),
                "cp-root-2026",
            )
            .with_api_tokens(admin_tok, ingest_tok)
            .with_persistence_path(&state_path)
            .expect("persistence init"),
        );
        let shutdown1 = Arc::new(AtomicBool::new(false));
        let (addr1, handle1) = Arc::clone(&srv1)
            .spawn("127.0.0.1:0", Arc::clone(&shutdown1))
            .expect("spawn srv1");
        let addr1_str = addr1.to_string();

        // Missing token -> 401 Unauthorized
        let (st_no_auth, _) =
            http_request_with_auth(&addr1_str, "POST", "/api/v1/policies/publish", None, Some(&l3_body));
        assert_eq!(st_no_auth, 401);

        // Wrong token -> 401 Unauthorized
        let (st_bad_tok, _) = http_request_with_auth(
            &addr1_str,
            "POST",
            "/api/v1/policies/publish",
            Some("wrong-token"),
            Some(&l3_body),
        );
        assert_eq!(st_bad_tok, 401);

        // Valid ingest_token attempting admin publish -> 403 Forbidden
        let (st_forbidden, _) = http_request_with_auth(
            &addr1_str,
            "POST",
            "/api/v1/policies/publish",
            Some(ingest_tok),
            Some(&l3_body),
        );
        assert_eq!(st_forbidden, 403);

        // Valid admin_token publishing seq 1 -> 200 OK
        let (st_ok, resp1) = http_request_with_auth(
            &addr1_str,
            "POST",
            "/api/v1/policies/publish",
            Some(admin_tok),
            Some(&l3_body),
        );
        assert_eq!(st_ok, 200);
        let bundle1: SignedPolicyBundle = serde_json::from_str(&resp1).unwrap();
        assert_eq!(bundle1.sequence, 1);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(
            fleet_engine
                .reload_signed_bundle(&bundle1, &root_pk, now)
                .expect("reload seq 1"),
            1
        );

        // Ingest CBOM: missing token -> 401, ingest_token -> 200 OK
        let cbom_payload = serde_json::to_vec(&CbomIngestRequest {
            node_id: "edge-gateway-01".into(),
            service_name: "edge-proxy".into(),
            active_sequence: 1,
            kem_suite: "HybridX25519MlKem768".into(),
            sig_suite: "HybridEd25519MlDsa65".into(),
            cbom: serde_json::json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": []
            }),
        })
        .unwrap();

        let (st_cbom_unauth, _) =
            http_request_with_auth(&addr1_str, "POST", "/api/v1/cbom/ingest", None, Some(&cbom_payload));
        assert_eq!(st_cbom_unauth, 401);

        let (st_cbom_ok, _) = http_request_with_auth(
            &addr1_str,
            "POST",
            "/api/v1/cbom/ingest",
            Some(ingest_tok),
            Some(&cbom_payload),
        );
        assert_eq!(st_cbom_ok, 200);

        shutdown1.store(true, Ordering::Relaxed);
        handle1.join().expect("join srv1");
    }

    // --- Instance 2: restart from disk state_path and verify monotonic seq = 2 ---
    {
        let srv2 = Arc::new(
            ControlPlaneServer::new(
                cp_engine,
                root_sk.as_slice().to_vec(),
                root_pk.clone(),
                "cp-root-2026",
            )
            .with_api_tokens(admin_tok, ingest_tok)
            .with_persistence_path(&state_path)
            .expect("reload persisted state"),
        );
        let shutdown2 = Arc::new(AtomicBool::new(false));
        let (addr2, handle2) = Arc::clone(&srv2)
            .spawn("127.0.0.1:0", Arc::clone(&shutdown2))
            .expect("spawn srv2");
        let addr2_str = addr2.to_string();

        // Fleet summary and latest bundle survived restart
        let (st_sum, sum_body) = http_request(&addr2_str, "GET", "/api/v1/fleet/summary", None);
        assert_eq!(st_sum, 200);
        let summary: FleetSummary = serde_json::from_str(&sum_body).unwrap();
        assert_eq!(summary.total_nodes, 1);
        assert_eq!(summary.latest_policy_sequence, Some(1));

        // Next published policy MUST receive sequence = 2 so fleet anti-rollback succeeds
        let l5_req = PublishPolicyRequest {
            policy_json: serde_json::to_string(&CryptoPolicy::high_security_l5()).unwrap(),
            ttl_secs: 3600,
        };
        let (st_pub2, resp2) = http_request_with_auth(
            &addr2_str,
            "POST",
            "/api/v1/policies/publish",
            Some(admin_tok),
            Some(serde_json::to_string(&l5_req).unwrap().as_bytes()),
        );
        assert_eq!(st_pub2, 200);
        let bundle2: SignedPolicyBundle = serde_json::from_str(&resp2).unwrap();
        assert_eq!(bundle2.sequence, 2);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(
            fleet_engine
                .reload_signed_bundle(&bundle2, &root_pk, now)
                .expect("reload seq 2 after CP restart"),
            2
        );

        shutdown2.store(true, Ordering::Relaxed);
        handle2.join().expect("join srv2");
    }

    let _ = std::fs::remove_dir_all(&state_dir);
}

/// @notice E2E verification of zero-downtime Control Plane root signing key rotation (`SigningKeySet`),
///         `GET /api/v1/trust-bundle`, `POST /api/v1/keys/rotate`, `POST /api/v1/keys/revoke`,
///         and atomic `root.cssk` disk persistence surviving a full Control Plane restart!
#[test]
fn test_control_plane_root_signing_key_rotation_and_trust_bundle_reload() {
    let cp_policy = CryptoPolicy::high_security_l5().validate().unwrap();
    let cp_engine = PolicyEngine::new(cp_policy.clone()).expect("cp engine");
    let mut root_ks = SigningKeySet::new();
    let old_root_kid = root_ks
        .generate_and_set_primary(&cp_engine)
        .expect("initial root key");

    let dir = std::env::temp_dir().join(format!(
        "crypshift_cp_cssk_rot_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cssk_path = dir.join("root.cssk");
    let state_path = dir.join("state.json");
    let kek_raw = [0x9Bu8; 32];
    root_ks
        .save_sealed_auto(&cssk_path, &kek_raw)
        .expect("initial root.cssk save");

    let admin_tok = "cp-admin-rotate-token-2026";
    let ingest_tok = "cp-ingest-rotate-token-2026";

    let server = Arc::new(
        ControlPlaneServer::new_with_signing_keyset(cp_engine, root_ks)
            .with_api_tokens(admin_tok, ingest_tok)
            .with_persistence_path(&state_path)
            .expect("state persistence")
            .with_root_cssk_persistence(&cssk_path, SecretBytes::new(kek_raw)),
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, handle) = Arc::clone(&server)
        .spawn("127.0.0.1:0", Arc::clone(&shutdown))
        .expect("spawn cp");
    let addr_str = addr.to_string();

    // 1. Publish seq = 1 signed by old_root_kid.
    let pub_l3 = PublishPolicyRequest {
        policy_json: serde_json::to_string(&CryptoPolicy::default_hybrid_l3()).unwrap(),
        ttl_secs: 3600,
    };
    let (st1, body1) = http_request_with_auth(
        &addr_str,
        "POST",
        "/api/v1/policies/publish",
        Some(admin_tok),
        Some(serde_json::to_string(&pub_l3).unwrap().as_bytes()),
    );
    assert_eq!(st1, 200);
    let bundle1: SignedPolicyBundle = serde_json::from_str(&body1).unwrap();
    assert_eq!(bundle1.sequence, 1);
    assert_eq!(bundle1.issuer_kid, old_root_kid.to_hex());

    // 2. Unauthorized / ingest-role rotation attempts must fail with 401 / 403.
    let (st_unauth, _) =
        http_request_with_auth(&addr_str, "POST", "/api/v1/keys/rotate", None, None);
    assert_eq!(st_unauth, 401);
    let (st_forbid, _) =
        http_request_with_auth(&addr_str, "POST", "/api/v1/keys/rotate", Some(ingest_tok), None);
    assert_eq!(st_forbid, 403);

    // 3. Rotate Control Plane root signing key via POST /api/v1/keys/rotate (atomically persists root.cssk!).
    let (st_rot, rot_body) =
        http_request_with_auth(&addr_str, "POST", "/api/v1/keys/rotate", Some(admin_tok), None);
    assert_eq!(st_rot, 200);
    let rot_json: serde_json::Value = serde_json::from_str(&rot_body).unwrap();
    let new_kid_hex = rot_json["new_primary_key_id"].as_str().unwrap().to_string();
    assert_ne!(new_kid_hex, old_root_kid.to_hex());

    // 4. Publish seq = 2 signed by the new primary root key.
    let pub_l5 = PublishPolicyRequest {
        policy_json: serde_json::to_string(&CryptoPolicy::high_security_l5()).unwrap(),
        ttl_secs: 3600,
    };
    let (st2, body2) = http_request_with_auth(
        &addr_str,
        "POST",
        "/api/v1/policies/publish",
        Some(admin_tok),
        Some(serde_json::to_string(&pub_l5).unwrap().as_bytes()),
    );
    assert_eq!(st2, 200);
    let bundle2: SignedPolicyBundle = serde_json::from_str(&body2).unwrap();
    assert_eq!(bundle2.sequence, 2);
    assert_eq!(bundle2.issuer_kid, new_kid_hex);

    // Shut down Instance 1 and restart Instance 2 strictly from persisted `root.cssk` + `state.json`!
    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("join cp1");

    let reloaded_root_ks =
        SigningKeySet::load_sealed_auto(&cssk_path, &kek_raw).expect("reload rotated root.cssk");
    assert_eq!(
        reloaded_root_ks.primary_key_id().unwrap().to_hex(),
        new_kid_hex,
        "rotated primary root key MUST survive disk restart"
    );

    let server2 = Arc::new(
        ControlPlaneServer::new_with_signing_keyset(
            PolicyEngine::new(cp_policy).unwrap(),
            reloaded_root_ks,
        )
        .with_api_tokens(admin_tok, ingest_tok)
        .with_persistence_path(&state_path)
        .expect("reload state.json")
        .with_root_cssk_persistence(&cssk_path, SecretBytes::new(kek_raw)),
    );
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let (addr2, handle2) = Arc::clone(&server2)
        .spawn("127.0.0.1:0", Arc::clone(&shutdown2))
        .expect("spawn cp2");
    let addr2_str = addr2.to_string();

    // 5. Fetch GET /api/v1/trust-bundle from restarted instance and verify fleet accepts BOTH seq = 1 & seq = 2!
    let (st_tb, tb_body) = http_request(&addr2_str, "GET", "/api/v1/trust-bundle", None);
    assert_eq!(st_tb, 200);
    let trust_bundle = PublicTrustBundle::from_json_str(&tb_body).expect("parse trust bundle");
    assert_eq!(trust_bundle.keys.len(), 2);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let fleet_engine = PolicyEngine::default_hybrid().expect("fleet engine");
    assert_eq!(
        fleet_engine
            .reload_signed_bundle_with_trust_bundle(&bundle1, &trust_bundle, now)
            .expect("reload seq 1 via VerifyOnly root key"),
        1
    );
    assert_eq!(
        fleet_engine
            .reload_signed_bundle_with_trust_bundle(&bundle2, &trust_bundle, now)
            .expect("reload seq 2 via Primary root key"),
        2
    );

    // 6. Revoke retired old_root_kid via authenticated HTTP POST /api/v1/keys/revoke and verify persistence!
    let rev_body = serde_json::to_vec(&RevokeRootKeyRequest {
        key_id: old_root_kid.to_hex(),
    })
    .unwrap();
    assert_eq!(
        http_request_with_auth(&addr2_str, "POST", "/api/v1/keys/revoke", None, Some(&rev_body)).0,
        401
    );
    assert_eq!(
        http_request_with_auth(
            &addr2_str,
            "POST",
            "/api/v1/keys/revoke",
            Some(admin_tok),
            Some(&rev_body)
        )
        .0,
        200
    );

    let (_, tb_after_revoke_body) = http_request(&addr2_str, "GET", "/api/v1/trust-bundle", None);
    let trust_after_revoke =
        PublicTrustBundle::from_json_str(&tb_after_revoke_body).expect("parse revoked bundle");

    let fresh_fleet_engine = PolicyEngine::default_hybrid().expect("fresh fleet engine");
    let err = fresh_fleet_engine
        .reload_signed_bundle_with_trust_bundle(&bundle1, &trust_after_revoke, now)
        .expect_err("revoked root key must be rejected");
    assert!(
        matches!(err, PolicyError::KeyRevoked { .. }),
        "expected KeyRevoked, got: {err:?}"
    );
    assert_eq!(
        fresh_fleet_engine
            .reload_signed_bundle_with_trust_bundle(&bundle2, &trust_after_revoke, now)
            .expect("seq 2 signed by active root key still succeeds"),
        2
    );

    shutdown2.store(true, Ordering::Relaxed);
    handle2.join().expect("join cp2");

    // Verify revoked status was persisted to `root.cssk` on disk as well!
    let disk_after_revoke = SigningKeySet::load_sealed_auto(&cssk_path, &kek_raw).unwrap();
    assert_eq!(
        disk_after_revoke.status(old_root_kid),
        Some(crypshift_policy::SigningKeyStatus::Revoked)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
