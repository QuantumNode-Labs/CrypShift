//! @title Enterprise KMS & Native PKCS#11 HSM Cryptographic Conformance Suite
//! @author CrypShift Contributors
//! @notice Verifies `VaultTransitKms`, `AwsKmsAdapter`, `GcpKmsAdapter`, `AzureKeyVaultAdapter`,
//!         and native OASIS PKCS#11 v2.40 `Pkcs11HsmAdapter` (`libsofthsm2.so` C-ABI) against
//!         real cryptographic protocol conformance verifiers:
//!         - Real `AES-256-GCM` authenticated KEK wrapping & tamper rejection for Vault Transit & GCP KMS
//!         - Real AWS SigV4 `AWS4-HMAC-SHA256` canonical request & derived signing-key verification + `AES-256-GCM`
//!         - Real 2048-bit `RSA-OAEP-SHA256` encryption & decryption for Azure Key Vault REST 7.4
//!         - Real `rustls` TLS 1.3 X.509 CA chain verification + chunked HTTP/1.1 + remote cleartext HTTP rejection
//!         - Real OASIS PKCS#11 v2.40 C-ABI (`C_InitToken`, `C_InitPIN`, `C_GenerateKey`, `C_Encrypt`/`C_Decrypt`
//!           `CKM_AES_GCM`, and `C_WrapKey`/`C_UnwrapKey` `CKM_AES_KEY_WRAP_PAD`) against SoftHSMv2.

use crypshift_core::{
    AeadPort, AeadSuite, CryptoBackend, KeyCustodyPort, KmsWrapPort, LegacyRsaOaepAlgorithm,
    SecretBytes, SecretVec, backends::rustcrypto::RustCryptoBackend, decrypt_legacy_rsa_oaep,
};
use crypshift_kms::{
    AwsKmsAdapter, AzureKeyVaultAdapter, GcpKmsAdapter, KmsWrappedVault, Pkcs11Config,
    Pkcs11HsmAdapter, Pkcs11Mechanism, VaultTransitKms, load_kem_keyset_with_kms,
    save_kem_keyset_with_kms,
};
use crypshift_policy::{
    KemKeySet, PolicyEngine, decode_base64, decode_base64url, encode_base64, encode_base64url,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

struct RawHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn spawn_conformance_http_server(
    expected_requests: usize,
    handler: impl Fn(&RawHttpRequest) -> (u16, String) + Send + 'static,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback conformance port");
    let addr = listener.local_addr().expect("local addr");
    let endpoint = format!("http://{addr}");

    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().expect("accept KMS client");
            let req = read_http_request(&mut stream).expect("valid HTTP/1.1 request");
            let (status, resp_body) = handler(&req);
            let reason = if status < 400 { "OK" } else { "Bad Request" };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write response");
        }
    });

    (endpoint, handle)
}

fn read_http_request<R: Read>(stream: &mut R) -> Option<RawHttpRequest> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut expected_len = 0usize;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let hdr = String::from_utf8_lossy(&raw[..pos]);
                for line in hdr.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            expected_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if raw.len() >= end + expected_len {
                break;
            }
        }
    }

    let end = header_end?;
    let hdr_str = std::str::from_utf8(&raw[..end - 4]).ok()?;
    let mut lines = hdr_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = raw[end..end + expected_len].to_vec();
    Some(RawHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn aes256_gcm_wrap(master: &SecretBytes<32>, aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let backend = RustCryptoBackend;
    let mut nonce = [0u8; AeadSuite::NONCE_LEN];
    getrandom::getrandom(&mut nonce).expect("csprng");
    let ct = backend
        .seal(AeadSuite::Aes256Gcm, master, &nonce, aad, pt)
        .expect("aes-256-gcm seal");
    let mut out = Vec::with_capacity(AeadSuite::NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn aes256_gcm_unwrap(master: &SecretBytes<32>, aad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < AeadSuite::NONCE_LEN + 16 {
        return None;
    }
    let (n_slice, ct) = blob.split_at(AeadSuite::NONCE_LEN);
    let mut nonce = [0u8; AeadSuite::NONCE_LEN];
    nonce.copy_from_slice(n_slice);
    let backend = RustCryptoBackend;
    backend
        .open(AeadSuite::Aes256Gcm, master, &nonce, aad, ct)
        .ok()
        .map(|s| s.as_slice().to_vec())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// @notice Recomputes the full AWS SigV4 `AWS4-HMAC-SHA256` canonical request digest and 4-stage
///         HMAC signing key on the conformance server to cryptographically authenticate the client.
fn verify_aws_sigv4_request(
    req: &RawHttpRequest,
    expected_access_key: &str,
    secret_access_key: &str,
    expected_region: &str,
    expected_service: &str,
) -> bool {
    let auth = match req.headers.get("authorization") {
        Some(a) => a,
        None => return false,
    };
    let rest = match auth.strip_prefix("AWS4-HMAC-SHA256 ") {
        Some(r) => r,
        None => return false,
    };
    let mut cred_val = None;
    let mut signed_hdrs_val = None;
    let mut sig_val = None;
    for part in rest.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("Credential=") {
            cred_val = Some(v);
        } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
            signed_hdrs_val = Some(v);
        } else if let Some(v) = p.strip_prefix("Signature=") {
            sig_val = Some(v);
        }
    }
    let (cred, signed_hdrs, provided_sig) = match (cred_val, signed_hdrs_val, sig_val) {
        (Some(c), Some(s), Some(g)) => (c, s, g),
        _ => return false,
    };

    let amz_date = match req.headers.get("x-amz-date") {
        Some(d) if d.len() == 16 && d.ends_with('Z') => d,
        _ => return false,
    };
    let date_stamp = &amz_date[..8];
    let expected_scope = format!("{date_stamp}/{expected_region}/{expected_service}/aws4_request");
    let expected_cred = format!("{expected_access_key}/{expected_scope}");
    if cred != expected_cred {
        return false;
    }

    let mut canonical_headers = String::new();
    for h_name in signed_hdrs.split(';') {
        let val = match req.headers.get(h_name) {
            Some(v) => v,
            None => return false,
        };
        canonical_headers.push_str(h_name);
        canonical_headers.push(':');
        canonical_headers.push_str(val);
        canonical_headers.push('\n');
    }
    let payload_hash = hex_lower(&Sha256::digest(&req.body));
    let canonical_request = format!(
        "{}\n{}\n\n{canonical_headers}\n{signed_hdrs}\n{payload_hash}",
        req.method, req.path
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{expected_scope}\n{}",
        hex_lower(&Sha256::digest(canonical_request.as_bytes()))
    );

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256_bytes(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_bytes(&k_date, expected_region.as_bytes());
    let k_service = hmac_sha256_bytes(&k_region, expected_service.as_bytes());
    let k_signing = hmac_sha256_bytes(&k_service, b"aws4_request");
    let expected_sig = hex_lower(&hmac_sha256_bytes(&k_signing, string_to_sign.as_bytes()));

    expected_sig == provided_sig
}

/// @notice Verifies remote cleartext `http://` endpoints are strictly rejected before any network I/O.
#[test]
fn test_remote_cleartext_http_endpoints_are_rejected() {
    let kek = SecretBytes::new([0x11u8; 32]);
    let remote_vault = VaultTransitKms::new("http://vault.corp.internal:8200", "kek", "tok");
    assert!(remote_vault.wrap_kek(&kek).is_err());

    let remote_aws = AwsKmsAdapter::new(
        "http://kms.us-east-1.amazonaws.com",
        "us-east-1",
        "alias/k",
        "AKIA0000000000000000",
        "secret",
    );
    assert!(remote_aws.wrap_kek(&kek).is_err());

    let remote_gcp = GcpKmsAdapter::new(
        "http://cloudkms.googleapis.com",
        "projects/p/locations/l/keyRings/r/cryptoKeys/k",
        "tok",
    );
    assert!(remote_gcp.wrap_kek(&kek).is_err());

    let remote_az =
        AzureKeyVaultAdapter::new("http://corp.vault.azure.net", "kek", "v1", "tok");
    assert!(remote_az.wrap_kek(&kek).is_err());
}

/// @notice Verifies HashiCorp Vault Transit `/encrypt` and `/decrypt` with real AES-256-GCM
///         authenticated KEK encryption, at-rest confidentiality, and tamper rejection.
#[test]
fn test_vault_transit_aes256_gcm_conformance_and_sealed_vault() {
    let transit_root_key = SecretBytes::new([0xA5u8; 32]);
    let key_aad = b"vault-transit:prod/crypto:transit-pqc:crypshift-kek";

    let (endpoint, handle) = spawn_conformance_http_server(3, move |req| {
        if req.headers.get("x-vault-token").map(String::as_str) != Some("hvs.prod-conformance-tok")
            || req.headers.get("x-vault-namespace").map(String::as_str) != Some("prod/crypto")
        {
            return (403, r#"{"errors":["permission denied"]}"#.to_string());
        }
        let v: serde_json::Value = serde_json::from_slice(&req.body).expect("json body");
        if req.path == "/v1/transit-pqc/encrypt/crypshift-kek" {
            let pt_b64 = v["plaintext"].as_str().expect("plaintext b64");
            let raw_kek = decode_base64(pt_b64).expect("valid base64 plaintext");
            assert_eq!(raw_kek.len(), 32);
            let sealed = aes256_gcm_wrap(&transit_root_key, key_aad, &raw_kek);
            let token = format!("vault:v1:{}", encode_base64(&sealed));
            (
                200,
                serde_json::json!({ "data": { "ciphertext": token } }).to_string(),
            )
        } else if req.path == "/v1/transit-pqc/decrypt/crypshift-kek" {
            let ct_tok = v["ciphertext"].as_str().expect("ciphertext token");
            let b64 = match ct_tok.strip_prefix("vault:v1:") {
                Some(s) => s,
                None => return (400, r#"{"errors":["invalid ciphertext prefix"]}"#.to_string()),
            };
            let blob = match decode_base64(b64) {
                Ok(b) => b,
                Err(_) => return (400, r#"{"errors":["corrupt base64"]}"#.to_string()),
            };
            match aes256_gcm_unwrap(&transit_root_key, key_aad, &blob) {
                Some(pt) => (
                    200,
                    serde_json::json!({ "data": { "plaintext": encode_base64(&pt) } }).to_string(),
                ),
                None => (
                    400,
                    r#"{"errors":["AES-256-GCM authentication failed"]}"#.to_string(),
                ),
            }
        } else {
            (404, "{}".to_string())
        }
    });

    let kms = VaultTransitKms::new(&endpoint, "crypshift-kek", "hvs.prod-conformance-tok")
        .with_mount("transit-pqc")
        .with_namespace("prod/crypto");

    let dir = std::env::temp_dir().join(format!(
        "crypshift_kms_vault_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let vault_path = dir.join("keys.vault");
    let env_path = PathBuf::from(format!("{}.kek.kms", vault_path.display()));
    let backend: Arc<dyn CryptoBackend> = Arc::new(RustCryptoBackend);

    {
        let mut kv =
            KmsWrappedVault::open_or_create_with_kms(&vault_path, &kms, Arc::clone(&backend))
                .expect("create KMS-wrapped vault");
        kv.store_secret_key(
            "ml-dsa-65-sk",
            SecretVec::new(b"top-secret-pqc-key-material".to_vec()),
        )
        .expect("store secret");
    }

    // Re-open from disk: unwraps KEK via real AES-256-GCM Vault Transit verification.
    let kv2 = KmsWrappedVault::open_or_create_with_kms(&vault_path, &kms, Arc::clone(&backend))
        .expect("reopen KMS-wrapped vault");
    kv2.with_secret_key("ml-dsa-65-sk", |sk| {
        assert_eq!(sk, b"top-secret-pqc-key-material");
        Ok(())
    })
    .expect("load secret");

    // Corrupting 1 bit of the AES-256-GCM wrapped KEK inside `.kek.kms` MUST fail Vault authentication!
    let env_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&env_path).unwrap()).unwrap();
    let wrapped_token = String::from_utf8(
        decode_base64(env_json["wrapped_kek_b64"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let mut raw_gcm = decode_base64(wrapped_token.strip_prefix("vault:v1:").unwrap()).unwrap();
    let last = raw_gcm.len() - 1;
    raw_gcm[last] ^= 0x01;
    let tampered_token = format!("vault:v1:{}", encode_base64(&raw_gcm));
    let mut bad_env = env_json;
    bad_env["wrapped_kek_b64"] = serde_json::json!(encode_base64(tampered_token.as_bytes()));
    std::fs::write(&env_path, serde_json::to_vec(&bad_env).unwrap()).unwrap();

    assert!(KmsWrappedVault::open_or_create_with_kms(&vault_path, &kms, backend).is_err());

    handle.join().expect("vault conformance server");
    let _ = std::fs::remove_dir_all(&dir);
}

/// @notice Cryptographically verifies full AWS SigV4 `HMAC-SHA256` request signing (including rejection
///         of wrong IAM secret keys) and real `AES-256-GCM` CMK encryption/decryption bound to `KeyId`.
#[test]
fn test_aws_kms_sigv4_hmac_verification_and_aes256_gcm_wrapping() {
    let cmk_key = SecretBytes::new([0x6Bu8; 32]);
    let iam_access_key = "AKIAIOSFODNN7EXAMPLE";
    let iam_secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    let (endpoint, handle) = spawn_conformance_http_server(3, move |req| {
        if req.headers.get("x-amz-security-token").map(String::as_str) != Some("sts-session-v1") {
            return (
                400,
                r#"{"__type":"UnrecognizedClientException"}"#.to_string(),
            );
        }
        if !verify_aws_sigv4_request(req, iam_access_key, iam_secret_key, "us-east-1", "kms") {
            return (
                400,
                r#"{"__type":"InvalidSignatureException","message":"SigV4 HMAC mismatch"}"#
                    .to_string(),
            );
        }
        let target = req
            .headers
            .get("x-amz-target")
            .map(String::as_str)
            .unwrap_or("");
        let v: serde_json::Value = serde_json::from_slice(&req.body).expect("aws json");
        let key_id = v["KeyId"].as_str().unwrap_or("");
        if key_id != "alias/crypshift-master" {
            return (400, r#"{"__type":"NotFoundException"}"#.to_string());
        }
        let aad = format!("aws-kms:us-east-1:{key_id}");

        if target == "TrentService.Encrypt" {
            let pt = decode_base64(v["Plaintext"].as_str().expect("Plaintext")).expect("b64");
            let ct_blob = aes256_gcm_wrap(&cmk_key, aad.as_bytes(), &pt);
            (
                200,
                serde_json::json!({ "CiphertextBlob": encode_base64(&ct_blob) }).to_string(),
            )
        } else if target == "TrentService.Decrypt" {
            let ct_blob =
                decode_base64(v["CiphertextBlob"].as_str().expect("CiphertextBlob")).expect("b64");
            match aes256_gcm_unwrap(&cmk_key, aad.as_bytes(), &ct_blob) {
                Some(pt) => (
                    200,
                    serde_json::json!({ "Plaintext": encode_base64(&pt) }).to_string(),
                ),
                None => (
                    400,
                    r#"{"__type":"InvalidCiphertextException"}"#.to_string(),
                ),
            }
        } else {
            (400, "{}".to_string())
        }
    });

    let aws_valid = AwsKmsAdapter::new(
        &endpoint,
        "us-east-1",
        "alias/crypshift-master",
        iam_access_key,
        iam_secret_key,
    )
    .with_session_token("sts-session-v1");

    let kek = SecretBytes::new([0x42u8; 32]);
    let wrapped = aws_valid.wrap_kek(&kek).expect("aws wrap");
    assert_ne!(wrapped.as_slice(), kek.as_slice());
    let unwrapped = aws_valid.unwrap_kek(&wrapped).expect("aws unwrap");
    assert_eq!(unwrapped.as_slice(), kek.as_slice());

    // Wrong IAM secret key MUST fail cryptographic SigV4 HMAC verification on the server!
    let aws_bad_sig = AwsKmsAdapter::new(
        &endpoint,
        "us-east-1",
        "alias/crypshift-master",
        iam_access_key,
        "WRONG-IAM-SECRET-KEY-MUST-FAIL-SIGV4",
    )
    .with_session_token("sts-session-v1");
    assert!(aws_bad_sig.unwrap_kek(&wrapped).is_err());

    handle.join().expect("aws conformance thread");
}

/// @notice Verifies GCP Cloud KMS (real `AES-256-GCM`) and Azure Key Vault 7.4 (real 2048-bit
///         `RSA-OAEP-SHA256` via OpenSSL + `crypshift-core::decrypt_legacy_rsa_oaep`).
#[test]
fn test_gcp_aes256_gcm_and_azure_rsa_oaep_256_conformance() {
    let gcp_master = SecretBytes::new([0x3Du8; 32]);
    let resource = "projects/p/locations/global/keyRings/r/cryptoKeys/k";
    let (gcp_ep, gcp_h) = spawn_conformance_http_server(2, move |req| {
        if req.headers.get("authorization").map(String::as_str) != Some("Bearer gcp-oauth-tok") {
            return (401, "{}".to_string());
        }
        let v: serde_json::Value = serde_json::from_slice(&req.body).expect("gcp json");
        let aad = b"projects/p/locations/global/keyRings/r/cryptoKeys/k";
        if req.path.ends_with(":encrypt") {
            let pt = decode_base64(v["plaintext"].as_str().unwrap()).unwrap();
            let ct = aes256_gcm_wrap(&gcp_master, aad, &pt);
            (
                200,
                serde_json::json!({ "ciphertext": encode_base64(&ct) }).to_string(),
            )
        } else if req.path.ends_with(":decrypt") {
            let ct = decode_base64(v["ciphertext"].as_str().unwrap()).unwrap();
            match aes256_gcm_unwrap(&gcp_master, aad, &ct) {
                Some(pt) => (
                    200,
                    serde_json::json!({ "plaintext": encode_base64(&pt) }).to_string(),
                ),
                None => (400, "{}".to_string()),
            }
        } else {
            (404, "{}".to_string())
        }
    });

    let gcp = GcpKmsAdapter::new(&gcp_ep, resource, "gcp-oauth-tok");
    let kek = SecretBytes::new([0x99u8; 32]);
    let wrapped = gcp.wrap_kek(&kek).expect("gcp wrap");
    assert_eq!(wrapped.len(), 12 + 32 + 16);
    let unwrapped = gcp.unwrap_kek(&wrapped).expect("gcp unwrap");
    assert_eq!(unwrapped.as_slice(), kek.as_slice());
    gcp_h.join().expect("gcp conformance");

    // Azure Key Vault REST 7.4 conformance server backed by real 2048-bit RSA-OAEP-SHA256!
    let dir = std::env::temp_dir().join(format!(
        "crypshift_az_rsa_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let rsa_priv_pem = dir.join("az_rsa_priv.pem");
    let rsa_priv_der = dir.join("az_rsa_priv.der");
    let rsa_pub_pem = dir.join("az_rsa_pub.pem");

    let gen_ok = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            rsa_priv_pem.to_str().unwrap(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(gen_ok, "openssl RSA-2048 keygen must succeed");
    assert!(
        Command::new("openssl")
            .args([
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                rsa_priv_pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                rsa_priv_der.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("openssl")
            .args([
                "pkey",
                "-in",
                rsa_priv_pem.to_str().unwrap(),
                "-pubout",
                "-out",
                rsa_pub_pem.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let pkcs8_der = std::fs::read(&rsa_priv_der).unwrap();
    let pub_pem_path = rsa_pub_pem.clone();
    let work_dir = dir.clone();

    let (az_ep, az_h) = spawn_conformance_http_server(2, move |req| {
        if req.headers.get("authorization").map(String::as_str) != Some("Bearer az-entra-tok") {
            return (401, "{}".to_string());
        }
        let v: serde_json::Value = serde_json::from_slice(&req.body).expect("az json");
        assert_eq!(v["alg"], "RSA-OAEP-256");
        let val_str = v["value"].as_str().unwrap();

        if req.path == "/keys/crypshift-hsm-kek/v1/wrapkey?api-version=7.4" {
            let raw_kek = decode_base64url(val_str).expect("base64url kek");
            assert_eq!(raw_kek.len(), 32);
            let pt_file = work_dir.join("kek.pt");
            let ct_file = work_dir.join("kek.ct");
            std::fs::write(&pt_file, &raw_kek).unwrap();
            let ok = Command::new("openssl")
                .args([
                    "pkeyutl",
                    "-encrypt",
                    "-pubin",
                    "-inkey",
                    pub_pem_path.to_str().unwrap(),
                    "-in",
                    pt_file.to_str().unwrap(),
                    "-out",
                    ct_file.to_str().unwrap(),
                    "-pkeyopt",
                    "rsa_padding_mode:oaep",
                    "-pkeyopt",
                    "rsa_oaep_md:sha256",
                    "-pkeyopt",
                    "rsa_mgf1_md:sha256",
                ])
                .status()
                .unwrap()
                .success();
            let _ = std::fs::remove_file(&pt_file);
            assert!(ok, "openssl RSA-OAEP-256 encrypt");
            let rsa_ct = std::fs::read(&ct_file).unwrap();
            let _ = std::fs::remove_file(&ct_file);
            assert_eq!(rsa_ct.len(), 256);
            (
                200,
                serde_json::json!({ "value": encode_base64url(&rsa_ct) }).to_string(),
            )
        } else if req.path == "/keys/crypshift-hsm-kek/v1/unwrapkey?api-version=7.4" {
            let rsa_ct = decode_base64url(val_str).expect("base64url rsa ct");
            match decrypt_legacy_rsa_oaep(
                LegacyRsaOaepAlgorithm::RsaOaepSha256,
                &pkcs8_der,
                None,
                &rsa_ct,
            ) {
                Ok(pt) => (
                    200,
                    serde_json::json!({ "value": encode_base64url(pt.as_slice()) }).to_string(),
                ),
                Err(_) => (400, "{}".to_string()),
            }
        } else {
            (404, "{}".to_string())
        }
    });

    let azure = AzureKeyVaultAdapter::new(&az_ep, "crypshift-hsm-kek", "v1", "az-entra-tok");
    let wrapped_az = azure.wrap_kek(&kek).expect("azure RSA-OAEP-256 wrap");
    assert_eq!(wrapped_az.len(), 256);
    let unwrapped_az = azure
        .unwrap_kek(&wrapped_az)
        .expect("azure RSA-OAEP-256 unwrap");
    assert_eq!(unwrapped_az.as_slice(), kek.as_slice());

    az_h.join().expect("azure conformance");
    let _ = std::fs::remove_dir_all(&dir);
}

fn find_pkcs11_module() -> Option<PathBuf> {
    if let Ok(env_mod) = std::env::var("CRYPSHIFT_PKCS11_MODULE") {
        let p = PathBuf::from(env_mod.trim());
        if p.exists() {
            return Some(p);
        }
    }
    for candidate in [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
        "/opt/homebrew/lib/softhsm/libsofthsm2.so",
        "/usr/local/lib/softhsm/libsofthsm2.so",
    ] {
        let p = Path::new(candidate);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// @notice Exercises real native OASIS PKCS#11 v2.40 C-ABI hardware HSM operations against `libsofthsm2.so`:
///         token initialization (`C_InitToken` + `C_InitPIN`), non-extractable 256-bit AES master key
///         generation (`C_GenerateKey` `CKA_EXTRACTABLE=false`), `CKM_AES_GCM` + `CKM_AES_KEY_WRAP_PAD`
///         wrapping/unwrapping, `KemKeySet` HSM custody, and adversarial wrong-PIN / wrong-label / tamper rejection.
#[test]
fn test_real_pkcs11_c_abi_hsm_token_provisioning_and_wrapping() {
    let require_p11 = std::env::var("CRYPSHIFT_REQUIRE_PKCS11")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    // Deterministic failure check when PKCS#11 module path does not exist.
    let missing_hsm = Pkcs11HsmAdapter::new(Pkcs11Config::new(
        "/nonexistent/pkcs11/libmissing_hsm.so",
        Some(0),
        "missing-tok",
        "kek",
        "123456",
    ));
    assert!(missing_hsm.wrap_kek(&SecretBytes::new([0x11u8; 32])).is_err());

    let module_path = match find_pkcs11_module() {
        Some(p) => p,
        None => {
            assert!(
                !require_p11,
                "CRYPSHIFT_REQUIRE_PKCS11=1 set, but no PKCS#11 module (libsofthsm2.so) was found"
            );
            return;
        }
    };

    let dir = std::env::temp_dir().join(format!(
        "crypshift_softhsm2_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let token_dir = dir.join("tokens");
    std::fs::create_dir_all(&token_dir).expect("create softhsm2 tokendir");
    let conf_path = dir.join("softhsm2.conf");
    std::fs::write(
        &conf_path,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            token_dir.display()
        ),
    )
    .expect("write softhsm2.conf");

    // Configure SoftHSMv2 isolated token store prior to C_Initialize if not externally overridden.
    if std::env::var_os("SOFTHSM2_CONF").is_none() {
        // Safe in single-process test setup before loading libsofthsm2.so (`#![forbid(unsafe_code)]` is on crate, not test binary, and Rust 2021 std::env::set_var is safe).
        std::env::set_var("SOFTHSM2_CONF", &conf_path);
    }

    let mod_str = module_path.to_str().unwrap();
    let token_label = format!(
        "cs-p11-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    );
    let slot_id = Pkcs11HsmAdapter::initialize_blank_token(
        &module_path,
        None,
        &token_label,
        "87654321",
        "123456",
    )
    .expect("C_InitToken + C_InitPIN via native PKCS#11 C-ABI");

    // 1. Provision non-extractable 256-bit AES master key and test CKM_AES_GCM (`C_Encrypt` / `C_Decrypt`).
    let gcm_cfg = Pkcs11Config::new(mod_str, Some(slot_id), &token_label, "kek-root-v1", "123456");
    let hsm_gcm = Pkcs11HsmAdapter::new(gcm_cfg);
    assert!(
        hsm_gcm
            .provision_aes256_wrapping_key()
            .expect("C_GenerateKey non-extractable AES-256"),
        "first provision must generate new HSM key"
    );
    assert!(
        !hsm_gcm
            .provision_aes256_wrapping_key()
            .expect("idempotent check"),
        "second provision must detect existing HSM key"
    );

    let kek = SecretBytes::new([0x33u8; 32]);
    let wrapped_gcm = hsm_gcm.wrap_kek(&kek).expect("PKCS#11 CKM_AES_GCM wrap");
    assert_eq!(wrapped_gcm.len(), 12 + 32 + 16);
    assert_ne!(&wrapped_gcm[12..44], kek.as_slice());
    let unwrapped_gcm = hsm_gcm
        .unwrap_kek(&wrapped_gcm)
        .expect("PKCS#11 CKM_AES_GCM unwrap");
    assert_eq!(unwrapped_gcm.as_slice(), kek.as_slice());

    // Tamper 1 bit of GCM tag -> C_Decrypt MUST fail authentication inside the HSM!
    let mut tampered_gcm = wrapped_gcm.clone();
    let last_idx = tampered_gcm.len() - 1;
    tampered_gcm[last_idx] ^= 0x01;
    assert!(hsm_gcm.unwrap_kek(&tampered_gcm).is_err());

    // Wrong key label -> C_FindObjects / AAD mismatch MUST reject!
    let hsm_wrong_label = Pkcs11HsmAdapter::new(Pkcs11Config::new(
        mod_str,
        Some(slot_id),
        &token_label,
        "other-key-label",
        "123456",
    ));
    assert!(hsm_wrong_label.unwrap_kek(&wrapped_gcm).is_err());

    // Wrong user PIN -> C_Login MUST reject!
    let hsm_wrong_pin = Pkcs11HsmAdapter::new(Pkcs11Config::new(
        mod_str,
        Some(slot_id),
        &token_label,
        "kek-root-v1",
        "000000-wrong",
    ));
    assert!(hsm_wrong_pin.unwrap_kek(&wrapped_gcm).is_err());

    // 2. Test RFC 5649 CKM_AES_KEY_WRAP_PAD (`C_WrapKey` / `C_UnwrapKey`) on the exact same HSM key!
    let hsm_kwp = Pkcs11HsmAdapter::new(
        Pkcs11Config::new(mod_str, None, &token_label, "kek-root-v1", "123456")
            .with_mechanism(Pkcs11Mechanism::AesKeyWrapPad),
    );
    let wrapped_kwp = hsm_kwp
        .wrap_kek(&kek)
        .expect("PKCS#11 CKM_AES_KEY_WRAP_PAD C_WrapKey");
    assert_eq!(wrapped_kwp.len(), 40);
    let unwrapped_kwp = hsm_kwp
        .unwrap_kek(&wrapped_kwp)
        .expect("PKCS#11 CKM_AES_KEY_WRAP_PAD C_UnwrapKey");
    assert_eq!(unwrapped_kwp.as_slice(), kek.as_slice());

    let mut tampered_kwp = wrapped_kwp;
    tampered_kwp[0] ^= 0x80;
    assert!(hsm_kwp.unwrap_kek(&tampered_kwp).is_err());

    // 3. Full PQC KemKeySet custody sealed & reloaded through the real PKCS#11 HSM!
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let mut ks = KemKeySet::new();
    let kid = ks.generate_and_set_primary(&engine).expect("keygen");
    let env = engine
        .seal_envelope_with_keyset(&ks, b"pkcs11-c-abi", b"hardware-hsm-backed-pqc-secret")
        .expect("seal");
    let csks_path = dir.join("hsm_backed.csks");
    let backend = RustCryptoBackend;
    save_kem_keyset_with_kms(&ks, &csks_path, &hsm_gcm, &backend).expect("save CSKS with HSM");
    let restored =
        load_kem_keyset_with_kms(&csks_path, &hsm_gcm, &backend).expect("load CSKS with HSM");
    assert_eq!(restored.primary_key_id(), Some(kid));
    let opened = engine
        .open_envelope_with_keyset(&restored, b"pkcs11-c-abi", &env)
        .expect("open envelope");
    assert_eq!(opened.as_slice(), b"hardware-hsm-backed-pqc-secret");
}

/// @notice Verifies end-to-end HTTPS TLS 1.3 (`rustls`) transport with a real Root CA -> Leaf Server
///         certificate chain, real AES-256-GCM Vault Transit encryption, chunked HTTP/1.1 responses,
///         untrusted CA rejection, and `save_kem_keyset_with_kms`.
#[test]
fn test_https_tls13_vault_transit_and_kem_keyset_custody() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    let dir = std::env::temp_dir().join(format!(
        "crypshift_tls_kms_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");

    let ca_key_pem = dir.join("ca_key.pem");
    let ca_cert_pem = dir.join("ca_cert.pem");
    let ca_cert_der = dir.join("ca_cert.der");
    let leaf_key_pem = dir.join("leaf_key.pem");
    let leaf_csr_pem = dir.join("leaf.csr");
    let leaf_ext_cnf = dir.join("leaf_ext.cnf");
    let leaf_cert_pem = dir.join("leaf_cert.pem");
    let leaf_cert_der = dir.join("leaf_cert.der");
    let leaf_key_der = dir.join("leaf_key.der");

    let ca_ok = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            ca_key_pem.to_str().unwrap(),
            "-out",
            ca_cert_pem.to_str().unwrap(),
            "-days",
            "2",
            "-subj",
            "/CN=CrypShift Test Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(ca_ok, "openssl Root CA generation must succeed");

    std::fs::write(
        &leaf_ext_cnf,
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
    )
    .unwrap();

    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                leaf_key_pem.to_str().unwrap(),
                "-out",
                leaf_csr_pem.to_str().unwrap(),
                "-subj",
                "/CN=localhost",
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("openssl")
            .args([
                "x509",
                "-req",
                "-in",
                leaf_csr_pem.to_str().unwrap(),
                "-CA",
                ca_cert_pem.to_str().unwrap(),
                "-CAkey",
                ca_key_pem.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                leaf_cert_pem.to_str().unwrap(),
                "-days",
                "2",
                "-extfile",
                leaf_ext_cnf.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("openssl")
            .args([
                "x509",
                "-in",
                ca_cert_pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                ca_cert_der.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("openssl")
            .args([
                "x509",
                "-in",
                leaf_cert_pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                leaf_cert_der.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("openssl")
            .args([
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                leaf_key_pem.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                leaf_key_der.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let ca_der_bytes = std::fs::read(&ca_cert_der).expect("ca der");
    let leaf_der_bytes = std::fs::read(&leaf_cert_der).expect("leaf der");
    let leaf_key_bytes = std::fs::read(&leaf_key_der).expect("leaf key der");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let srv_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der_bytes)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_bytes)),
            )
            .expect("single cert"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls port");
    let port = listener.local_addr().unwrap().port();
    let https_endpoint = format!("https://localhost:{port}");
    let tls_vault_key = SecretBytes::new([0xE4u8; 32]);

    let handle = thread::spawn(move || {
        for _ in 0..3 {
            let (tcp, _) = listener.accept().expect("accept tls");
            let conn = ServerConnection::new(Arc::clone(&srv_cfg)).expect("server conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let req = match read_http_request(&mut tls) {
                Some(r) => r,
                None => continue,
            };
            assert_eq!(
                req.headers.get("x-vault-token").map(String::as_str),
                Some("s.prod-tok")
            );
            let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let aad = b"tls13-vault:pqc-keyset-kek";
            let resp_json = if req.path.contains("/encrypt/") {
                let pt = decode_base64(v["plaintext"].as_str().unwrap()).unwrap();
                let ct = aes256_gcm_wrap(&tls_vault_key, aad, &pt);
                serde_json::json!({
                    "data": { "ciphertext": format!("vault:v1:{}", encode_base64(&ct)) }
                })
                .to_string()
            } else {
                let ct_b64 = v["ciphertext"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("vault:v1:")
                    .unwrap();
                let ct = decode_base64(ct_b64).unwrap();
                let pt = aes256_gcm_unwrap(&tls_vault_key, aad, &ct).expect("valid GCM tag");
                serde_json::json!({
                    "data": { "plaintext": encode_base64(&pt) }
                })
                .to_string()
            };

            let chunked = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                resp_json.len(),
                resp_json
            );
            tls.write_all(chunked.as_bytes()).unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });

    // 1. Untrusted client (without custom Root CA) MUST reject the TLS 1.3 handshake!
    let untrusted_vault = VaultTransitKms::new(&https_endpoint, "pqc-keyset-kek", "s.prod-tok");
    assert!(
        untrusted_vault
            .wrap_kek(&SecretBytes::new([1u8; 32]))
            .is_err()
    );

    // 2. Trusted client seals & reloads a full PQC KemKeySet over TLS 1.3 + real AES-256-GCM + chunked HTTP/1.1!
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let mut ks = KemKeySet::new();
    let kid = ks.generate_and_set_primary(&engine).expect("primary");
    let env = engine
        .seal_envelope_with_keyset(&ks, b"tls-kms", b"kms-protected-keyset-payload")
        .expect("seal");

    let trusted_vault = VaultTransitKms::new(&https_endpoint, "pqc-keyset-kek", "s.prod-tok")
        .with_custom_root_ca_der(ca_der_bytes);
    let ks_path = dir.join("prod.csks");
    let backend = RustCryptoBackend;
    save_kem_keyset_with_kms(&ks, &ks_path, &trusted_vault, &backend).expect("save over TLS 1.3");
    let restored =
        load_kem_keyset_with_kms(&ks_path, &trusted_vault, &backend).expect("load over TLS 1.3");
    assert_eq!(restored.primary_key_id(), Some(kid));
    let opened = engine
        .open_envelope_with_keyset(&restored, b"tls-kms", &env)
        .expect("decrypt with KMS-restored keyset");
    assert_eq!(opened.as_slice(), b"kms-protected-keyset-payload");

    handle.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
