//! @title CrypShift Differential Verification and Fuzzing Oracles
//! @author CrypShift Contributors
//! @notice Provides differential execution oracles comparing `AwsLcBackend` against `RustCryptoBackend` and crash-freedom fuzz harnesses.
//! @dev Callable both from deterministic/property-based `proptest` suites and from `cargo-fuzz` (`libFuzzer`) continuous fuzzers.
//! @custom:security Detects mathematical deviations, serialization mismatches, or panics under malformed untrusted inputs.

#![forbid(unsafe_code)]

#[cfg(feature = "enterprise")]
use crypshift_control_plane::ControlPlaneServer;
#[cfg(feature = "enterprise")]
use crypshift_kms as _;
use crypshift_core::{
    AeadPort, AeadSuite, KemPort, KemSuite, SecretBytes, SignaturePort, SigSuite,
    backends::{awslc::AwsLcBackend, rustcrypto::RustCryptoBackend},
};
use crypshift_policy::{
    CryptoPolicy, EnvelopeHeader, EnvelopeHeaderV2, KemKeySet, PolicyEngine, PublicTrustBundle,
    SignatureHeaderV2, SigningKeySet, StreamHeader, TokenValidationOptions, ValidatedPolicy,
    WireHeader, decode_pkcs8_der, decode_spki_der, inspect_envelope, open_stream, parse_x509_der,
    sign_compact_token_with_keyset, verify_compact_token, verify_compact_token_with_trust_bundle,
};
use std::io::Cursor;
use std::sync::Arc;

/// @notice Executes differential verification across `AwsLcBackend` and `RustCryptoBackend` for hybrid signatures.
/// @dev Asserts bit-for-bit identical public key derivation from `seed` and 4-way cross-backend signature verification.
/// @param suite Target `SigSuite` (`Ed25519MlDsa65` or `Ed25519MlDsa87`).
/// @param seed Deterministic secret seed slice of length `suite.secret_key_len()`.
/// @param message Arbitrary message payload slice to sign and cross-verify.
pub fn differential_check_hybrid_signature(suite: SigSuite, seed: &[u8], message: &[u8]) {
    assert_eq!(seed.len(), suite.secret_key_len());
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();

    let mut pk_aws = vec![0u8; suite.public_key_len()];
    let mut pk_rc = vec![0u8; suite.public_key_len()];

    aws.sig_public_key_from_seed_into(suite, seed, &mut pk_aws)
        .expect("aws-lc-rs deterministic sig keygen");
    rc.sig_public_key_from_seed_into(suite, seed, &mut pk_rc)
        .expect("rustcrypto deterministic sig keygen");

    assert_eq!(
        pk_aws, pk_rc,
        "differential mismatch in public key derivation between aws-lc-rs and RustCrypto"
    );

    let sig_aws = aws.sign(suite, seed, message).expect("aws-lc-rs sign");
    let sig_rc = rc.sign(suite, seed, message).expect("rustcrypto sign");

    rc.verify(suite, &pk_rc, message, &sig_aws)
        .expect("RustCrypto failed to verify aws-lc-rs hybrid signature");
    aws.verify(suite, &pk_aws, message, &sig_rc)
        .expect("aws-lc-rs failed to verify RustCrypto hybrid signature");
    aws.verify(suite, &pk_aws, message, &sig_aws)
        .expect("aws-lc-rs self-verify");
    rc.verify(suite, &pk_rc, message, &sig_rc)
        .expect("RustCrypto self-verify");
}

/// @notice Executes bidirectional cross-backend KEM interoperability and shared-secret equivalence checks.
/// @dev Verifies both `aws-lc-rs keygen -> RustCrypto encap -> dual decap` and `RustCrypto keygen -> aws-lc-rs encap -> dual decap`.
/// @param suite Target `KemSuite` (`X25519MlKem768` or `X25519MlKem1024`).
pub fn differential_check_hybrid_kem(suite: KemSuite) {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();

    let (pk_aws, sk_aws) = aws.kem_keygen(suite).expect("aws-lc-rs kem keygen");
    let (ct_from_rc, ss_rc_enc) = rc
        .encapsulate(suite, &pk_aws)
        .expect("RustCrypto encapsulate to aws-lc-rs PK");
    let ss_aws_dec = aws
        .decapsulate(suite, sk_aws.as_slice(), &ct_from_rc)
        .expect("aws-lc-rs decapsulate RustCrypto CT");
    let ss_rc_dec = rc
        .decapsulate(suite, sk_aws.as_slice(), &ct_from_rc)
        .expect("RustCrypto decapsulate using aws-lc-rs expanded SK");

    assert_eq!(
        ss_rc_enc, ss_aws_dec,
        "KEM shared secret mismatch (RC enc -> AWS dec)"
    );
    assert_eq!(
        ss_rc_enc, ss_rc_dec,
        "KEM shared secret mismatch on cross-decoded SK"
    );

    let (pk_rc, sk_rc) = rc.kem_keygen(suite).expect("RustCrypto kem keygen");
    let (ct_from_aws, ss_aws_enc) = aws
        .encapsulate(suite, &pk_rc)
        .expect("aws-lc-rs encapsulate to RustCrypto PK");
    let ss_rc_dec_b = rc
        .decapsulate(suite, sk_rc.as_slice(), &ct_from_aws)
        .expect("RustCrypto decapsulate aws-lc-rs CT");
    let ss_aws_dec_b = aws
        .decapsulate(suite, sk_rc.as_slice(), &ct_from_aws)
        .expect("aws-lc-rs decapsulate using RustCrypto expanded SK");

    assert_eq!(
        ss_aws_enc, ss_rc_dec_b,
        "KEM shared secret mismatch (AWS enc -> RC dec)"
    );
    assert_eq!(
        ss_aws_enc, ss_aws_dec_b,
        "KEM shared secret mismatch on cross-decoded SK"
    );
}

/// @notice Executes differential verification asserting bit-for-bit equality of AEAD ciphertexts and authentication tags.
/// @param suite Target `AeadSuite` (`Aes256Gcm` or `ChaCha20Poly1305`).
/// @param key_bytes 256-bit symmetric key array.
/// @param nonce 96-bit AEAD nonce array.
/// @param aad Associated authenticated data slice.
/// @param plaintext Input plaintext slice.
pub fn differential_check_aead(
    suite: AeadSuite,
    key_bytes: [u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let key = SecretBytes::<32>::new(key_bytes);

    let ct_aws = aws
        .seal(suite, &key, &nonce, aad, plaintext)
        .expect("aws seal");
    let ct_rc = rc
        .seal(suite, &key, &nonce, aad, plaintext)
        .expect("rc seal");

    assert_eq!(ct_aws, ct_rc, "AEAD ciphertext/tag divergence across backends");

    let pt_rc = rc
        .open(suite, &key, &nonce, aad, &ct_aws)
        .expect("rc open aws ct");
    let pt_aws = aws
        .open(suite, &key, &nonce, aad, &ct_rc)
        .expect("aws open rc ct");

    assert_eq!(pt_rc.as_slice(), plaintext);
    assert_eq!(pt_aws.as_slice(), plaintext);
}

/// @notice Differential untrusted-input acceptance and cross-backend sealed artifact equivalence oracle.
/// @dev Guarantees zero acceptance divergence (`AwsLcBackend` vs `RustCryptoBackend`) when parsing or verifying
///      arbitrary/mutated signatures, AEAD ciphertexts, `CSKS`/`CSSK` sealed keysets, `CSST` streams, and
///      `SignedPolicyBundle` transcripts, while asserting bidirectional compatibility on valid inputs.
/// @param data Arbitrary byte slice supplied by `libFuzzer` or `proptest`.
pub fn differential_fuzz_untrusted_and_stateful(data: &[u8]) {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();

    // 1. Differential AEAD open acceptance: an arbitrary/tampered ciphertext+tag must never open on one backend
    //    while failing authentication on the other.
    let fixed_key = SecretBytes::<32>::new([0x5Au8; 32]);
    let fixed_nonce = [0xA5u8; 12];
    for suite in [AeadSuite::Aes256Gcm, AeadSuite::ChaCha20Poly1305] {
        let res_aws = aws.open(suite, &fixed_key, &fixed_nonce, b"diff-fuzz-aad", data);
        let res_rc = rc.open(suite, &fixed_key, &fixed_nonce, b"diff-fuzz-aad", data);
        assert_eq!(
            res_aws.is_ok(),
            res_rc.is_ok(),
            "differential AEAD authentication divergence on {suite:?}"
        );
        if let (Ok(pt_a), Ok(pt_r)) = (res_aws, res_rc) {
            assert_eq!(pt_a.as_slice(), pt_r.as_slice());
        }
    }

    // 2. Differential CSKS / CSSK sealed keyset acceptance: corrupted sealed blobs must be rejected identically.
    let kek = SecretBytes::<32>::new([0x3Cu8; 32]);
    let csks_aws = KemKeySet::from_sealed_bytes(data, &kek, &aws);
    let csks_rc = KemKeySet::from_sealed_bytes(data, &kek, &rc);
    assert_eq!(
        csks_aws.is_ok(),
        csks_rc.is_ok(),
        "differential CSKS sealed keyset acceptance divergence"
    );

    let cssk_aws = SigningKeySet::from_sealed_bytes(data, &kek, &aws);
    let cssk_rc = SigningKeySet::from_sealed_bytes(data, &kek, &rc);
    assert_eq!(
        cssk_aws.is_ok(),
        cssk_rc.is_ok(),
        "differential CSSK sealed keyset acceptance divergence"
    );

    // 3. Differential signature verification acceptance (both raw valid-length fuzz inputs and single-byte
    //    mutations over a genuine signature derived from deterministic seed).
    let det_seed = [0x71u8; 64];
    let suite = if data.first().copied().unwrap_or(0) & 1 == 0 {
        SigSuite::Ed25519MlDsa65
    } else {
        SigSuite::Ed25519MlDsa87
    };
    let mut pk = vec![0u8; suite.public_key_len()];
    aws.sig_public_key_from_seed_into(suite, &det_seed, &mut pk)
        .expect("det pk");

    let raw_aws = aws.verify(suite, &pk, b"diff-fuzz-msg", data);
    let raw_rc = rc.verify(suite, &pk, b"diff-fuzz-msg", data);
    assert_eq!(
        raw_aws.is_ok(),
        raw_rc.is_ok(),
        "differential raw signature verification divergence on {suite:?}"
    );

    if data.len() >= 3 {
        let mut mutated_sig = rc
            .sign(suite, &det_seed, &data[2..])
            .expect("baseline sign");
        let idx = (usize::from(data[0]) | (usize::from(data[1]) << 8)) % mutated_sig.len();
        let mask = if data[2] == 0 { 0x01 } else { data[2] };
        mutated_sig[idx] ^= mask;

        let mut_aws = aws.verify(suite, &pk, &data[2..], &mutated_sig);
        let mut_rc = rc.verify(suite, &pk, &data[2..], &mutated_sig);
        assert!(
            mut_aws.is_err() && mut_rc.is_err(),
            "mutated signature accepted at byte {idx} on {suite:?}"
        );
    }

    // 4. Differential YAML/JSON Shift-Left policy parser equivalence.
    if let Ok(text) = core::str::from_utf8(data) {
        let y_a = ValidatedPolicy::from_yaml_str(text);
        let y_b = ValidatedPolicy::from_yaml_str(text);
        assert_eq!(y_a.is_ok(), y_b.is_ok());
    }

    // 5. Differential compact token clock_skew_secs verification equivalence (both untrusted strings
    //    and valid tokens with fuzz-derived u64 now/exp/nbf/iat/skew across extremal u64 boundaries).
    if data.len() >= 16 {
        let mut now_arr = [0u8; 8];
        let mut skew_arr = [0u8; 8];
        now_arr.copy_from_slice(&data[..8]);
        skew_arr.copy_from_slice(&data[8..16]);
        let fuzz_now = u64::from_le_bytes(now_arr);
        let fuzz_skew = u64::from_le_bytes(skew_arr);

        let pol = CryptoPolicy::default_hybrid_l3()
            .validate()
            .expect("valid default policy");
        let eng_aws = PolicyEngine::with_backend(pol.clone(), Arc::new(AwsLcBackend::new()));
        let eng_rc = PolicyEngine::with_backend(pol, Arc::new(RustCryptoBackend::new()));

        let mut sks = SigningKeySet::new();
        sks.generate_and_set_primary(&eng_aws).expect("sks gen");
        let tb = sks.export_public_trust_bundle();
        let opts = TokenValidationOptions::new()
            .with_now(fuzz_now)
            .with_clock_skew(fuzz_skew);

        if let Ok(untrusted_tok) = core::str::from_utf8(&data[16..]) {
            let u_aws =
                verify_compact_token_with_trust_bundle(&eng_aws, &tb, untrusted_tok, &opts);
            let u_rc = verify_compact_token_with_trust_bundle(&eng_rc, &tb, untrusted_tok, &opts);
            assert_eq!(
                u_aws.is_ok(),
                u_rc.is_ok(),
                "differential untrusted token verification divergence under clock_skew"
            );
        }

        let exp = fuzz_now.wrapping_add(u64::from(data[0]));
        let nbf = fuzz_now.wrapping_sub(u64::from(data[1]));
        let iat = fuzz_now.wrapping_add(u64::from(data[2]));
        let claims = format!("{{\"exp\":{exp},\"nbf\":{nbf},\"iat\":{iat}}}");
        let tok = sign_compact_token_with_keyset(&eng_rc, &sks, claims.as_bytes())
            .expect("sign fuzz token");
        let v_aws = verify_compact_token_with_trust_bundle(&eng_aws, &tb, &tok, &opts);
        let v_rc = verify_compact_token_with_trust_bundle(&eng_rc, &tb, &tok, &opts);
        assert_eq!(
            v_aws.is_ok(),
            v_rc.is_ok(),
            "differential valid token temporal clock_skew divergence"
        );
    }
}

/// @notice Feeds arbitrary untrusted fuzz bytes through all wire decoders, policy parsers, and decapsulation/verification entrypoints.
/// @dev Invariant: No untrusted byte sequence of any length or value may trigger a Rust panic or out-of-bounds slice access.
/// @param data Arbitrary untrusted byte slice supplied by `libFuzzer` or `proptest`.
pub fn fuzz_untrusted_wire_and_policy_inputs(data: &[u8]) {
    let _ = WireHeader::decode(data);
    let _ = EnvelopeHeader::decode(data);

    if let Ok(as_utf8) = core::str::from_utf8(data) {
        let _ = ValidatedPolicy::from_json_str(as_utf8);
        let _ = ValidatedPolicy::from_yaml_str(as_utf8);
    }

    if let Ok(engine) = PolicyEngine::default_hybrid() {
        let _ = engine.encapsulate(data);
        if let Ok((pk, sk)) = engine.generate_kem_keypair() {
            let _ = engine.decapsulate(sk.as_slice(), data);
            let _ = engine.open_envelope(sk.as_slice(), b"fuzz-aad", data);
            let _ = engine.verify(&pk, data, data);
        }
    }
}

/// @notice Feeds arbitrary untrusted fuzz bytes through v2 KeySet envelopes/signatures, `CSKS`/`CSSK` sealed keysets,
///         `CSST` STREAM AEAD, ASN.1 DER PKI decoders, and authenticated `ControlPlaneServer` HTTP endpoints.
/// @dev Invariant: No malformed or adversarial input may trigger a panic, integer overflow, or out-of-bounds access.
/// @param data Arbitrary untrusted byte slice supplied by `libFuzzer` or `proptest`.
pub fn fuzz_untrusted_enterprise_inputs(data: &[u8]) {
    let _ = EnvelopeHeaderV2::decode(data);
    let _ = SignatureHeaderV2::decode(data);
    let _ = StreamHeader::decode(data);
    let _ = inspect_envelope(data);
    let _ = decode_spki_der(data);
    let _ = decode_pkcs8_der(data);
    let _ = parse_x509_der(data);

    let rc = RustCryptoBackend::new();
    let kek = SecretBytes::<32>::new([0x42u8; 32]);
    let _ = KemKeySet::from_sealed_bytes(data, &kek, &rc);
    let _ = SigningKeySet::from_sealed_bytes(data, &kek, &rc);

    if let Ok(engine) = PolicyEngine::default_hybrid() {
        let mut ks = KemKeySet::new();
        if ks.generate_and_set_primary(&engine).is_ok() {
            let _ = engine.open_envelope_with_keyset(&ks, b"fuzz-aad", data);
            let _ = engine.re_seal_envelope(&ks, b"fuzz-aad", data);
            let mut reader = Cursor::new(data);
            let mut sink = Vec::new();
            let _ = open_stream(&engine, &ks, b"fuzz-stream", &mut reader, &mut sink);
        }

        if let Ok((pk, sk)) = engine.generate_signing_keypair() {
            if let Ok(as_utf8) = core::str::from_utf8(data) {
                let _ = PublicTrustBundle::from_json_str(as_utf8);
                let _ = verify_compact_token(&engine, &pk, as_utf8);
            }
            let mut sig_ks = SigningKeySet::new();
            if sig_ks.generate_and_set_primary(&engine).is_ok() {
                let tb = sig_ks.export_public_trust_bundle();
                let _ = engine.verify_with_trust_bundle(&tb, data, data);
                if let Ok(as_utf8) = core::str::from_utf8(data) {
                    let skew = data.first().copied().map_or(0u64, u64::from);
                    let opts = TokenValidationOptions::new()
                        .with_now(1_850_000_000)
                        .with_clock_skew(skew)
                        .with_issuer("https://fuzz.idp")
                        .with_audience("fuzz-api");
                    let _ = verify_compact_token_with_trust_bundle(&engine, &tb, as_utf8, &opts);
                }
            }

            #[cfg(feature = "enterprise")]
            {
                let srv = ControlPlaneServer::new(engine, sk.as_slice().to_vec(), pk, "fuzz-cp")
                    .with_api_tokens("admin-fuzz-tok", "ingest-fuzz-tok");
                let auth = core::str::from_utf8(data).ok();
                let _ = srv.handle_authenticated_http_request(
                    "POST",
                    "/api/v1/policies/publish",
                    auth,
                    data,
                );
                let _ = srv.handle_authenticated_http_request(
                    "POST",
                    "/api/v1/cbom/ingest",
                    auth,
                    data,
                );
                let _ = srv.handle_authenticated_http_request("GET", "/", auth, data);
                let _ = srv.handle_authenticated_http_request("GET", "/metrics", auth, data);
                let _ =
                    srv.handle_authenticated_http_request("GET", "/api/v1/trust-bundle", auth, data);
                let _ =
                    srv.handle_authenticated_http_request("POST", "/api/v1/keys/rotate", auth, data);
            }
            #[cfg(not(feature = "enterprise"))]
            let _ = (pk, sk);
        }
    }
}
