//! @title CrypShift Official C2SP Wycheproof / NIST FIPS 203 & FIPS 204 Vector Suite
//! @author CrypShift Contributors
//! @notice Executes official C2SP Wycheproof v1 test vectors for ML-KEM-768, ML-KEM-1024, ML-DSA-65, and ML-DSA-87
//!         against BOTH CrypShift's `AwsLcBackend` and `RustCryptoBackend` (`KemPort`, `SignaturePort`,
//!         `PolicyEngine` `WireHeader` framing, and `validate_and_extract_mlkem_ek`) as well as raw NIST FIPS 203/204 KATs.
//! @dev Validates edge cases including strcmp null-byte implicit rejection, out-of-modulus coefficients,
//!      non-canonical hint encodings, truncated signatures, and corrupted expanded decapsulation keys (`H(ek)` mismatch).

use aws_lc_rs::kem::{
    Ciphertext as AwsKemCiphertext, DecapsulationKey as AwsKemDk, EncapsulationKey as AwsKemEk,
    ML_KEM_768, ML_KEM_1024,
};
use crypshift_core::{
    KemPort, KemSuite, SecretBytes, SharedSecret, SigSuite, SignaturePort,
    backends::{awslc::AwsLcBackend, rustcrypto::RustCryptoBackend},
    combine_pure_pqc_kem_secret, validate_and_extract_mlkem_ek,
};
use crypshift_policy::{CryptoPolicy, PolicyEngine, WireHeader};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{
    Ciphertext as RcKemCiphertext, DecapsulationKey as RcKemDk, EncapsulationKey as RcKemEk,
    ExpandedDecapsulationKey as RcKemExpandedDk, MlKem768, MlKem1024, Seed as RcKemSeed,
    kem::{Decapsulate as _, Key as RcKemKey, KeyExport as _},
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct WycheproofKemFile {
    #[serde(rename = "testGroups")]
    groups: Vec<WycheproofKemGroup>,
}

#[derive(Debug, Deserialize)]
struct WycheproofKemGroup {
    tests: Vec<WycheproofKemTest>,
}

#[derive(Debug, Deserialize)]
struct WycheproofKemTest {
    #[serde(rename = "tcId")]
    id: usize,
    seed: Option<String>,
    ek: Option<String>,
    dk: Option<String>,
    c: Option<String>,
    #[serde(rename = "K")]
    k: Option<String>,
    result: ExpectedResult,
}

#[derive(Debug, Deserialize)]
struct WycheproofDsaFile {
    #[serde(rename = "testGroups")]
    groups: Vec<WycheproofDsaGroup>,
}

#[derive(Debug, Deserialize)]
struct WycheproofDsaGroup {
    #[serde(rename = "publicKey")]
    public_key: String,
    tests: Vec<WycheproofDsaTest>,
}

#[derive(Debug, Deserialize)]
struct WycheproofDsaTest {
    #[serde(rename = "tcId")]
    id: usize,
    msg: String,
    #[serde(default)]
    ctx: String,
    sig: String,
    result: ExpectedResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ExpectedResult {
    Valid,
    Invalid,
    Acceptable,
}

fn tag_kem_with_wire_header(suite: KemSuite, payload: &[u8]) -> Vec<u8> {
    let hdr = WireHeader::for_kem(suite).encode();
    let mut out = Vec::with_capacity(WireHeader::LEN + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    out
}

/// @notice Runs all Wycheproof ML-KEM-768 and ML-KEM-1024 vectors directly through `AwsLcBackend`,
///         `RustCryptoBackend`, `PolicyEngine` (`WireHeader`), and raw FIPS 203 `K` KAT verification.
macro_rules! run_wycheproof_mlkem {
    ($fn_name:ident, $json_path:expr, $rc_params:ty, $aws_alg:expr, $pure_suite:expr, $hybrid_suite:expr) => {
        #[test]
        fn $fn_name() {
            let raw = include_str!($json_path);
            let parsed: WycheproofKemFile = serde_json::from_str(raw).expect("valid wycheproof json");
            let aws_backend = AwsLcBackend::new();
            let rc_backend = RustCryptoBackend::new();

            let mut pure_policy = CryptoPolicy::pure_pqc_cnsa_l5();
            pure_policy.minimum_nist_level = $pure_suite.nist_level();
            pure_policy.kem.active_suite = $pure_suite;
            pure_policy.kem.allowed_decapsulation_suites = vec![$pure_suite];
            let engine = PolicyEngine::new(pure_policy.validate().expect("valid pure PQC policy"))
                .expect("pure PQC engine");

            let mut executed = 0usize;

            for group in parsed.groups {
                for tc in group.tests {
                    executed += 1;
                    let ek_bytes = tc.ek.as_deref().map(|h| hex::decode(h).expect("hex ek"));
                    let ct_bytes = tc.c.as_deref().map(|h| hex::decode(h).expect("hex c"));
                    let k_bytes = tc.k.as_deref().map(|h| hex::decode(h).expect("hex K"));

                    // Case 1: Seed + ciphertext + shared secret -> verify BOTH raw FIPS 203 K AND CrypShift KemPort + PolicyEngine!
                    if let (Some(seed_hex), Some(ct), Some(expected_k)) =
                        (tc.seed.as_deref(), ct_bytes.as_deref(), k_bytes.as_deref())
                    {
                        let seed_raw = hex::decode(seed_hex).expect("hex seed");
                        if let Ok(seed_arr) = RcKemSeed::try_from(seed_raw.as_slice()) {
                            let rc_dk = RcKemDk::<$rc_params>::from_seed(seed_arr);
                            let derived_ek = rc_dk.encapsulation_key().to_bytes();
                            if let Some(ref ek) = ek_bytes {
                                assert_eq!(
                                    derived_ek.as_slice(),
                                    ek.as_slice(),
                                    "tcId {} ek mismatch",
                                    tc.id
                                );
                            }
                            #[allow(deprecated)]
                            let dk_expanded = rc_dk.to_expanded_bytes();
                            assert!(
                                validate_and_extract_mlkem_ek($pure_suite, dk_expanded.as_slice())
                                    .is_ok(),
                                "tcId {} valid dk failed CrypShift pure-suite validator",
                                tc.id
                            );
                            assert!(
                                validate_and_extract_mlkem_ek($hybrid_suite, dk_expanded.as_slice())
                                    .is_ok(),
                                "tcId {} valid dk failed CrypShift hybrid-suite validator",
                                tc.id
                            );

                            let rc_ct = <&RcKemCiphertext<$rc_params>>::try_from(ct);
                            let aws_raw_dk = AwsKemDk::new($aws_alg, dk_expanded.as_slice())
                                .expect("aws-lc-rs expanded dk");
                            let aws_raw_res = aws_raw_dk.decapsulate(AwsKemCiphertext::from(ct));

                            let cryp_aws_res =
                                aws_backend.decapsulate($pure_suite, dk_expanded.as_slice(), ct);
                            let cryp_rc_res =
                                rc_backend.decapsulate($pure_suite, dk_expanded.as_slice(), ct);

                            let tagged_sk =
                                tag_kem_with_wire_header($pure_suite, dk_expanded.as_slice());
                            let tagged_ct = tag_kem_with_wire_header($pure_suite, ct);
                            let engine_res = engine.decapsulate(&tagged_sk, &tagged_ct);

                            match tc.result {
                                ExpectedResult::Valid => {
                                    let rc_ss = rc_dk.decapsulate(rc_ct.expect("valid ct len"));
                                    let aws_ss = aws_raw_res.expect("aws valid decap");
                                    assert_eq!(rc_ss.as_slice(), expected_k, "tcId {} rc K mismatch", tc.id);
                                    assert_eq!(aws_ss.as_ref(), expected_k, "tcId {} aws K mismatch", tc.id);

                                    let mut k_arr = [0u8; 32];
                                    k_arr.copy_from_slice(expected_k);
                                    let mut expected_combined = SharedSecret::zeroed();
                                    combine_pure_pqc_kem_secret(
                                        $pure_suite,
                                        &SecretBytes::new(k_arr),
                                        ct,
                                        derived_ek.as_slice(),
                                        &mut expected_combined,
                                    );

                                    let cryp_aws_ss = cryp_aws_res.expect("AwsLcBackend decap valid");
                                    let cryp_rc_ss = cryp_rc_res.expect("RustCryptoBackend decap valid");
                                    let engine_ss = engine_res.expect("PolicyEngine WireHeader decap valid");
                                    assert_eq!(cryp_aws_ss, expected_combined, "tcId {} AwsLcBackend combiner mismatch", tc.id);
                                    assert_eq!(cryp_rc_ss, expected_combined, "tcId {} RustCryptoBackend combiner mismatch", tc.id);
                                    assert_eq!(engine_ss, expected_combined, "tcId {} PolicyEngine WireHeader decap mismatch", tc.id);
                                }
                                ExpectedResult::Invalid => {
                                    assert!(
                                        cryp_aws_res.is_err() && cryp_rc_res.is_err() && engine_res.is_err(),
                                        "tcId {} invalid ct must be rejected by CrypShift backends",
                                        tc.id
                                    );
                                    assert!(
                                        rc_ct.is_err() || aws_raw_res.is_err(),
                                        "tcId {} invalid ct should fail",
                                        tc.id
                                    );
                                }
                                ExpectedResult::Acceptable => {}
                            }
                        }
                    } else if tc.result == ExpectedResult::Invalid {
                        // Case 2: Invalid encapsulation key (modulus >= 3329 or wrong length) -> rejected by BOTH CrypShift backends!
                        if let (Some(ref ek), None, None) = (&ek_bytes, &tc.dk, &ct_bytes) {
                            let cryp_aws_enc = aws_backend.encapsulate($pure_suite, ek.as_slice());
                            let cryp_rc_enc = rc_backend.encapsulate($pure_suite, ek.as_slice());
                            let tagged_ek = tag_kem_with_wire_header($pure_suite, ek.as_slice());
                            let engine_enc = engine.encapsulate(&tagged_ek);
                            assert!(
                                cryp_aws_enc.is_err() && cryp_rc_enc.is_err() && engine_enc.is_err(),
                                "tcId {} invalid ek accepted by CrypShift backend",
                                tc.id
                            );

                            let rc_ok = <&RcKemKey<RcKemEk<$rc_params>>>::try_from(ek.as_slice())
                                .ok()
                                .and_then(|arr| RcKemEk::<$rc_params>::new(arr).ok())
                                .is_some();
                            let aws_ok = AwsKemEk::new($aws_alg, ek.as_slice()).is_ok();
                            assert!(!rc_ok && !aws_ok, "tcId {} invalid ek accepted", tc.id);
                        }
                        // Case 3: Invalid expanded decapsulation key (e.g. corrupted H(ek) digest) -> rejected by BOTH CrypShift backends!
                        if let Some(ref dk_hex) = tc.dk {
                            let dk_raw = hex::decode(dk_hex).expect("hex dk");
                            let cryp_ok = validate_and_extract_mlkem_ek($pure_suite, &dk_raw).is_ok();
                            let sample_ct = ct_bytes
                                .clone()
                                .unwrap_or_else(|| vec![0u8; $pure_suite.ciphertext_len()]);
                            let aws_decap_ok = aws_backend
                                .decapsulate($pure_suite, &dk_raw, &sample_ct)
                                .is_ok();
                            let rc_decap_ok = rc_backend
                                .decapsulate($pure_suite, &dk_raw, &sample_ct)
                                .is_ok();
                            #[allow(deprecated)]
                            let rc_ok = <&RcKemExpandedDk<$rc_params>>::try_from(dk_raw.as_slice())
                                .ok()
                                .and_then(|arr| RcKemDk::<$rc_params>::from_expanded_bytes(arr).ok())
                                .is_some();
                            assert!(
                                !cryp_ok && !aws_decap_ok && !rc_decap_ok && !rc_ok,
                                "tcId {} invalid dk accepted",
                                tc.id
                            );
                        }
                    }
                }
            }
            assert!(executed >= 150, "expected >= 150 Wycheproof ML-KEM vectors, got {executed}");
        }
    };
}

run_wycheproof_mlkem!(
    wycheproof_mlkem_768_vectors_match_both_backends,
    "../vectors/mlkem_768_test.json",
    MlKem768,
    &ML_KEM_768,
    KemSuite::MlKem768,
    KemSuite::X25519MlKem768
);

run_wycheproof_mlkem!(
    wycheproof_mlkem_1024_vectors_match_both_backends,
    "../vectors/mlkem_1024_test.json",
    MlKem1024,
    &ML_KEM_1024,
    KemSuite::MlKem1024,
    KemSuite::X25519MlKem1024
);

/// @notice Runs all Wycheproof ML-DSA-65 and ML-DSA-87 verification vectors directly through
///         `AwsLcBackend::verify_raw_pkix` and `RustCryptoBackend::verify_raw_pkix`.
macro_rules! run_wycheproof_mldsa {
    ($fn_name:ident, $json_path:expr, $pure_suite:expr) => {
        #[test]
        fn $fn_name() {
            let raw = include_str!($json_path);
            let parsed: WycheproofDsaFile = serde_json::from_str(raw).expect("valid wycheproof json");
            let aws_backend = AwsLcBackend::new();
            let rc_backend = RustCryptoBackend::new();
            let mut executed = 0usize;

            for group in parsed.groups {
                let pk = hex::decode(&group.public_key).expect("hex pk");
                for tc in group.tests {
                    // FIPS 204 / PKIX pure ML-DSA uses empty context string.
                    if !tc.ctx.is_empty() {
                        continue;
                    }
                    executed += 1;
                    let msg = hex::decode(&tc.msg).expect("hex msg");
                    let sig = hex::decode(&tc.sig).expect("hex sig");

                    let rc_ok = rc_backend
                        .verify_raw_pkix($pure_suite, &pk, &msg, &sig)
                        .is_ok();
                    let aws_ok = aws_backend
                        .verify_raw_pkix($pure_suite, &pk, &msg, &sig)
                        .is_ok();

                    match tc.result {
                        ExpectedResult::Valid => {
                            assert!(
                                rc_ok,
                                "tcId {} RustCryptoBackend::verify_raw_pkix rejected valid ML-DSA vector",
                                tc.id
                            );
                            assert!(
                                aws_ok,
                                "tcId {} AwsLcBackend::verify_raw_pkix rejected valid ML-DSA vector",
                                tc.id
                            );
                        }
                        ExpectedResult::Invalid => {
                            assert!(
                                !rc_ok,
                                "tcId {} RustCryptoBackend::verify_raw_pkix accepted invalid ML-DSA vector",
                                tc.id
                            );
                            assert!(
                                !aws_ok,
                                "tcId {} AwsLcBackend::verify_raw_pkix accepted invalid ML-DSA vector",
                                tc.id
                            );
                        }
                        ExpectedResult::Acceptable => {}
                    }
                }
            }
            assert!(executed >= 100, "expected >= 100 Wycheproof ML-DSA vectors, got {executed}");
        }
    };
}

run_wycheproof_mldsa!(
    wycheproof_mldsa_65_vectors_match_both_backends,
    "../vectors/mldsa_65_verify_test.json",
    SigSuite::MlDsa65
);

run_wycheproof_mldsa!(
    wycheproof_mldsa_87_vectors_match_both_backends,
    "../vectors/mldsa_87_verify_test.json",
    SigSuite::MlDsa87
);
