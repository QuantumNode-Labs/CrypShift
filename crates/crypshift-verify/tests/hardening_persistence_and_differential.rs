//! @title CrypShift Atomic Persistence Crash-Safety, Shift-Left Backend, and Differential Fuzz Suite
//! @author CrypShift Contributors
//! @notice Verifies POSIX crash-safe atomic persistence (`0600`, `O_EXCL` anti-symlink, parent-dir `fsync`),
//!         Shift-Left `BackendKind` normalization & fleet `SignedPolicyBundle` portability, and cross-backend
//!         differential equivalence (`AwsLcBackend` vs `RustCryptoBackend`) under stateful `proptest` and fuzzing.

#[cfg(feature = "enterprise")]
use crypshift_control_plane::ControlPlaneServer;
#[cfg(feature = "enterprise")]
use crypshift_core::{KeyCustodyPort, PersistentSealedVault, SecretVec};
use crypshift_core::{
    BackendKind, SecretBytes, atomic_rename_and_sync, atomic_write_0600, resolve_backend,
    stage_atomic_0600, sync_parent_dir,
    backends::{awslc::AwsLcBackend, rustcrypto::RustCryptoBackend},
};
use crypshift_policy::{
    CryptoPolicy, KemKeySet, PolicyEngine, SignedPolicyBundle, SigningKeySet,
    TokenValidationOptions, ValidatedPolicy, open_stream, seal_stream,
    sign_compact_token_with_keyset, verify_compact_token_with_trust_bundle,
};
use crypshift_verify::differential_fuzz_untrusted_and_stateful;
use proptest::prelude::*;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.push(format!(
        "crypshift_verify_hardening_{label}_{}_{}",
        std::process::id(),
        seq
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn engine_with_backend(mut policy: CryptoPolicy, backend: BackendKind) -> PolicyEngine {
    policy.backend = backend;
    PolicyEngine::new(policy.validate().expect("valid policy")).expect("engine")
}

/// @notice Unit/Integration: Verifies crash-leftover `.tmp` / `.tmp.<pid>.<seq>` residue and pre-planted
///         symlinks never corrupt `KemKeySet`, `SigningKeySet`, `PersistentSealedVault`, or `ControlPlaneServer`
///         across restarts, and zero staging artifacts remain after atomic commit + parent directory `fsync`.
#[cfg(feature = "enterprise")]
#[test]
fn crash_recovery_and_parent_fsync_across_all_persistence_stores() {
    let dir = temp_test_dir("crash_recovery");
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let kek = SecretBytes::<32>::new([0x91u8; 32]);

    // 1. Pre-populate simulated power-loss `.tmp` garbage files before initial commits.
    let csks_path = dir.join("kem").join("service.csks");
    let cssk_path = dir.join("sig").join("service.cssk");
    let vault_path = dir.join("vault").join("custody.vault");
    let cp_state_path = dir.join("cp").join("state.json");
    let cp_root_path = dir.join("cp").join("root.cssk");

    for p in [&csks_path, &cssk_path, &vault_path, &cp_state_path] {
        fs::create_dir_all(p.parent().unwrap()).expect("mkdir");
        let stale_legacy = PathBuf::from(format!("{}.tmp", p.display()));
        let stale_seq = PathBuf::from(format!("{}.tmp.999999.1", p.display()));
        fs::write(&stale_legacy, b"TRUNCATED_POWER_LOSS_GARBAGE_00").expect("write stale");
        fs::write(&stale_seq, b"\xFF\x00CORRUPT_INCOMPLETE_WRITE").expect("write stale seq");
    }

    // 2. Commit KemKeySet under AwsLcBackend and reload under RustCryptoBackend.
    let eng_aws = engine_with_backend(CryptoPolicy::default_hybrid_l3(), BackendKind::AwsLc);
    let eng_rc = engine_with_backend(CryptoPolicy::default_hybrid_l3(), BackendKind::RustCrypto);

    let mut kem_ks = KemKeySet::new();
    let kid1 = kem_ks.generate_and_set_primary(&eng_aws).expect("kem gen1");
    kem_ks
        .save_sealed(&csks_path, &kek, &aws)
        .expect("save csks v1");

    let env1 = eng_aws
        .seal_envelope_with_keyset(&kem_ks, b"crash-aad", b"durable-record-v1")
        .expect("seal v1");

    // Rotate and atomic-overwrite on top of existing file while `.tmp` residue sits alongside it.
    let kid2 = kem_ks.generate_and_set_primary(&eng_rc).expect("kem gen2");
    assert_ne!(kid1, kid2);
    kem_ks
        .save_sealed(&csks_path, &kek, &rc)
        .expect("save csks v2");

    let loaded_kem = KemKeySet::load_sealed(&csks_path, &kek, &aws).expect("cross-load csks");
    assert_eq!(loaded_kem.primary_key_id(), Some(kid2));
    let opened = eng_rc
        .open_envelope_with_keyset(&loaded_kem, b"crash-aad", &env1)
        .expect("historical v1 record still decrypts after atomic rotation");
    assert_eq!(opened.as_slice(), b"durable-record-v1");

    // 3. Commit SigningKeySet under RustCryptoBackend and reload under AwsLcBackend.
    let mut sig_ks = SigningKeySet::new();
    let skid1 = sig_ks.generate_and_set_primary(&eng_rc).expect("sig gen1");
    sig_ks
        .save_sealed(&cssk_path, &kek, &rc)
        .expect("save cssk");
    let loaded_sig = SigningKeySet::load_sealed(&cssk_path, &kek, &aws).expect("cross-load cssk");
    assert_eq!(loaded_sig.primary_key_id(), Some(skid1));

    // 4. Commit PersistentSealedVault and verify reopen + 0600 permissions.
    {
        let mut vault =
            PersistentSealedVault::open_or_create(&vault_path, kek.clone(), Arc::new(aws))
                .expect("open vault");
        vault
            .store_secret_key("db-master-2026", SecretVec::new(vec![0x77u8; 64]))
            .expect("store key");
    }
    {
        let reopened =
            PersistentSealedVault::open_or_create(&vault_path, kek.clone(), Arc::new(rc))
                .expect("reopen vault on RustCrypto");
        reopened
            .with_secret_key("db-master-2026", |sk| {
                assert_eq!(sk, &[0x77u8; 64]);
                Ok(())
            })
            .expect("secret intact across backend reopen");
    }

    // 5. ControlPlaneServer persistence across simulated pod/VPS restart with monotonic anti-rollback.
    let mut cp_root_ks = SigningKeySet::new();
    cp_root_ks
        .generate_and_set_primary(&eng_aws)
        .expect("init root keyset");
    cp_root_ks
        .save_sealed(&cp_root_path, &kek, &aws)
        .expect("save initial root cssk");

    let rotated_root_pk = {
        let srv = ControlPlaneServer::new_with_signing_keyset(eng_aws, cp_root_ks)
            .with_root_cssk_persistence(&cp_root_path, kek.clone())
            .with_persistence_path(&cp_state_path)
            .expect("init control plane");
        let pol_v1 = CryptoPolicy::default_hybrid_l3().validate().expect("pol1");
        let b1 = srv.publish_policy(&pol_v1, 3600).expect("publish seq 1");
        assert_eq!(b1.sequence, 1);
        srv.rotate_root_signing_key()
            .expect("rotate root keyset with atomic cssk persistence");
        srv.root_public_key().expect("root pk")
    };

    {
        let reloaded_root_ks =
            SigningKeySet::load_sealed(&cp_root_path, &kek, &rc).expect("reload rotated root cssk");
        let srv_restarted = ControlPlaneServer::new_with_signing_keyset(eng_rc, reloaded_root_ks)
            .with_root_cssk_persistence(&cp_root_path, kek.clone())
            .with_persistence_path(&cp_state_path)
            .expect("restart control plane on RustCrypto");
        assert_eq!(srv_restarted.root_public_key().expect("pk"), rotated_root_pk);
        let pol_v2 = ValidatedPolicy::from_file("../../../policies/rollover-l3-to-l5.json")
            .unwrap_or_else(|_| CryptoPolicy::default_hybrid_l3().validate().expect("pol2"));
        let b2 = srv_restarted
            .publish_policy(&pol_v2, 3600)
            .expect("publish seq 2 after restart");
        assert_eq!(b2.sequence, 2, "monotonic sequence must survive restart");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for persisted in [
            &csks_path,
            &cssk_path,
            &vault_path,
            &cp_state_path,
            &cp_root_path,
        ] {
            let mode = fs::metadata(persisted)
                .expect("persisted file exists")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", persisted.display());
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

/// @notice Invariant: Portable `SignedPolicyBundle` signed from a YAML omitting `backend:` (or using
///         `backend: "auto"`) on an `AwsLcBackend` Control Plane retains `"backend":"auto"` in its
///         signed payload and verifies + hot-reloads cleanly on both `AwsLcBackend` and `RustCryptoBackend` nodes.
#[test]
fn signed_policy_bundle_auto_backend_portability_across_native_and_pure_rust_nodes() {
    let cp_engine = engine_with_backend(CryptoPolicy::default_hybrid_l3(), BackendKind::AwsLc);
    let (root_pk, root_sk) = cp_engine.generate_signing_keypair().expect("root keygen");

    let portable_yaml = r#"
version: "1.0"
policy_id: "fleet-portable-l5-rollout"
minimum_nist_level: 5
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa87"
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers:
    - "aes-256-gcm"
    - "chacha20-poly1305"
"#;

    let validated = ValidatedPolicy::from_yaml_str(portable_yaml).expect("Shift-Left valid");
    assert_eq!(validated.as_policy().backend, BackendKind::Auto);

    let bundle = SignedPolicyBundle::sign(
        &cp_engine,
        root_sk.as_slice(),
        1,
        1_800_000_000,
        1_800_003_600,
        "cp-root-01",
        &validated,
    )
    .expect("sign bundle");
    assert!(
        bundle.policy_json.contains("\"backend\":\"auto\""),
        "signed bundle must stay portable across heterogeneous native and WASM/pure-Rust nodes"
    );

    let native_node = engine_with_backend(CryptoPolicy::default_hybrid_l3(), BackendKind::AwsLc);
    let wasm_equiv_node =
        engine_with_backend(CryptoPolicy::default_hybrid_l3(), BackendKind::RustCrypto);

    native_node
        .reload_signed_bundle(&bundle, &root_pk, 1_800_000_100)
        .expect("native node accepts signed bundle");
    wasm_equiv_node
        .reload_signed_bundle(&bundle, &root_pk, 1_800_000_100)
        .expect("pure-Rust node accepts signed bundle");
    assert_eq!(
        native_node.active_policy().unwrap().policy_id,
        "fleet-portable-l5-rollout"
    );
    assert_eq!(
        wasm_equiv_node.active_policy().unwrap().policy_id,
        "fleet-portable-l5-rollout"
    );
}

#[derive(Debug, Clone)]
enum FsAction {
    Commit(Vec<u8>),
    StageAndAbort(Vec<u8>),
    InjectCrashResidue(Vec<u8>),
}

fn fs_action_strategy() -> impl Strategy<Value = Vec<FsAction>> {
    let item = prop_oneof![
        5 => prop::collection::vec(any::<u8>(), 0..=4096).prop_map(FsAction::Commit),
        2 => prop::collection::vec(any::<u8>(), 0..=1024).prop_map(FsAction::StageAndAbort),
        2 => prop::collection::vec(any::<u8>(), 0..=512).prop_map(FsAction::InjectCrashResidue),
    ];
    prop::collection::vec(item, 5..=25)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// @notice Stateful Property: Under arbitrary interleaved atomic commits, aborted stagings, and
    ///         simulated power-loss `.tmp` garbage files, the target file always equals the exact last
    ///         committed byte vector (or `NotFound` if never committed), with `0600` Unix mode.
    #[test]
    fn prop_atomic_persistence_state_machine_crash_invariants(
        actions in fs_action_strategy()
    ) {
        let dir = temp_test_dir("prop_fs_sm");
        let target = dir.join("state").join("durable.bin");
        let mut ghost_committed: Option<Vec<u8>> = None;

        for (step, act) in actions.into_iter().enumerate() {
            match act {
                FsAction::Commit(bytes) => {
                    atomic_write_0600(&target, &bytes).expect("atomic commit");
                    ghost_committed = Some(bytes);
                }
                FsAction::StageAndAbort(bytes) => {
                    let staged = stage_atomic_0600(&target, &bytes).expect("stage");
                    prop_assert!(staged.exists());
                    fs::remove_file(&staged).expect("cleanup aborted stage");
                }
                FsAction::InjectCrashResidue(garbage) => {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent).expect("mkdir");
                    }
                    let crash_tmp = PathBuf::from(format!("{}.tmp.crash.{step}", target.display()));
                    fs::write(&crash_tmp, &garbage).expect("inject crash tmp");
                }
            }

            match &ghost_committed {
                None => prop_assert!(!target.exists()),
                Some(expected) => {
                    let disk = fs::read(&target).expect("committed file readable");
                    prop_assert_eq!(&disk, expected);
                    sync_parent_dir(&target).expect("parent dir sync");
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = fs::metadata(&target).expect("meta").permissions().mode() & 0o777;
                        prop_assert_eq!(mode, 0o600);
                    }
                }
            }
        }

        // Also test explicit `stage_atomic_0600` + `atomic_rename_and_sync` handoff.
        let final_payload = b"two-phase-final-commit";
        let staged = stage_atomic_0600(&target, final_payload).expect("stage final");
        atomic_rename_and_sync(&staged, &target).expect("rename and sync final");
        prop_assert!(!staged.exists());
        prop_assert_eq!(fs::read(&target).expect("read final"), final_payload);
        prop_assert!(sync_parent_dir(Path::new("Cargo.toml")).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    /// @notice Differential Property: Arbitrary untrusted/mutated byte streams exhibit zero acceptance
    ///         divergence between `AwsLcBackend` and `RustCryptoBackend` across AEAD, CSKS, CSSK, and Hybrid/PQC Signatures.
    #[test]
    fn prop_differential_untrusted_zero_acceptance_divergence(
        data in prop_oneof![
            Just(Vec::new()),
            prop::collection::vec(Just(0x00u8), 1..=128),
            prop::collection::vec(Just(0xFFu8), 1..=512),
            prop::collection::vec(any::<u8>(), 1..=1024),
        ]
    ) {
        differential_fuzz_untrusted_and_stateful(&data);
    }

    /// @notice Differential Property: Streaming `CSST` files and `CSKS` sealed keysets persisted via
    ///         `atomic_write_0600` under one backend always decrypt bit-for-bit identically under the other backend.
    #[test]
    fn prop_differential_atomic_keyset_and_stream_cross_backend(
        aws_writes_first in any::<bool>(),
        use_l5 in any::<bool>(),
        chunk_size in 1024u32..=4096,
        aad in prop::collection::vec(any::<u8>(), 0..=64),
        payload in prop::collection::vec(any::<u8>(), 0..=6000),
    ) {
        let dir = temp_test_dir("prop_diff_stream");
        let ks_path = dir.join("stream.csks");
        let csst_path = dir.join("payload.csst");
        let kek = SecretBytes::<32>::new([0x6Du8; 32]);

        let base_policy = if use_l5 {
            CryptoPolicy::high_security_l5()
        } else {
            CryptoPolicy::default_hybrid_l3()
        };
        let (writer_kind, reader_kind) = if aws_writes_first {
            (BackendKind::AwsLc, BackendKind::RustCrypto)
        } else {
            (BackendKind::RustCrypto, BackendKind::AwsLc)
        };

        let writer_eng = engine_with_backend(base_policy.clone(), writer_kind);
        let reader_eng = engine_with_backend(base_policy, reader_kind);
        let writer_be = resolve_backend(writer_kind).expect("writer backend");
        let reader_be = resolve_backend(reader_kind).expect("reader backend");

        let mut ks = KemKeySet::new();
        ks.generate_and_set_primary(&writer_eng).expect("keygen");
        ks.save_sealed(&ks_path, &kek, writer_be.as_ref()).expect("atomic save csks");

        let mut src = Cursor::new(&payload);
        let mut ct_buf = Vec::new();
        seal_stream(&writer_eng, &ks, &aad, chunk_size, &mut src, &mut ct_buf).expect("seal_stream");
        atomic_write_0600(&csst_path, &ct_buf).expect("atomic save csst");

        let loaded_ks = KemKeySet::load_sealed(&ks_path, &kek, reader_be.as_ref()).expect("load csks");
        let disk_ct = fs::read(&csst_path).expect("read csst");
        let mut ct_reader = Cursor::new(disk_ct);
        let mut recovered = Vec::new();
        open_stream(&reader_eng, &loaded_ks, &aad, &mut ct_reader, &mut recovered).expect("open_stream");

        prop_assert_eq!(recovered, payload);
        let _ = fs::remove_dir_all(&dir);
    }

    /// @notice Formal Temporal Invariant & Cross-Runtime Differential Equivalence (`AwsLcBackend` == `RustCryptoBackend` == `C-ABI FFI`):
    ///         Across arbitrary and extremal `u64` timestamps (`0`, `60`, `u64::MAX - 5`, `u64::MAX`), token verification
    ///         succeeds iff `(now < exp + skew) && (now + skew >= nbf) && (iat <= now + max(skew, 60))` in exact `u128` arithmetic.
    #[test]
    fn prop_token_clock_skew_exact_u128_temporal_and_ffi_differential_invariants(
        now in prop_oneof![
            Just(0u64),
            Just(60u64),
            Just(1_900_000_000u64),
            Just(u64::MAX - 5),
            Just(u64::MAX),
            any::<u64>(),
        ],
        exp in prop_oneof![
            Just(0u64),
            Just(1_900_000_000u64),
            Just(u64::MAX - 5),
            Just(u64::MAX),
            any::<u64>(),
        ],
        nbf in prop_oneof![
            Just(0u64),
            Just(1_900_000_000u64),
            Just(u64::MAX - 5),
            Just(u64::MAX),
            any::<u64>(),
        ],
        iat in prop_oneof![
            Just(0u64),
            Just(1_900_000_000u64),
            Just(u64::MAX - 5),
            Just(u64::MAX),
            any::<u64>(),
        ],
        skew in prop_oneof![
            Just(0u64),
            Just(1u64),
            Just(5u64),
            Just(60u64),
            Just(120u64),
            Just(u64::MAX),
            0u64..=86_400u64,
        ],
    ) {
        use crypshift_ffi::{
            CrypShiftBuffer, CrypShiftEngine, CrypShiftStatus, crypshift_buffer_free_zeroize,
            crypshift_engine_free, crypshift_engine_new_default,
            crypshift_verify_token_with_trust_bundle_ex,
        };
        use std::ffi::CString;

        let eng_aws = engine_with_backend(CryptoPolicy::default_hybrid_l3(), BackendKind::AwsLc);
        let eng_rc = engine_with_backend(CryptoPolicy::default_hybrid_l3(), BackendKind::RustCrypto);

        let mut sks = SigningKeySet::new();
        let kid = sks.generate_and_set_primary(&eng_aws).expect("sks gen");
        let tb = sks.export_public_trust_bundle();
        let tb_json = tb.to_json_string().expect("tb json");

        let claims = format!(
            "{{\"sub\":\"prop\",\"iss\":\"https://qn.idp\",\"aud\":\"vault\",\"exp\":{exp},\"nbf\":{nbf},\"iat\":{iat}}}"
        );
        let tok = sign_compact_token_with_keyset(&eng_rc, &sks, claims.as_bytes()).expect("sign");

        let expected_ok = (u128::from(now) < u128::from(exp) + u128::from(skew))
            && (u128::from(now) + u128::from(skew) >= u128::from(nbf))
            && (u128::from(iat) <= u128::from(now) + u128::from(skew.max(60)));

        let opts = TokenValidationOptions::new()
            .with_now(now)
            .with_clock_skew(skew)
            .with_issuer("https://qn.idp")
            .with_audience("vault");

        let res_aws = verify_compact_token_with_trust_bundle(&eng_aws, &tb, &tok, &opts);
        let res_rc = verify_compact_token_with_trust_bundle(&eng_rc, &tb, &tok, &opts);
        prop_assert_eq!(res_aws.is_ok(), expected_ok, "AwsLc temporal skew mismatch");
        prop_assert_eq!(res_rc.is_ok(), expected_ok, "RustCrypto temporal skew mismatch");

        let tb_c = CString::new(tb_json).expect("tb cstr");
        let tok_c = CString::new(tok).expect("tok cstr");
        let iss_c = CString::new("https://qn.idp").expect("iss cstr");
        let aud_c = CString::new("vault").expect("aud cstr");

        unsafe {
            let mut ffi_eng: *mut CrypShiftEngine = core::ptr::null_mut();
            prop_assert_eq!(crypshift_engine_new_default(&mut ffi_eng), CrypShiftStatus::Ok);
            let mut out_pt = CrypShiftBuffer { ptr: core::ptr::null_mut(), len: 0, cap: 0 };
            let mut out_suite = CrypShiftBuffer { ptr: core::ptr::null_mut(), len: 0, cap: 0 };
            let mut out_kid = CrypShiftBuffer { ptr: core::ptr::null_mut(), len: 0, cap: 0 };
            let st = crypshift_verify_token_with_trust_bundle_ex(
                ffi_eng,
                tb_c.as_ptr(),
                tok_c.as_ptr(),
                1,
                now,
                skew,
                iss_c.as_ptr(),
                aud_c.as_ptr(),
                &mut out_pt,
                &mut out_suite,
                &mut out_kid,
            );
            if expected_ok {
                prop_assert_eq!(st, CrypShiftStatus::Ok);
                prop_assert_eq!(
                    core::slice::from_raw_parts(out_pt.ptr, out_pt.len),
                    claims.as_bytes()
                );
                prop_assert_eq!(
                    core::slice::from_raw_parts(out_suite.ptr, out_suite.len),
                    b"ed25519-mldsa65"
                );
                let kid_hex = kid.to_hex();
                prop_assert_eq!(
                    core::slice::from_raw_parts(out_kid.ptr, out_kid.len),
                    kid_hex.as_bytes()
                );
            } else {
                prop_assert_eq!(st, CrypShiftStatus::PolicyViolation);
            }
            crypshift_buffer_free_zeroize(&mut out_pt);
            crypshift_buffer_free_zeroize(&mut out_suite);
            crypshift_buffer_free_zeroize(&mut out_kid);
            crypshift_engine_free(ffi_eng);
        }
    }
}

/// @notice Canary Test: Asserts zero legacy organization references exist anywhere in the public source tree.
#[test]
fn canary_zero_legacy_org_references_in_workspace_manifests_and_sources() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let forbidden = ["hack", "syndicate"].concat();

    fn scan_dir(dir: &Path, needle: &str) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                ".git" | "target" | "scripts" | "vectors" | "prebuilds" | "__pycache__"
            ) {
                continue;
            }
            if path.is_dir() {
                scan_dir(&path, needle);
            } else if name_str != "Cargo.lock"
                || path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    != Some("fuzz")
            {
                if let Ok(txt) = fs::read_to_string(&path) {
                    assert!(
                        !txt.to_ascii_lowercase().contains(needle),
                        "legacy brand leakage detected in {}",
                        path.display()
                    );
                }
            }
        }
    }

    scan_dir(repo_root, &forbidden);
}
