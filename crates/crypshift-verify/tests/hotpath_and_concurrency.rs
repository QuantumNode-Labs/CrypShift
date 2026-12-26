//! @title CrypShift Zero-Allocation Hot Path and Multi-Thread Contention Verification
//! @author CrypShift Contributors
//! @notice Enforces exact zero heap allocations on critical cryptographic combiners, validators, and wire headers
//!         via a custom `GlobalAlloc` counter, and stress-tests `PolicyEngine` under concurrent hot-reload contention.

use crypshift_core::{
    AeadSuite, BackendKind, InMemoryKeyStore, KemPort, KemSuite, KeyCustodyPort, SecretBytes,
    SecretVec, SharedSecret, SigSuite,
    backends::rustcrypto::RustCryptoBackend,
    combine_classical_kem_secret, combine_hybrid_kem_secret, compute_hybrid_sig_representative,
    derive_aead_key, validate_and_extract_mlkem_ek,
};
use crypshift_policy::{CryptoPolicy, EnvelopeHeader, PolicyEngine, PolicyError, ValidatedPolicy, WireHeader};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

thread_local! {
    /// @notice Per-thread flag enabling allocation counting during zero-alloc hot-path assertions.
    static COUNT_ENABLED: Cell<bool> = const { Cell::new(false) };
    /// @notice Per-thread counter recording heap allocations triggered inside a zero-alloc scope.
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
}

/// @title CountingAllocator
/// @notice Custom `GlobalAlloc` wrapper delegating to `std::alloc::System` while counting allocations on guarded threads.
struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

/// @notice Executes `f` and returns the exact number of heap allocations performed by the current thread.
fn count_thread_allocations<F: FnOnce()>(f: F) -> usize {
    ALLOC_COUNT.with(|c| c.set(0));
    COUNT_ENABLED.with(|e| e.set(true));
    f();
    COUNT_ENABLED.with(|e| e.set(false));
    ALLOC_COUNT.with(|c| c.get())
}

/// @notice Verifies exact `0` heap allocations across combiners, FIPS 203 dk validation, HKDF, SecretBytes, and wire headers.
#[test]
fn hot_path_combiners_validators_and_headers_perform_zero_heap_allocations() {
    let rc = RustCryptoBackend::new();
    let (_, kem_sk) = rc.kem_keygen(KemSuite::X25519MlKem768).expect("keygen");

    let ss_pqc = SecretBytes::<32>::new([0x11; 32]);
    let ss_ecdh = SecretBytes::<32>::new([0x22; 32]);
    let ct_ecdh = [0x33u8; 32];
    let ct_pqc = [0x44u8; 1088];
    let pk_ecdh = [0x55u8; 32];
    let pk_pqc = [0x66u8; 1184];
    let full_sig_pk = [0x77u8; 32 + 1952];
    let nonce = [0x88u8; 12];
    let msg = [0x99u8; 256];

    let mut out_ss = SharedSecret::zeroed();
    let mut out_aead_key = SecretBytes::<32>::zeroed();

    let allocs = count_thread_allocations(|| {
        combine_hybrid_kem_secret(
            KemSuite::X25519MlKem768,
            &ss_pqc,
            &ss_ecdh,
            &ct_ecdh,
            &ct_pqc,
            &pk_ecdh,
            &pk_pqc,
            &mut out_ss,
        );
        combine_classical_kem_secret(
            KemSuite::ClassicalX25519,
            &ss_ecdh,
            &ct_ecdh,
            &pk_ecdh,
            &mut out_ss,
        );
        let _rep = compute_hybrid_sig_representative(SigSuite::Ed25519MlDsa65, &full_sig_pk, &msg);
        let ek = validate_and_extract_mlkem_ek(KemSuite::X25519MlKem768, &kem_sk.as_slice()[32..])
            .expect("valid ek");
        assert_eq!(ek.len(), 1184);

        derive_aead_key(&out_ss, Some(&nonce), b"zero-alloc-kdf", &mut out_aead_key)
            .expect("hkdf");

        let copy = SecretBytes::<32>::try_from_slice(out_aead_key.as_slice(), "zero-alloc")
            .expect("from slice");
        assert_eq!(copy, out_aead_key);

        let hdr = WireHeader::for_kem(KemSuite::X25519MlKem768).encode();
        let (dec_hdr, _) = WireHeader::decode(&hdr).expect("decode hdr");
        assert_eq!(dec_hdr.suite_id, KemSuite::X25519MlKem768.wire_id());

        let env_hdr = EnvelopeHeader {
            kem_suite: KemSuite::X25519MlKem768,
            aead_suite: AeadSuite::Aes256Gcm,
            nonce,
        }
        .encode();
        let (dec_env, _) = EnvelopeHeader::decode(&env_hdr).expect("decode env hdr");
        assert_eq!(dec_env.aead_suite, AeadSuite::Aes256Gcm);
    });

    assert_eq!(
        allocs, 0,
        "expected 0 heap allocations on CrypShift hot path, observed {allocs}"
    );
}

/// @notice Stress-tests `Arc<PolicyEngine>` with 6 concurrent worker threads performing KEM/Signature/AEAD
///         operations while a coordinator thread executes 24 live `reload_policy()` transitions and invalid reloads.
#[test]
fn concurrent_workers_under_live_policy_hot_reload_never_deadlock_or_corrupt() {
    let engine = Arc::new(PolicyEngine::default_hybrid().expect("default engine"));
    let stop = Arc::new(AtomicBool::new(false));

    let rollover_yaml = r#"
version: "1.0"
policy_id: "concurrent-rollover"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem768", "x25519-mlkem1024"]
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites: ["ed25519-mldsa65", "ed25519-mldsa87"]
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers: ["aes-256-gcm", "chacha20-poly1305"]
"#;

    let mut handles = Vec::new();
    for worker_id in 0..6usize {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            let mut ops = 0usize;
            while !stop_flag.load(Ordering::Relaxed) || ops < 6 {
                let active = eng.active_policy().expect("read policy");
                assert!(active.require_hybrid);
                assert!(active.minimum_nist_level >= 3);

                // Keygen + Seal + Open (may return SuiteDisallowedByPolicy if coordinator swaps to strict L5 mid-flight)
                if let Ok((pk, sk)) = eng.generate_kem_keypair() {
                    let payload = format!("worker-{worker_id}-op-{ops}");
                    if let Ok(env) = eng.seal_envelope(&pk, b"concurrent-aad", payload.as_bytes()) {
                        match eng.open_envelope(sk.as_slice(), b"concurrent-aad", &env) {
                            Ok(pt) => assert_eq!(pt.as_slice(), payload.as_bytes()),
                            Err(PolicyError::SuiteDisallowedByPolicy { .. }) => {}
                            Err(other) => panic!("unexpected envelope error under contention: {other}"),
                        }
                    }
                }

                // Keygen + Sign + Verify
                if let Ok((spk, ssk)) = eng.generate_signing_keypair() {
                    let msg = format!("sig-{worker_id}-{ops}");
                    if let Ok(sig) = eng.sign(ssk.as_slice(), msg.as_bytes()) {
                        match eng.verify(&spk, msg.as_bytes(), &sig) {
                            Ok(_) => {}
                            Err(PolicyError::SuiteDisallowedByPolicy { .. }) => {}
                            Err(other) => panic!("unexpected verify error under contention: {other}"),
                        }
                    }
                }
                ops += 1;
            }
        }));
    }

    // Coordinator thread performs 24 rapid hot-reloads including invalid classical rejection checks
    let p_l3 = CryptoPolicy::default_hybrid_l3().validate().unwrap();
    let p_rollover = ValidatedPolicy::from_yaml_str(rollover_yaml).unwrap();
    let p_l5 = CryptoPolicy::high_security_l5().validate().unwrap();

    for round in 0..24usize {
        let target = match round % 3 {
            0 => p_rollover.clone(),
            1 => p_l5.clone(),
            _ => p_l3.clone(),
        };
        engine.reload_policy(target).expect("hot reload");

        // Attempt invalid downgrade in parallel
        let bad = ValidatedPolicy::from_yaml_str(
            "version: \"1.0\"\npolicy_id: \"bad\"\nrequire_hybrid: true\n\
             kem:\n  active_suite: \"classical-x25519\"\n  allowed_decapsulation_suites: [\"classical-x25519\"]\n\
             signature:\n  active_suite: \"ed25519-mldsa65\"\n  allowed_verification_suites: [\"ed25519-mldsa65\"]\n\
             aead:\n  active_cipher: \"aes-256-gcm\"\n",
        );
        assert!(bad.is_err());
    }

    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("worker thread completed cleanly");
    }
}

/// @notice Verifies `InMemoryKeyStore::with_secret_key` performs zero heap allocations during scoped secret reads.
#[test]
fn custody_scoped_secret_access_performs_zero_heap_allocations() {
    let mut store = InMemoryKeyStore::new();
    store
        .store_secret_key("hot-path-key", SecretVec::new(vec![0xAB; 64]))
        .expect("store");

    let allocs = count_thread_allocations(|| {
        let len = store
            .with_secret_key("hot-path-key", |bytes| Ok(bytes.len()))
            .expect("scoped read");
        assert_eq!(len, 64);
    });
    assert_eq!(
        allocs, 0,
        "InMemoryKeyStore::with_secret_key must not clone or allocate on heap"
    );
}

/// @notice Stress-tests concurrent cross-backend hot-reloading (`AwsLc` <-> `RustCrypto`) while workers
///         continually exchange envelopes and signatures across backend boundaries.
#[test]
fn concurrent_cross_backend_hot_reload_preserves_interoperability() {
    let mut p_aws = CryptoPolicy::default_hybrid_l3();
    p_aws.backend = BackendKind::AwsLc;
    let v_aws = p_aws.validate().unwrap();

    let mut p_rc = CryptoPolicy::default_hybrid_l3();
    p_rc.backend = BackendKind::RustCrypto;
    let v_rc = p_rc.validate().unwrap();

    let engine = Arc::new(PolicyEngine::new(v_aws.clone()).expect("aws engine"));
    let stop = Arc::new(AtomicBool::new(false));

    let mut workers = Vec::new();
    for worker_id in 0..4usize {
        let eng = Arc::clone(&engine);
        let stop_flag = Arc::clone(&stop);
        workers.push(thread::spawn(move || {
            let mut count = 0usize;
            while !stop_flag.load(Ordering::Relaxed) || count < 4 {
                let (pk, sk) = eng.generate_kem_keypair().expect("kem keygen");
                let msg = format!("cross-backend-{worker_id}-{count}");
                let env = eng
                    .seal_envelope(&pk, b"x-backend", msg.as_bytes())
                    .expect("seal");
                let pt = eng
                    .open_envelope(sk.as_slice(), b"x-backend", &env)
                    .expect("open");
                assert_eq!(pt.as_slice(), msg.as_bytes());

                let (spk, ssk) = eng.generate_signing_keypair().expect("sig keygen");
                let sig = eng.sign(ssk.as_slice(), msg.as_bytes()).expect("sign");
                let suite = eng.verify(&spk, msg.as_bytes(), &sig).expect("verify");
                assert_eq!(suite, SigSuite::Ed25519MlDsa65);
                count += 1;
            }
        }));
    }

    for round in 0..16usize {
        let next = if round % 2 == 0 {
            v_rc.clone()
        } else {
            v_aws.clone()
        };
        engine.reload_policy(next).expect("swap backend");
    }

    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().expect("worker joined cleanly");
    }
}

