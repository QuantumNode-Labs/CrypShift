//! @title CrypShift Release Performance Benchmark
//! @author CrypShift Contributors
//! @notice Measures real-world throughput and latency (microseconds/op) comparing `AwsLcBackend` (C/Assembly)
//!         against `RustCryptoBackend` (100% pure Rust) across all hybrid PQC suites.
//! @dev Run in release mode via: `cargo run --release -p crypshift-verify --example pqc_bench`

use crypshift_core::{
    BackendKind, KemSuite, MAX_KEM_CT_LEN, MAX_KEM_PK_LEN, MAX_KEM_SK_LEN, MAX_SIG_LEN,
    MAX_SIG_PK_LEN, MAX_SIG_SK_LEN, SecretBytes, SharedSecret, SigSuite, resolve_backend,
};
use std::time::Instant;

fn bench_kem(kind: BackendKind, suite: KemSuite, iters: usize) {
    let backend = resolve_backend(kind).expect("backend");
    let mut pk = [0u8; MAX_KEM_PK_LEN];
    let mut sk = SecretBytes::<MAX_KEM_SK_LEN>::zeroed();
    let mut ct = [0u8; MAX_KEM_CT_LEN];
    let mut ss = SharedSecret::zeroed();

    let pk_s = &mut pk[..suite.public_key_len()];
    let sk_s = &mut sk.as_mut_slice()[..suite.secret_key_len()];
    let ct_s = &mut ct[..suite.ciphertext_len()];

    let t0 = Instant::now();
    for _ in 0..iters {
        backend.kem_keygen_into(suite, pk_s, sk_s).unwrap();
    }
    let keygen_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t1 = Instant::now();
    for _ in 0..iters {
        backend.encapsulate_into(suite, pk_s, ct_s, &mut ss).unwrap();
    }
    let encap_us = t1.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t2 = Instant::now();
    for _ in 0..iters {
        backend.decapsulate_into(suite, sk_s, ct_s, &mut ss).unwrap();
    }
    let decap_us = t2.elapsed().as_secs_f64() * 1e6 / iters as f64;

    println!(
        "{:<10} | {:<16} | keygen: {:7.1} us | encap: {:7.1} us | decap: {:7.1} us",
        backend.backend_name(),
        suite.as_str(),
        keygen_us,
        encap_us,
        decap_us
    );
}

fn bench_sig(kind: BackendKind, suite: SigSuite, iters: usize) {
    let backend = resolve_backend(kind).expect("backend");
    let mut pk = [0u8; MAX_SIG_PK_LEN];
    let mut sk = SecretBytes::<MAX_SIG_SK_LEN>::zeroed();
    let mut sig = [0u8; MAX_SIG_LEN];
    let msg = b"CrypShift benchmark payload 2026";

    let pk_s = &mut pk[..suite.public_key_len()];
    let sk_s = &mut sk.as_mut_slice()[..suite.secret_key_len()];
    let sig_s = &mut sig[..suite.signature_len()];

    let t0 = Instant::now();
    for _ in 0..iters {
        backend.sig_keygen_into(suite, pk_s, sk_s).unwrap();
    }
    let keygen_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t1 = Instant::now();
    for _ in 0..iters {
        backend.sign_into(suite, sk_s, msg, sig_s).unwrap();
    }
    let sign_us = t1.elapsed().as_secs_f64() * 1e6 / iters as f64;

    let t2 = Instant::now();
    for _ in 0..iters {
        backend.verify(suite, pk_s, msg, sig_s).unwrap();
    }
    let verify_us = t2.elapsed().as_secs_f64() * 1e6 / iters as f64;

    println!(
        "{:<10} | {:<16} | keygen: {:7.1} us | sign:  {:7.1} us | verify:{:7.1} us",
        backend.backend_name(),
        suite.as_str(),
        keygen_us,
        sign_us,
        verify_us
    );
}

fn main() {
    let iters = 200;
    println!("CrypShift Hybrid PQC Release Benchmark ({iters} iterations/op)");
    println!("----------------------------------------------------------------------------------");
    for kind in [BackendKind::AwsLc, BackendKind::RustCrypto] {
        bench_kem(kind, KemSuite::X25519MlKem768, iters);
        bench_kem(kind, KemSuite::X25519MlKem1024, iters);
    }
    println!("----------------------------------------------------------------------------------");
    for kind in [BackendKind::AwsLc, BackendKind::RustCrypto] {
        bench_sig(kind, SigSuite::Ed25519MlDsa65, iters);
        bench_sig(kind, SigSuite::Ed25519MlDsa87, iters);
    }
}
