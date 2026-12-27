//! @title CrypShift Differential libFuzzer Target
//! @author CrypShift Contributors
//! @notice Continuous differential fuzzing target comparing `AwsLcBackend` against `RustCryptoBackend`.
//! @dev Invoked via `cargo +nightly fuzz run fuzz_differential`.

#![no_main]

use crypshift_core::{AeadSuite, SigSuite};
use crypshift_verify::{
    differential_check_aead, differential_check_hybrid_signature,
    differential_fuzz_untrusted_and_stateful,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let mut seed_buf = [0u8; 64];
    if data.len() >= 65 {
        seed_buf.copy_from_slice(&data[1..65]);
    } else if data.len() > 1 {
        let rem = &data[1..];
        for (i, slot) in seed_buf.iter_mut().enumerate() {
            *slot = rem[i % rem.len()];
        }
    }
    let payload = if data.len() > 65 { &data[65..] } else { &data[1..] };

    let sig_suite = match selector & 0x03 {
        0 => SigSuite::Ed25519MlDsa65,
        1 => SigSuite::Ed25519MlDsa87,
        2 => SigSuite::MlDsa65,
        _ => SigSuite::MlDsa87,
    };
    differential_check_hybrid_signature(sig_suite, &seed_buf[..sig_suite.secret_key_len()], payload);

    let mut key = [0u8; 32];
    key.copy_from_slice(&seed_buf[..32]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&seed_buf[32..44]);
    let aead_suite = if selector & 4 == 0 {
        AeadSuite::Aes256Gcm
    } else {
        AeadSuite::ChaCha20Poly1305
    };
    differential_check_aead(aead_suite, key, nonce, &seed_buf[44..64], payload);
    differential_fuzz_untrusted_and_stateful(data);
});
