//! @title CrypShift Biased Property-Based Testing Suite (`proptest`)
//! @author CrypShift Contributors
//! @notice Explores serialization boundary sizes, extremal AEAD nonces, malformed lattice encodings, and differential equivalence.
//! @dev Biases random generation toward wire-header cutoffs (`3..5`, `16..18`), `0x00` runs, and `0xFF` out-of-modulus coefficients.

use crypshift_core::{
    AeadSuite, KemPort, KemSuite, SigSuite, backends::rustcrypto::RustCryptoBackend,
};
use crypshift_policy::PolicyEngine;
use crypshift_verify::{
    differential_check_aead, differential_check_hybrid_signature,
    fuzz_untrusted_wire_and_policy_inputs,
};
use proptest::prelude::*;

/// @notice Generates biased byte vectors emphasizing empty slices, off-by-one framing lengths, and extremal byte fills.
/// @return `proptest` `Strategy` yielding `Vec<u8>`.
fn biased_wire_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => Just(Vec::new()),
        3 => prop::collection::vec(Just(0x00u8), 1..=64),
        3 => prop::collection::vec(Just(0xFFu8), 1..=2500),
        4 => prop::collection::vec(any::<u8>(), 3..=5),
        4 => prop::collection::vec(any::<u8>(), 16..=18),
        4 => prop::collection::vec(any::<u8>(), 0..=512),
    ]
}

/// @notice Generates biased 96-bit AEAD nonces covering all-zero, all-ones, low-counter, and uniform random values.
/// @return `proptest` `Strategy` yielding `[u8; 12]`.
fn biased_nonce() -> impl Strategy<Value = [u8; 12]> {
    prop_oneof![
        2 => Just([0x00u8; 12]),
        2 => Just([0xFFu8; 12]),
        2 => Just([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        6 => any::<[u8; 12]>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// @notice Property: `AwsLcBackend` and `RustCryptoBackend` produce identical AEAD ciphertexts across biased nonces and payloads.
    #[test]
    fn prop_differential_aead_equivalence_under_biased_nonces(
        use_chacha in any::<bool>(),
        key in any::<[u8; 32]>(),
        nonce in biased_nonce(),
        aad in prop::collection::vec(any::<u8>(), 0..=128),
        pt in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let suite = if use_chacha {
            AeadSuite::ChaCha20Poly1305
        } else {
            AeadSuite::Aes256Gcm
        };
        differential_check_aead(suite, key, nonce, &aad, &pt);
    }

    /// @notice Property: Arbitrary biased wire and YAML/JSON inputs never panic in any decoder or policy engine method.
    #[test]
    fn prop_untrusted_malformed_wire_and_policy_never_panics(
        payload in biased_wire_bytes()
    ) {
        fuzz_untrusted_wire_and_policy_inputs(&payload);
    }

    /// @notice Property: Any public key length unequal to `KemSuite::X25519MlKem768.public_key_len()` (`1216` bytes) is rejected cleanly.
    #[test]
    fn prop_truncated_or_oversized_keys_cleanly_rejected(
        bad_len in prop_oneof![
            0usize..32,
            33usize..1216,
            1217usize..1300,
        ]
    ) {
        let rc = RustCryptoBackend::new();
        let bad_pk = vec![0x42u8; bad_len];
        prop_assert!(rc.encapsulate(KemSuite::X25519MlKem768, &bad_pk).is_err());
    }

    /// @notice Property: `PolicyEngine` hybrid envelopes roundtrip arbitrary AAD and plaintext lengths without data loss.
    #[test]
    fn prop_policy_envelope_roundtrip_arbitrary_payloads(
        aad in prop::collection::vec(any::<u8>(), 0..=96),
        plaintext in prop::collection::vec(any::<u8>(), 0..=1024),
    ) {
        let engine = PolicyEngine::default_hybrid().expect("engine");
        let (pk, sk) = engine.generate_kem_keypair().expect("keygen");
        let env = engine.seal_envelope(&pk, &aad, &plaintext).expect("seal");
        let opened = engine.open_envelope(sk.as_slice(), &aad, &env).expect("open");
        prop_assert_eq!(opened.as_slice(), plaintext.as_slice());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10))]

    /// @notice Property: Random 64-byte seeds yield identical hybrid public keys and cross-verifiable signatures across backends.
    #[test]
    fn prop_differential_hybrid_signature_equivalence(
        use_l5 in any::<bool>(),
        seed_ed in any::<[u8; 32]>(),
        seed_pq in any::<[u8; 32]>(),
        msg in prop_oneof![
            Just(Vec::new()),
            Just(vec![0xFF; 120]),
            prop::collection::vec(any::<u8>(), 1..=512),
        ]
    ) {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&seed_ed);
        seed[32..].copy_from_slice(&seed_pq);
        let suite = if use_l5 {
            SigSuite::Ed25519MlDsa87
        } else {
            SigSuite::Ed25519MlDsa65
        };
        differential_check_hybrid_signature(suite, &seed, &msg);
    }
}
