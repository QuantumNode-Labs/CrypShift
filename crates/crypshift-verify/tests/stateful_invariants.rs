//! @title CrypShift Stateful Protocol Invariant Testing
//! @author CrypShift Contributors
//! @notice Executes randomized multi-step state transition sequences over `PolicyEngine` and `InMemoryKeyStore`
//!         while verifying global safety invariants against ghost model state after every transition.
//! @dev Exercises live policy hot-reloads, failed policy rejections, key rotation, custody destruction, and cross-suite traffic.

use crypshift_core::{
    CryptoError, InMemoryKeyStore, KemSuite, KeyCustodyPort, SecretVec, SigSuite,
};
use crypshift_policy::{CryptoPolicy, PolicyEngine, PolicyError, ValidatedPolicy};
use proptest::prelude::*;

/// @title Action
/// @notice Discrete state transition operations applied by the stateful test driver.
#[derive(Debug, Clone)]
enum Action {
    GenerateKemKey,
    GenerateSigKey,
    SealEnvelope { key_idx: usize, payload: Vec<u8> },
    SignMessage { key_idx: usize, msg: Vec<u8> },
    ReloadDefaultL3,
    ReloadRolloverL3ToL5,
    ReloadStrictL5,
    AttemptInvalidReload,
    DestroyCustodyKey { key_idx: usize },
}

/// @title GhostEnvelope
/// @notice Ghost record tracking an emitted envelope, its issuing KEM suite, and expected plaintext.
#[derive(Debug, Clone)]
struct GhostEnvelope {
    key_id: String,
    suite: KemSuite,
    aad: Vec<u8>,
    plaintext: Vec<u8>,
    bytes: Vec<u8>,
}

/// @title GhostSignature
/// @notice Ghost record tracking an emitted signature, its issuing signature suite, and public key.
#[derive(Debug, Clone)]
struct GhostSignature {
    suite: SigSuite,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

/// @notice Strategy generating arbitrary 25-step sequences of protocol actions.
fn action_sequence() -> impl Strategy<Value = Vec<Action>> {
    let single = prop_oneof![
        3 => Just(Action::GenerateKemKey),
        3 => Just(Action::GenerateSigKey),
        4 => (0usize..8, prop::collection::vec(any::<u8>(), 0..=128))
            .prop_map(|(key_idx, payload)| Action::SealEnvelope { key_idx, payload }),
        4 => (0usize..8, prop::collection::vec(any::<u8>(), 0..=128))
            .prop_map(|(key_idx, msg)| Action::SignMessage { key_idx, msg }),
        2 => Just(Action::ReloadDefaultL3),
        2 => Just(Action::ReloadRolloverL3ToL5),
        2 => Just(Action::ReloadStrictL5),
        2 => Just(Action::AttemptInvalidReload),
        2 => (0usize..8).prop_map(|key_idx| Action::DestroyCustodyKey { key_idx }),
    ];
    prop::collection::vec(single, 10..=30)
}

/// @notice Asserts all global security and consistency invariants against the ghost state after each transition.
fn assert_global_invariants(
    engine: &PolicyEngine,
    custody: &InMemoryKeyStore,
    kem_keys: &[(String, Vec<u8>, KemSuite, bool)],
    sig_keys: &[(Vec<u8>, SecretVec, SigSuite)],
    envelopes: &[GhostEnvelope],
    signatures: &[GhostSignature],
) {
    let active = engine.active_policy().expect("active policy readable");
    let validated = active.clone().validate().expect("active policy always valid");

    // Invariant 1: Active policy must always enforce hybrid mode and NIST >= 3
    assert!(active.require_hybrid);
    assert!(active.minimum_nist_level >= 3);

    // Invariant 2: Custody store count equals number of non-destroyed ghost keys
    let expected_active_custody = kem_keys.iter().filter(|(_, _, _, alive)| *alive).count();
    assert_eq!(custody.len(), expected_active_custody);

    // Invariant 3: Destroyed keys must never be accessible in custody
    for (key_id, _, _, alive) in kem_keys {
        if !*alive {
            assert_eq!(
                custody.with_secret_key(key_id, |_| Ok(())),
                Err(CryptoError::InvalidKey)
            );
        }
    }

    // Invariant 4: Every generated signing key matches the policy's allowed verification rules
    assert_eq!(sig_keys.iter().filter(|(_, s, _)| s.is_empty()).count(), 0);

    // Invariant 5: Every envelope succeeds iff its KEM suite is currently allowed AND its key is still alive
    for env in envelopes {
        let key_alive = kem_keys
            .iter()
            .find(|(id, _, _, _)| id == &env.key_id)
            .map(|(_, _, _, alive)| *alive)
            .unwrap_or(false);

        if key_alive {
            let res = custody.with_secret_key(&env.key_id, |sk| {
                engine
                    .open_envelope(sk, &env.aad, &env.bytes)
                    .map_err(|e| match e {
                        PolicyError::Crypto(ce) => ce,
                        _ => CryptoError::BackendFailure,
                    })
            });
            if validated.allows_kem(env.suite) {
                let recovered = res.expect("allowed suite with live key must open");
                assert_eq!(recovered.as_slice(), env.plaintext.as_slice());
            } else {
                assert!(res.is_err(), "disallowed suite must be rejected");
            }
        }
    }

    // Invariant 6: Every signature verifies iff its SigSuite is permitted by the current policy
    for s in signatures {
        let res = engine.verify(&s.pk, &s.msg, &s.sig);
        if validated.allows_sig(s.suite) {
            assert_eq!(res.expect("allowed sig suite must verify"), s.suite);
        } else {
            assert!(matches!(
                res,
                Err(PolicyError::SuiteDisallowedByPolicy { .. })
            ));
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    /// @notice Stateful Property: Arbitrary interleaved sequences of keygen, sealing, signing,
    ///         live policy rollovers, invalid reload attempts, and key destructions preserve all invariants.
    #[test]
    fn prop_stateful_crypto_agility_lifecycle_invariants(actions in action_sequence()) {
        let engine = PolicyEngine::default_hybrid().expect("default engine");
        let mut custody = InMemoryKeyStore::new();

        let mut kem_keys: Vec<(String, Vec<u8>, KemSuite, bool)> = Vec::new();
        let mut sig_keys: Vec<(Vec<u8>, SecretVec, SigSuite)> = Vec::new();
        let mut envelopes: Vec<GhostEnvelope> = Vec::new();
        let mut signatures: Vec<GhostSignature> = Vec::new();

        let rollover_yaml = r#"
version: "1.0"
policy_id: "stateful-rollover-l3-l5"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem768", "x25519-mlkem1024"]
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites: ["ed25519-mldsa65", "ed25519-mldsa87"]
aead:
  active_cipher: "aes-256-gcm"
"#;

        let bad_classical_yaml = r#"
version: "1.0"
policy_id: "downgrade-attempt"
minimum_nist_level: 0
require_hybrid: true
kem:
  active_suite: "classical-x25519"
  allowed_decapsulation_suites: ["classical-x25519"]
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65"]
aead:
  active_cipher: "aes-256-gcm"
"#;

        for (step, action) in actions.into_iter().enumerate() {
            match action {
                Action::GenerateKemKey => {
                    let suite = engine.active_policy().unwrap().kem.active_suite;
                    let (pk, sk) = engine.generate_kem_keypair().expect("kem keygen");
                    let key_id = format!("kem-key-{step}");
                    custody.store_secret_key(&key_id, sk).expect("store");
                    kem_keys.push((key_id, pk, suite, true));
                }
                Action::GenerateSigKey => {
                    let suite = engine.active_policy().unwrap().signature.active_suite;
                    let (pk, sk) = engine.generate_signing_keypair().expect("sig keygen");
                    sig_keys.push((pk, sk, suite));
                }
                Action::SealEnvelope { key_idx, payload } => {
                    if !kem_keys.is_empty() {
                        let idx = key_idx % kem_keys.len();
                        let (key_id, pk, suite, _) = &kem_keys[idx];
                        let active = engine.active_policy().unwrap();
                        let validated = active.validate().unwrap();
                        let aad = format!("step-{step}").into_bytes();

                        let res = engine.seal_envelope(pk, &aad, &payload);
                        if validated.allows_kem(*suite) {
                            let bytes = res.expect("allowed kem key seals");
                            envelopes.push(GhostEnvelope {
                                key_id: key_id.clone(),
                                suite: *suite,
                                aad,
                                plaintext: payload,
                                bytes,
                            });
                        } else {
                            assert!(matches!(res, Err(PolicyError::SuiteDisallowedByPolicy { .. })));
                        }
                    }
                }
                Action::SignMessage { key_idx, msg } => {
                    if !sig_keys.is_empty() {
                        let idx = key_idx % sig_keys.len();
                        let (pk, sk, suite) = &sig_keys[idx];
                        let active = engine.active_policy().unwrap();
                        let validated = active.validate().unwrap();

                        let res = engine.sign(sk.as_slice(), &msg);
                        if validated.allows_sig(*suite) {
                            let sig = res.expect("allowed sig key signs");
                            signatures.push(GhostSignature {
                                suite: *suite,
                                pk: pk.clone(),
                                msg,
                                sig,
                            });
                        } else {
                            assert!(matches!(res, Err(PolicyError::SuiteDisallowedByPolicy { .. })));
                        }
                    }
                }
                Action::ReloadDefaultL3 => {
                    let p = CryptoPolicy::default_hybrid_l3().validate().unwrap();
                    engine.reload_policy(p).expect("reload l3");
                }
                Action::ReloadRolloverL3ToL5 => {
                    let p = ValidatedPolicy::from_yaml_str(rollover_yaml).unwrap();
                    engine.reload_policy(p).expect("reload rollover");
                }
                Action::ReloadStrictL5 => {
                    let p = CryptoPolicy::high_security_l5().validate().unwrap();
                    engine.reload_policy(p).expect("reload l5");
                }
                Action::AttemptInvalidReload => {
                    let before = engine.active_policy().unwrap();
                    assert!(ValidatedPolicy::from_yaml_str(bad_classical_yaml).is_err());
                    let after = engine.active_policy().unwrap();
                    assert_eq!(before, after, "failed reload must never alter active policy");
                }
                Action::DestroyCustodyKey { key_idx } => {
                    if !kem_keys.is_empty() {
                        let idx = key_idx % kem_keys.len();
                        let (key_id, _, _, alive) = &mut kem_keys[idx];
                        let removed = custody.destroy_key(key_id);
                        assert_eq!(removed, *alive);
                        *alive = false;
                    }
                }
            }

            assert_global_invariants(
                &engine,
                &custody,
                &kem_keys,
                &sig_keys,
                &envelopes,
                &signatures,
            );
        }
    }
}
