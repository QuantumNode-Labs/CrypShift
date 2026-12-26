//! @title CrypShift Adversarial Exploit Proof-of-Concept Suite
//! @author CrypShift Contributors
//! @notice Red-team exploit tests attempting to break hybrid binding, key validation, wire framing, and memory safety.
//! @dev Every test models a concrete cryptographic or protocol-level attack vector and asserts deterministic rejection.

use crypshift_core::{
    AeadSuite, CryptoError, KemPort, KemSuite, MAX_KEM_CT_LEN, MAX_KEM_SK_LEN, SecretBytes,
    SharedSecret, SignaturePort, SigSuite,
    backends::{awslc::AwsLcBackend, rustcrypto::RustCryptoBackend},
    validate_and_extract_mlkem_ek,
};
use crypshift_policy::{PolicyEngine, PolicyError, WireHeader};

/// @notice Exploit PoC: Signature Stripping and Suite Downgrade Attack.
/// @dev Attacker captures a valid `Ed25519-MLDSA65` signature, strips off the ML-DSA-65 component,
///      and re-tags both public key and signature with `ClassicalEd25519` (`0x30`) against a permissive policy.
///      Must fail because `suite.wire_id()` and `SHA3-256(full_public_key)` are cryptographically bound into `M'`.
#[test]
fn attack_signature_stripping_and_suite_downgrade_fails() {
    let hybrid_engine = PolicyEngine::default_hybrid().expect("hybrid engine");
    let (hybrid_pk, hybrid_sk) = hybrid_engine.generate_signing_keypair().expect("keygen");
    let msg = b"authorize-wire-transfer:1000000";
    let hybrid_sig = hybrid_engine
        .sign(hybrid_sk.as_slice(), msg)
        .expect("hybrid sign");

    // Extract raw Ed25519 public key (32B after 4B WireHeader) and Ed25519 signature (64B after 4B WireHeader)
    let stripped_ed_pk = &hybrid_pk[WireHeader::LEN..WireHeader::LEN + 32];
    let stripped_ed_sig = &hybrid_sig[WireHeader::LEN..WireHeader::LEN + 64];

    // Re-tag as ClassicalEd25519 (0x30)
    let classical_hdr = WireHeader::for_sig(SigSuite::ClassicalEd25519).encode();
    let mut forged_pk = Vec::with_capacity(WireHeader::LEN + 32);
    forged_pk.extend_from_slice(&classical_hdr);
    forged_pk.extend_from_slice(stripped_ed_pk);

    let mut forged_sig = Vec::with_capacity(WireHeader::LEN + 64);
    forged_sig.extend_from_slice(&classical_hdr);
    forged_sig.extend_from_slice(stripped_ed_sig);

    // Even against a deliberately permissive policy allowing ClassicalEd25519, verification MUST fail!
    let permissive_yaml = r#"
version: "1.0"
policy_id: "permissive-transition"
minimum_nist_level: 0
require_hybrid: false
kem:
  active_suite: "x25519-mlkem768"
  allowed_decapsulation_suites: ["x25519-mlkem768"]
signature:
  active_suite: "classical-ed25519"
  allowed_verification_suites: ["classical-ed25519", "ed25519-mldsa65"]
aead:
  active_cipher: "aes-256-gcm"
"#;
    let permissive_engine = PolicyEngine::from_yaml_str(permissive_yaml).expect("permissive");
    let res = permissive_engine.verify(&forged_pk, msg, &forged_sig);
    assert!(matches!(
        res,
        Err(PolicyError::Crypto(CryptoError::VerificationFailed))
    ));
}

/// @notice Exploit PoC: Rogue Key-Substitution Attack on Hybrid Signatures.
/// @dev Attacker replaces the classical Ed25519 public key inside a victim's hybrid public key
///      with the attacker's own Ed25519 key while keeping the victim's ML-DSA-65 signature intact.
///      Even if the attacker re-signs the classical half, changing `full_public_key` invalidates the ML-DSA-65 signature.
#[test]
fn attack_rogue_public_key_substitution_invalidates_pqc_half() {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let suite = SigSuite::Ed25519MlDsa65;
    let msg = b"contract-commitment-v1";

    let (victim_pk, victim_sk) = aws.sig_keygen(suite).expect("victim keygen");
    let (attacker_pk, attacker_sk) = rc.sig_keygen(suite).expect("attacker keygen");

    let victim_sig = aws.sign(suite, victim_sk.as_slice(), msg).expect("victim sign");
    let attacker_sig = rc
        .sign(suite, attacker_sk.as_slice(), msg)
        .expect("attacker sign");

    // Splice attacker's Ed25519 PK with victim's ML-DSA-65 PK, and splice signatures
    let mut spliced_pk = victim_pk.clone();
    spliced_pk[..32].copy_from_slice(&attacker_pk[..32]);

    let mut spliced_sig = victim_sig.clone();
    spliced_sig[..64].copy_from_slice(&attacker_sig[..64]);

    assert_eq!(
        aws.verify(suite, &spliced_pk, msg, &spliced_sig),
        Err(CryptoError::VerificationFailed)
    );
    assert_eq!(
        rc.verify(suite, &spliced_pk, msg, &spliced_sig),
        Err(CryptoError::VerificationFailed)
    );
}

/// @notice Exploit PoC: Small-Order Torsion Point Injection on Ed25519 Public Keys.
/// @dev Attacker supplies known Curve25519 small-order torsion points (identity `0x01, 0x00..` and all-zero)
///      to attempt trivial signature forgery `(R = identity, S = 0)`. Both backends must reject.
#[test]
fn attack_ed25519_small_order_torsion_key_rejected_by_both_backends() {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();
    let suite = SigSuite::Ed25519MlDsa65;
    let msg = b"forged-message";

    let (mut pk, sk) = aws.sig_keygen(suite).expect("keygen");
    let sig = aws.sign(suite, sk.as_slice(), msg).expect("sign");

    // Compressed EdwardsY identity point = [1, 0, ..., 0] and all-zero invalid/small-order encoding
    let torsion_points: [[u8; 32]; 2] = [
        [0u8; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
    ];

    for bad_ed_pk in torsion_points {
        pk[..32].copy_from_slice(&bad_ed_pk);
        let mut forged_sig = sig.clone();
        // Set R = identity, S = 0 in classical Ed25519 half
        forged_sig[..64].fill(0);
        forged_sig[0] = 1;

        assert_eq!(
            aws.verify(suite, &pk, msg, &forged_sig),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            rc.verify(suite, &pk, msg, &forged_sig),
            Err(CryptoError::VerificationFailed)
        );
    }
}

/// @notice Exploit PoC: Corrupted Expanded ML-KEM Decapsulation Key Injection.
/// @dev Attacker tampers with either the embedded `ek` hash `h` or injects out-of-modulus (`>= 3329`)
///      coefficients inside an expanded ML-KEM decapsulation key. Both backends must reject with `InvalidKey`.
#[test]
fn attack_corrupted_mlkem_expanded_sk_rejected_uniformly() {
    let aws = AwsLcBackend::new();
    let rc = RustCryptoBackend::new();

    for suite in [KemSuite::X25519MlKem768, KemSuite::X25519MlKem1024] {
        let (pk, sk) = aws.kem_keygen(suite).expect("keygen");
        let (ct, _) = rc.encapsulate(suite, &pk).expect("encap");

        // 1. Corrupt 1 bit in embedded H(ek) inside expanded decapsulation key (last 64..32 bytes)
        let mut bad_hash_sk = sk.as_slice().to_vec();
        let h_offset = bad_hash_sk.len() - 40;
        bad_hash_sk[h_offset] ^= 0x01;

        assert_eq!(
            validate_and_extract_mlkem_ek(suite, &bad_hash_sk[32..]),
            Err(CryptoError::InvalidKey)
        );
        assert!(aws.decapsulate(suite, &bad_hash_sk, &ct).is_err());
        assert!(rc.decapsulate(suite, &bad_hash_sk, &ct).is_err());

        // 2. Inject out-of-modulus 0xFF bytes in embedded ek (coefficients = 4095 >= 3329)
        let mut bad_mod_sk = sk.as_slice().to_vec();
        let ek_start = 32 + if suite == KemSuite::X25519MlKem768 { 1152 } else { 1536 };
        bad_mod_sk[ek_start..ek_start + 6].fill(0xFF);

        assert_eq!(
            validate_and_extract_mlkem_ek(suite, &bad_mod_sk[32..]),
            Err(CryptoError::InvalidKey)
        );
        assert!(aws.decapsulate(suite, &bad_mod_sk, &ct).is_err());
        assert!(rc.decapsulate(suite, &bad_mod_sk, &ct).is_err());
    }
}

/// @notice Exploit PoC: GHP Hybrid KEM Ciphertext Malleability Binding Check.
/// @dev Even if an attacker mutates a single byte inside the ML-KEM ciphertext component (`ct_pqc`)
///      while keeping the X25519 ciphertext (`ct_ecdh`) intact, the derived `SharedSecret` diverges completely.
#[test]
fn attack_kem_pqc_ciphertext_tampering_breaks_shared_secret() {
    let aws = AwsLcBackend::new();
    let suite = KemSuite::X25519MlKem1024;
    let (pk, sk) = aws.kem_keygen(suite).expect("keygen");

    let mut ct = [0u8; MAX_KEM_CT_LEN];
    let ct_slice = &mut ct[..suite.ciphertext_len()];
    let mut ss_orig = SharedSecret::zeroed();
    aws.encapsulate_into(suite, &pk, ct_slice, &mut ss_orig)
        .expect("encap");

    let mut tampered_ct = ct_slice.to_vec();
    tampered_ct[100] ^= 0x40;

    let mut ss_decap = SharedSecret::zeroed();
    if aws
        .decapsulate_into(
            suite,
            &sk.as_slice()[..suite.secret_key_len()],
            &tampered_ct,
            &mut ss_decap,
        )
        .is_ok()
    {
        assert_ne!(ss_decap, ss_orig);
    }

    // Also verify mismatched secret key size is rejected cleanly
    let mut oversized_sk = SecretBytes::<MAX_KEM_SK_LEN>::zeroed();
    oversized_sk.as_mut_slice()[..suite.secret_key_len()].copy_from_slice(sk.as_slice());
    assert!(matches!(
        aws.decapsulate(suite, &oversized_sk.as_slice()[..100], &tampered_ct),
        Err(CryptoError::InvalidLength { .. })
    ));
}

/// @notice Exploit PoC: Envelope Cipher Downgrade & Header Confusion Attack.
/// @dev Attacker seals an envelope under `AES-256-GCM` (`0x41`), then flips the `EnvelopeHeader` cipher byte
///      to `ChaCha20-Poly1305` (`0x42`) in an engine allowing both ciphers. Must fail AEAD authentication.
#[test]
fn attack_envelope_aead_cipher_confusion_fails_authentication() {
    let rollover_yaml = r#"
version: "1.0"
policy_id: "dual-aead-rollover"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem768"
  allowed_decapsulation_suites: ["x25519-mlkem768"]
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65"]
aead:
  active_cipher: "aes-256-gcm"
  allowed_decryption_ciphers: ["aes-256-gcm", "chacha20-poly1305"]
"#;
    let engine = PolicyEngine::from_yaml_str(rollover_yaml).expect("engine");
    let (pk, sk) = engine.generate_kem_keypair().expect("keygen");
    let aad = b"session:443";
    let mut env = engine
        .seal_envelope(&pk, aad, b"sensitive-payload")
        .expect("seal");

    assert_eq!(env[4], AeadSuite::Aes256Gcm.wire_id());
    env[4] = AeadSuite::ChaCha20Poly1305.wire_id();

    let err = engine.open_envelope(sk.as_slice(), aad, &env).unwrap_err();
    assert!(matches!(
        err,
        PolicyError::Crypto(CryptoError::DecapsulationFailed)
    ));
}

/// @notice Exploit PoC: Cross-Key-Type Confusion (Using a Signing Key to Open a KEM Envelope).
/// @dev Attacker passes a tagged `Ed25519-MLDSA65` secret key into `open_envelope` or `decapsulate`.
///      Must fail cleanly via `WireHeader` suite mismatch.
#[test]
fn attack_signing_key_misused_for_kem_envelope_rejected() {
    let engine = PolicyEngine::default_hybrid().expect("engine");
    let (kem_pk, _) = engine.generate_kem_keypair().expect("kem keygen");
    let (_, sig_sk) = engine.generate_signing_keypair().expect("sig keygen");

    let env = engine
        .seal_envelope(&kem_pk, b"ctx", b"secret")
        .expect("seal");

    assert!(engine
        .open_envelope(sig_sk.as_slice(), b"ctx", &env)
        .is_err());
    assert!(engine.encapsulate(sig_sk.as_slice()).is_err());
}
