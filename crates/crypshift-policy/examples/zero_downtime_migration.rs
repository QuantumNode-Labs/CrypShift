//! @title CrypShift Zero-Downtime PQC Migration Example
//! @author CrypShift Contributors
//! @notice Demonstrates live policy rollover (NIST L3 -> L5), `KemKeySet` key rotation,
//!         idempotent `re_seal_envelope` data migration, and cryptographic key revocation.

use crypshift_policy::{KemKeySet, KeyStatus, PolicyEngine, ValidatedPolicy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Start on default NIST Category 3 Hybrid policy (X25519-MLKEM768 + AES-256-GCM).
    let engine = PolicyEngine::default_hybrid()?;
    let mut keyset = KemKeySet::new();
    let kid_l3 = keyset.generate_and_set_primary(&engine)?;
    println!("[1] Active policy: {} | Primary key: {}", engine.active_policy()?.policy_id, kid_l3);

    // 2. Seal application data as a Version 2 KeyId-tagged envelope.
    let aad = b"tenant:acme|table:secrets|row:42";
    let envelope_l3 = engine.seal_envelope_with_keyset(&keyset, aad, b"customer-pii-record")?;
    let meta = PolicyEngine::inspect_envelope(&envelope_l3)?;
    println!(
        "[2] Sealed v{} envelope: kem={} aead={} key_id={:?}",
        meta.version,
        meta.kem_suite.as_str(),
        meta.aead_suite.as_str(),
        meta.key_id
    );

    // 3. Hot-reload to a rollover policy upgrading to NIST Category 5 while keeping L3 readable.
    let rollover_policy = ValidatedPolicy::from_file("policies/rollover-l3-to-l5.json")?;
    engine.reload_policy(rollover_policy)?;
    let kid_l5 = keyset.generate_and_set_primary(&engine)?;
    assert_eq!(keyset.status(kid_l3), Some(KeyStatus::DecryptOnly));
    assert_eq!(keyset.status(kid_l5), Some(KeyStatus::Primary));
    println!(
        "[3] Hot-reloaded policy: {} | Old key {} is DecryptOnly | New primary: {}",
        engine.active_policy()?.policy_id,
        kid_l3,
        kid_l5
    );

    // 4. Detect outdated envelopes without decrypting, then idempotently re-seal them to L5.
    assert!(engine.needs_migration(&envelope_l3, Some(&keyset))?);
    let (envelope_l5, migrated) = engine.re_seal_envelope(&keyset, aad, &envelope_l3)?;
    assert!(migrated);
    let (_, migrated_again) = engine.re_seal_envelope(&keyset, aad, &envelope_l5)?;
    assert!(!migrated_again);

    let new_meta = PolicyEngine::inspect_envelope(&envelope_l5)?;
    println!(
        "[4] Migrated v{} envelope: kem={} aead={} key_id={:?}",
        new_meta.version,
        new_meta.kem_suite.as_str(),
        new_meta.aead_suite.as_str(),
        new_meta.key_id
    );

    // 5. Revoke the retired L3 key (scrubs secret bytes immediately) and verify migrated data opens cleanly.
    keyset.revoke(kid_l3)?;
    let recovered = engine.open_envelope_with_keyset(&keyset, aad, &envelope_l5)?;
    assert_eq!(recovered.as_slice(), b"customer-pii-record");
    println!("[5] Retired key {} revoked; migrated L5 envelope decrypted successfully.", kid_l3);

    Ok(())
}

