"""Zero-downtime Post-Quantum algorithm & key migration example for CrypShift (Python)."""

import crypshift


def main() -> None:
    # 1. Start on default NIST Category 3 Hybrid policy (X25519-MLKEM768 + AES-256-GCM).
    engine = crypshift.PolicyEngine()
    keyset = crypshift.KemKeySet()
    kid_l3 = keyset.generate_and_set_primary(engine)
    print(f"[1] Policy: {engine.policy_id} | Primary KeyId: {kid_l3}")

    # 2. Seal application payload into a Version 2 KeyId-tagged envelope.
    aad = b"tenant:acme|row:42"
    env_l3 = engine.seal_envelope_with_keyset(keyset, aad, b"customer-pii-record")
    meta = crypshift.PolicyEngine.inspect_envelope(env_l3)
    print(f"[2] Sealed: {meta}")

    # 3. Hot-reload policy to NIST Category 5 rollover while keeping L3 readable.
    rollover_yaml = """
version: "1.0"
policy_id: "rollover-l3-to-l5"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem768"
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa65"
    - "ed25519-mldsa87"
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers:
    - "aes-256-gcm"
    - "chacha20-poly1305"
"""
    engine.reload_yaml(rollover_yaml)
    kid_l5 = keyset.generate_and_set_primary(engine)
    print(f"[3] Hot-reloaded to {engine.policy_id} | Old {kid_l3}={keyset.status(kid_l3)} | New {kid_l5}={keyset.status(kid_l5)}")

    # 4. Inspect and idempotently re-seal outdated envelopes to L5 without downtime.
    assert engine.needs_migration(env_l3, keyset)
    env_l5, migrated = engine.re_seal_envelope(keyset, aad, env_l3)
    assert migrated
    _, migrated_again = engine.re_seal_envelope(keyset, aad, env_l5)
    assert not migrated_again
    print(f"[4] Migrated: {crypshift.PolicyEngine.inspect_envelope(env_l5)}")

    # 5. Revoke retired L3 key (zeroizes RAM) and decrypt migrated L5 envelope.
    keyset.revoke(kid_l3)
    recovered = engine.open_envelope_with_keyset(keyset, aad, env_l5)
    assert recovered == b"customer-pii-record"
    print(f"[5] Key {kid_l3} revoked; recovered migrated plaintext successfully.")


if __name__ == "__main__":
    main()

