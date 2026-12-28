"""Adversarial red-team and concurrency tests for the CrypShift PyO3 extension."""

import threading
import unittest
import crypshift


class TestCrypShiftPythonAdversarial(unittest.TestCase):
    def test_use_after_zeroize_rejected(self) -> None:
        engine = crypshift.PolicyEngine()
        pk, sk = engine.generate_kem_keypair()
        env = engine.seal_envelope(pk, b"aad", b"secret-data")

        self.assertTrue(sk.is_active)
        self.assertGreater(len(sk), 0)
        self.assertIn("REDACTED", repr(sk))

        sk.zeroize()
        # Idempotent double zeroize
        sk.zeroize()
        self.assertFalse(sk.is_active)
        self.assertEqual(len(sk), 0)
        self.assertIn("ZEROIZED", repr(sk))

        with self.assertRaises(ValueError):
            engine.open_envelope(sk, b"aad", env)
        with self.assertRaises(ValueError):
            engine.decapsulate(sk, env)

        _, sig_sk = engine.generate_signing_keypair()
        sig_sk.zeroize()
        with self.assertRaises(ValueError):
            engine.sign(sig_sk, b"msg")

    def test_shift_left_policy_violations_and_reload_isolation(self) -> None:
        bad_classical = """
version: "1.0"
policy_id: "py-classical"
require_hybrid: true
kem:
  active_suite: "classical-x25519"
  allowed_decapsulation_suites: ["classical-x25519"]
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65"]
aead:
  active_cipher: "aes-256-gcm"
"""
        with self.assertRaises(ValueError):
            crypshift.PolicyEngine.from_yaml(bad_classical)
        with self.assertRaises(ValueError):
            crypshift.PolicyEngine.from_json('{"version":"9.9"}')

        engine = crypshift.PolicyEngine()
        before_id = engine.policy_id
        with self.assertRaises(ValueError):
            engine.reload_yaml(bad_classical)
        self.assertEqual(engine.policy_id, before_id)

    def test_tampering_and_cross_key_confusion_rejected(self) -> None:
        engine = crypshift.PolicyEngine()
        kem_pk, kem_sk = engine.generate_kem_keypair()
        sig_pk, sig_sk = engine.generate_signing_keypair()

        env = bytearray(engine.seal_envelope(kem_pk, b"ctx-a", b"confidential"))
        # Wrong AAD
        with self.assertRaises(RuntimeError):
            engine.open_envelope(kem_sk, b"ctx-b", bytes(env))
        # Flip 1 bit in envelope
        env[-1] ^= 0x01
        with self.assertRaises(RuntimeError):
            engine.open_envelope(kem_sk, b"ctx-a", bytes(env))

        # Garbage / empty payloads
        with self.assertRaises(RuntimeError):
            engine.encapsulate(b"")
        with self.assertRaises(RuntimeError):
            engine.encapsulate(b"\xff" * 4000)

        # Cross-key confusion: signing key used to open KEM envelope
        with self.assertRaises(RuntimeError):
            engine.open_envelope(sig_sk, b"ctx-a", bytes(env))

        # 1-bit signature tamper
        sig = bytearray(engine.sign(sig_sk, b"doc"))
        sig[10] ^= 0x80
        with self.assertRaises(RuntimeError):
            engine.verify(sig_pk, b"doc", bytes(sig))

        kem_sk.zeroize()
        sig_sk.zeroize()

    def test_multithreaded_python_contention(self) -> None:
        engine = crypshift.PolicyEngine()
        errors: list[Exception] = []

        def worker(tid: int) -> None:
            try:
                for i in range(6):
                    pk, sk = engine.generate_kem_keypair()
                    payload = f"py-thread-{tid}-{i}".encode()
                    env = engine.seal_envelope(pk, b"mt", payload)
                    pt = engine.open_envelope(sk, b"mt", env)
                    assert pt == payload
                    sk.zeroize()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_keyset_zero_downtime_migration_and_revocation(self) -> None:
        engine = crypshift.PolicyEngine()
        keyset = crypshift.KemKeySet()

        kid_l3 = keyset.generate_and_set_primary(engine)
        self.assertEqual(keyset.primary_key_id, kid_l3)
        self.assertEqual(keyset.status(kid_l3), "primary")

        pk_l3 = keyset.public_key(kid_l3)
        legacy_v1 = engine.seal_envelope(pk_l3, b"tenant:py", b"legacy-payload")
        v2_l3 = engine.seal_envelope_with_keyset(keyset, b"tenant:py", b"v2-payload")

        meta_v1 = crypshift.PolicyEngine.inspect_envelope(legacy_v1)
        self.assertEqual(meta_v1.version, 1)
        self.assertIsNone(meta_v1.key_id)
        self.assertTrue(engine.needs_migration(legacy_v1, keyset))

        meta_v2 = crypshift.PolicyEngine.inspect_envelope(v2_l3)
        self.assertEqual(meta_v2.version, 2)
        self.assertEqual(meta_v2.key_id, kid_l3)
        self.assertFalse(engine.needs_migration(v2_l3, keyset))

        rollover_yaml = """
version: "1.0"
policy_id: "py-rollover-l3-to-l5"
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
        self.assertEqual(keyset.status(kid_l3), "decrypt_only")
        self.assertEqual(keyset.status(kid_l5), "primary")

        migrated_v1, changed_v1 = engine.re_seal_envelope(keyset, b"tenant:py", legacy_v1)
        self.assertTrue(changed_v1)
        migrated_v2, changed_v2 = engine.re_seal_envelope(keyset, b"tenant:py", v2_l3)
        self.assertTrue(changed_v2)

        same_env, changed_again = engine.re_seal_envelope(keyset, b"tenant:py", migrated_v2)
        self.assertFalse(changed_again)
        self.assertEqual(same_env, migrated_v2)

        keyset.revoke(kid_l3)
        self.assertEqual(keyset.status(kid_l3), "revoked")
        with self.assertRaises(ValueError):
            engine.open_envelope_with_keyset(keyset, b"tenant:py", v2_l3)

        self.assertEqual(
            engine.open_envelope_with_keyset(keyset, b"tenant:py", migrated_v1),
            b"legacy-payload",
        )
        self.assertEqual(
            engine.open_envelope_with_keyset(keyset, b"tenant:py", migrated_v2),
            b"v2-payload",
        )

        # Verify CSKS sealed persistence across restart + wrong KEK rejection
        kek = b"\x42" * 32
        sealed_csks = keyset.to_sealed_bytes(kek)
        restored_ks = crypshift.KemKeySet.from_sealed_bytes(sealed_csks, kek)
        self.assertEqual(restored_ks.primary_key_id, kid_l5)
        self.assertEqual(restored_ks.status(kid_l3), "revoked")
        self.assertEqual(
            engine.open_envelope_with_keyset(restored_ks, b"tenant:py", migrated_v2),
            b"v2-payload",
        )
        with self.assertRaises(RuntimeError):
            crypshift.KemKeySet.from_sealed_bytes(sealed_csks, b"\x99" * 32)

        # Verify SigningKeySet + CSSK sealed persistence + PublicTrustBundle + Pure PQC CNSA 2.0
        sig_ks = crypshift.SigningKeySet()
        sig_kid = sig_ks.generate_and_set_primary(engine)
        sig_v2 = engine.sign_with_keyset(sig_ks, b"py-signed-event")
        cssk = sig_ks.to_sealed_bytes(kek)
        restored_sig_ks = crypshift.SigningKeySet.from_sealed_bytes(cssk, kek)
        bundle_json = restored_sig_ks.export_public_trust_bundle_json()
        suite_name, verified_kid = engine.verify_with_trust_bundle(
            bundle_json, b"py-signed-event", sig_v2
        )
        self.assertEqual(suite_name, "ed25519-mldsa87")
        self.assertEqual(verified_kid, sig_kid)

        # Verify PQC Compact Token (CS-PQC+JWT) rotation, claims enforcement, and expiration rejection
        claims_bytes = b'{"sub":"usr_42","iss":"https://auth.example","aud":"payments","exp":1900003600}'
        pqc_tok = engine.issue_token_with_keyset(restored_sig_ks, claims_bytes)
        tok_payload, tok_suite, tok_kid = engine.verify_token_with_trust_bundle(
            bundle_json,
            pqc_tok,
            now_unix=1900000000,
            expected_issuer="https://auth.example",
            expected_audience="payments",
        )
        self.assertEqual(tok_payload, claims_bytes)
        self.assertEqual(tok_suite, "ed25519-mldsa87")
        self.assertEqual(tok_kid, sig_kid)
        with self.assertRaises(ValueError):
            engine.verify_token_with_trust_bundle(bundle_json, pqc_tok, now_unix=1900003601)
        # clock_skew_secs=5 accepts +4s drift and rejects +5s boundary
        skew_payload, skew_suite, skew_kid = engine.verify_token_with_trust_bundle(
            bundle_json,
            pqc_tok,
            now_unix=1900003604,
            expected_issuer="https://auth.example",
            expected_audience="payments",
            clock_skew_secs=5,
        )
        self.assertEqual(skew_payload, claims_bytes)
        self.assertEqual(skew_suite, "ed25519-mldsa87")
        self.assertEqual(skew_kid, sig_kid)
        with self.assertRaises(ValueError):
            engine.verify_token_with_trust_bundle(
                bundle_json, pqc_tok, now_unix=1900003605, clock_skew_secs=5
            )
        with self.assertRaises(ValueError):
            engine.verify_token_with_trust_bundle(
                bundle_json, pqc_tok, now_unix=1900000000, expected_audience="wrong-aud"
            )

        # Verify transition from Hybrid L5 -> Pure PQC CNSA 2.0 L5 (mlkem1024 + mldsa87)
        cnsa_rollover_yaml = """
version: "1.0"
policy_id: "py-cnsa-pure-pqc-rollover"
minimum_nist_level: 5
require_hybrid: false
kem:
  active_suite: "mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem1024", "mlkem1024"]
signature:
  active_suite: "mldsa87"
  allowed_verification_suites: ["ed25519-mldsa87", "mldsa87"]
aead:
  active_cipher: "aes-256-gcm"
  allowed_decryption_ciphers: ["chacha20-poly1305", "aes-256-gcm"]
"""
        engine.reload_yaml(cnsa_rollover_yaml)
        restored_ks.generate_and_set_primary(engine)
        pure_env, did_mig = engine.re_seal_envelope(restored_ks, b"tenant:py", migrated_v2)
        self.assertTrue(did_mig)
        self.assertEqual(
            crypshift.PolicyEngine.inspect_envelope(pure_env).kem_suite, "mlkem1024"
        )
        self.assertEqual(
            engine.open_envelope_with_keyset(restored_ks, b"tenant:py", pure_env),
            b"v2-payload",
        )

        # SignedPolicyBundle hot-reload + anti-rollback + TTL check in Python
        cp_sks = crypshift.SigningKeySet()
        cp_sks.generate_and_set_primary(engine)
        cp_tb = cp_sks.export_public_trust_bundle_json()
        signed_bundle = engine.sign_policy_bundle_json(
            cp_sks, 1, 1900000000, 1900003600, cnsa_rollover_yaml
        )
        fleet_py = crypshift.PolicyEngine.from_yaml(cnsa_rollover_yaml)
        self.assertEqual(
            fleet_py.reload_signed_bundle(signed_bundle, cp_tb, 1900000200), 1
        )
        with self.assertRaises(ValueError):
            fleet_py.reload_signed_bundle(signed_bundle, cp_tb, 1900000200)


if __name__ == "__main__":
    unittest.main()

