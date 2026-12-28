#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypshift.h"

/*
 * Compile & run with ASan + UBSan after `cargo build -p crypshift-ffi`:
 * gcc -Wall -Wextra -Werror -fsanitize=address,undefined -I crates/crypshift-ffi/include examples/c_hybrid_pqc.c \
 *     -L target/debug -lcrypshift_ffi -Wl,-rpath,"$PWD/target/debug" -o c_hybrid_pqc && ./c_hybrid_pqc
 */
int main(void) {
    CrypShiftEngine *eng = NULL;
    assert(crypshift_engine_new_default(&eng) == CRYPSHIFT_OK);

    /* 1. Version 1 standalone KEM + Envelope roundtrip */
    CrypShiftBuffer pk = {0}, sk = {0}, env = {0}, pt = {0};
    assert(crypshift_kem_keygen(eng, &pk, &sk) == CRYPSHIFT_OK);

    const uint8_t msg[] = "CrypShift C-ABI PQC Envelope";
    assert(crypshift_seal_envelope(eng, pk.ptr, pk.len, NULL, 0, msg, sizeof(msg) - 1, &env) == CRYPSHIFT_OK);
    assert(crypshift_open_envelope(eng, sk.ptr, sk.len, NULL, 0, env.ptr, env.len, &pt) == CRYPSHIFT_OK);
    assert(pt.len == sizeof(msg) - 1 && memcmp(pt.ptr, msg, pt.len) == 0);

    crypshift_buffer_free_zeroize(&pk);
    crypshift_buffer_free_zeroize(&sk);
    crypshift_buffer_free_zeroize(&env);
    crypshift_buffer_free_zeroize(&pt);

    /* 2. Version 2 KemKeySet live rollover, idempotent re-seal, and key revocation */
    CrypShiftKemKeySet *ks = NULL;
    assert(crypshift_kem_keyset_new(&ks) == CRYPSHIFT_OK);

    CrypShiftBuffer kid_l3_buf = {0};
    assert(crypshift_kem_keyset_generate_primary(ks, eng, &kid_l3_buf) == CRYPSHIFT_OK);
    assert(kid_l3_buf.len == 16);
    char kid_l3_cstr[17] = {0};
    memcpy(kid_l3_cstr, kid_l3_buf.ptr, 16);
    crypshift_buffer_free_zeroize(&kid_l3_buf);

    const uint8_t aad[] = "c-abi:row:1";
    CrypShiftBuffer env_v2_l3 = {0};
    assert(crypshift_seal_envelope_with_keyset(
        eng, ks, aad, sizeof(aad) - 1, msg, sizeof(msg) - 1, &env_v2_l3
    ) == CRYPSHIFT_OK);

    uint8_t needs_mig = 1;
    assert(crypshift_needs_migration(eng, ks, env_v2_l3.ptr, env_v2_l3.len, &needs_mig) == CRYPSHIFT_OK);
    assert(needs_mig == 0);

    const char *rollover_yaml =
        "version: \"1.0\"\n"
        "policy_id: \"c-rollover-l3-to-l5\"\n"
        "minimum_nist_level: 3\n"
        "require_hybrid: true\n"
        "kem:\n"
        "  active_suite: \"x25519-mlkem1024\"\n"
        "  allowed_decapsulation_suites: [\"x25519-mlkem768\", \"x25519-mlkem1024\"]\n"
        "signature:\n"
        "  active_suite: \"ed25519-mldsa87\"\n"
        "  allowed_verification_suites: [\"ed25519-mldsa65\", \"ed25519-mldsa87\"]\n"
        "aead:\n"
        "  active_cipher: \"chacha20-poly1305\"\n"
        "  allowed_decryption_ciphers: [\"aes-256-gcm\", \"chacha20-poly1305\"]\n";
    assert(crypshift_engine_reload_yaml(eng, rollover_yaml) == CRYPSHIFT_OK);

    CrypShiftBuffer kid_l5_buf = {0};
    assert(crypshift_kem_keyset_generate_primary(ks, eng, &kid_l5_buf) == CRYPSHIFT_OK);
    crypshift_buffer_free_zeroize(&kid_l5_buf);

    assert(crypshift_needs_migration(eng, ks, env_v2_l3.ptr, env_v2_l3.len, &needs_mig) == CRYPSHIFT_OK);
    assert(needs_mig == 1);

    CrypShiftBuffer env_v2_l5 = {0}, env_idemp = {0}, pt_v2 = {0};
    uint8_t migrated = 0;
    assert(crypshift_re_seal_envelope(
        eng, ks, aad, sizeof(aad) - 1, env_v2_l3.ptr, env_v2_l3.len, &env_v2_l5, &migrated
    ) == CRYPSHIFT_OK);
    assert(migrated == 1);

    assert(crypshift_re_seal_envelope(
        eng, ks, aad, sizeof(aad) - 1, env_v2_l5.ptr, env_v2_l5.len, &env_idemp, &migrated
    ) == CRYPSHIFT_OK);
    assert(migrated == 0);

    assert(crypshift_kem_keyset_revoke(ks, kid_l3_cstr) == CRYPSHIFT_OK);
    assert(crypshift_open_envelope_with_keyset(
        eng, ks, aad, sizeof(aad) - 1, env_v2_l3.ptr, env_v2_l3.len, &pt_v2
    ) == CRYPSHIFT_ERR_POLICY_VIOLATION);

    assert(crypshift_open_envelope_with_keyset(
        eng, ks, aad, sizeof(aad) - 1, env_v2_l5.ptr, env_v2_l5.len, &pt_v2
    ) == CRYPSHIFT_OK);
    assert(pt_v2.len == sizeof(msg) - 1 && memcmp(pt_v2.ptr, msg, pt_v2.len) == 0);

    /* 3. CSKS sealed persistence + SigningKeySet + CSSK + PublicTrustBundle under ASan/UBSan */
    uint8_t kek[32];
    memset(kek, 0x4B, sizeof(kek));
    CrypShiftBuffer csks_buf = {0}, pt_restored = {0};
    assert(crypshift_kem_keyset_to_sealed_bytes(ks, kek, sizeof(kek), &csks_buf) == CRYPSHIFT_OK);
    CrypShiftKemKeySet *ks_restored = NULL;
    assert(crypshift_kem_keyset_from_sealed_bytes(
        csks_buf.ptr, csks_buf.len, kek, sizeof(kek), &ks_restored
    ) == CRYPSHIFT_OK);
    assert(crypshift_open_envelope_with_keyset(
        eng, ks_restored, aad, sizeof(aad) - 1, env_v2_l5.ptr, env_v2_l5.len, &pt_restored
    ) == CRYPSHIFT_OK);
    assert(pt_restored.len == sizeof(msg) - 1 && memcmp(pt_restored.ptr, msg, pt_restored.len) == 0);

    CrypShiftSigningKeySet *sks = NULL;
    assert(crypshift_signing_keyset_new(&sks) == CRYPSHIFT_OK);
    CrypShiftBuffer sig_kid = {0}, sig_v2 = {0}, trust_json = {0};
    assert(crypshift_signing_keyset_generate_primary(sks, eng, &sig_kid) == CRYPSHIFT_OK);
    assert(crypshift_sign_with_keyset(eng, sks, msg, sizeof(msg) - 1, &sig_v2) == CRYPSHIFT_OK);
    assert(crypshift_signing_keyset_export_trust_bundle_json(sks, &trust_json) == CRYPSHIFT_OK);
    char *trust_cstr = (char *)calloc(trust_json.len + 1, 1);
    assert(trust_cstr != NULL);
    memcpy(trust_cstr, trust_json.ptr, trust_json.len);
    assert(crypshift_verify_with_trust_bundle(
        eng, trust_cstr, msg, sizeof(msg) - 1, sig_v2.ptr, sig_v2.len
    ) == CRYPSHIFT_OK);

    /* 4. PQC Compact Token (CS-PQC+JWT) + claims enforcement under ASan/UBSan */
    const uint8_t claims[] = "{\"sub\":\"c-svc\",\"iss\":\"https://idp.local\",\"aud\":\"core\",\"exp\":1900003600}";
    CrypShiftBuffer tok_buf = {0}, tok_payload = {0};
    assert(crypshift_issue_token_with_keyset(
        eng, sks, claims, sizeof(claims) - 1, &tok_buf
    ) == CRYPSHIFT_OK);
    char *tok_cstr = (char *)calloc(tok_buf.len + 1, 1);
    assert(tok_cstr != NULL);
    memcpy(tok_cstr, tok_buf.ptr, tok_buf.len);
    assert(crypshift_verify_token_with_trust_bundle(
        eng, trust_cstr, tok_cstr, 1, 1900000000ULL, "https://idp.local", "core", &tok_payload
    ) == CRYPSHIFT_OK);
    assert(tok_payload.len == sizeof(claims) - 1 && memcmp(tok_payload.ptr, claims, tok_payload.len) == 0);
    /* Expired timestamp must fail with CRYPSHIFT_ERR_POLICY_VIOLATION */
    CrypShiftBuffer bad_payload = {0};
    assert(crypshift_verify_token_with_trust_bundle(
        eng, trust_cstr, tok_cstr, 1, 1900003601ULL, NULL, NULL, &bad_payload
    ) == CRYPSHIFT_ERR_POLICY_VIOLATION);

    /* Extended _ex C-ABI with clock_skew_secs=5 tolerates +4s drift and returns suite + 16-hex KeyId */
    CrypShiftBuffer skew_payload = {0}, skew_suite = {0}, skew_kid = {0};
    assert(crypshift_verify_token_with_trust_bundle_ex(
        eng, trust_cstr, tok_cstr, 1, 1900003604ULL, 5ULL, "https://idp.local", "core",
        &skew_payload, &skew_suite, &skew_kid
    ) == CRYPSHIFT_OK);
    assert(skew_payload.len == sizeof(claims) - 1 && memcmp(skew_payload.ptr, claims, skew_payload.len) == 0);
    assert(skew_suite.len == 15 && memcmp(skew_suite.ptr, "ed25519-mldsa87", 15) == 0);
    assert(skew_kid.len == sig_kid.len && memcmp(skew_kid.ptr, sig_kid.ptr, sig_kid.len) == 0);
    /* NULL optional suite/kid outputs are safely accepted, while >= exp + skew (1900003605) is rejected */
    CrypShiftBuffer skew_null_opts = {0};
    assert(crypshift_verify_token_with_trust_bundle_ex(
        eng, trust_cstr, tok_cstr, 1, 1900003604ULL, 5ULL, NULL, NULL,
        &skew_null_opts, NULL, NULL
    ) == CRYPSHIFT_OK);
    assert(crypshift_verify_token_with_trust_bundle_ex(
        eng, trust_cstr, tok_cstr, 1, 1900003605ULL, 5ULL, NULL, NULL,
        &bad_payload, NULL, NULL
    ) == CRYPSHIFT_ERR_POLICY_VIOLATION);
    crypshift_buffer_free_zeroize(&skew_payload);
    crypshift_buffer_free_zeroize(&skew_suite);
    crypshift_buffer_free_zeroize(&skew_kid);
    crypshift_buffer_free_zeroize(&skew_null_opts);
    crypshift_buffer_free_zeroize(&tok_buf);
    crypshift_buffer_free_zeroize(&tok_payload);
    crypshift_buffer_free_zeroize(&bad_payload);
    free(tok_cstr);
    free(trust_cstr);

    crypshift_buffer_free_zeroize(&csks_buf);
    crypshift_buffer_free_zeroize(&pt_restored);
    crypshift_buffer_free_zeroize(&sig_kid);
    crypshift_buffer_free_zeroize(&sig_v2);
    crypshift_buffer_free_zeroize(&trust_json);
    crypshift_signing_keyset_free(sks);
    crypshift_kem_keyset_free(ks_restored);

    crypshift_buffer_free_zeroize(&env_v2_l3);
    crypshift_buffer_free_zeroize(&env_v2_l5);
    crypshift_buffer_free_zeroize(&env_idemp);
    crypshift_buffer_free_zeroize(&pt_v2);
    crypshift_kem_keyset_free(ks);
    crypshift_engine_free(eng);

    printf("C-ABI v1 + v2 KemKeySet Migration OK\n");
    return 0;
}
