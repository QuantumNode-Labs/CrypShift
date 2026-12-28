/**
 * @title CrypShift C-ABI Public Header
 * @author CrypShift Contributors
 * @notice Stable C Application Binary Interface for C, C++, and Go (cgo) native runtimes.
 * @dev All owned buffers returned by CrypShift MUST be scrubbed and freed via crypshift_buffer_free_zeroize().
 * @custom:security Panics are caught at the FFI boundary; no Rust unwinds ever cross into C/C++ frames.
 */
#ifndef CRYPSHIFT_H
#define CRYPSHIFT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @title CrypShiftEngine
 * @notice Opaque handle referencing a thread-safe Rust PolicyEngine instance.
 * @dev Must be destroyed exclusively via crypshift_engine_free().
 */
typedef struct CrypShiftEngine CrypShiftEngine;

/**
 * @title CrypShiftKemKeySet
 * @notice Opaque handle referencing a multi-key KemKeySet for zero-downtime key rotation and migration.
 * @dev Must be destroyed exclusively via crypshift_kem_keyset_free().
 */
typedef struct CrypShiftKemKeySet CrypShiftKemKeySet;

/**
 * @title CrypShiftSigningKeySet
 * @notice Opaque handle referencing a multi-key SigningKeySet for zero-downtime signature rotation.
 * @dev Must be destroyed exclusively via crypshift_signing_keyset_free().
 */
typedef struct CrypShiftSigningKeySet CrypShiftSigningKeySet;

/**
 * @title CrypShiftBuffer
 * @notice Heap-allocated byte buffer owned by the CrypShift allocator.
 * @dev Release and zeroize via crypshift_buffer_free_zeroize(); never call system free() directly on ptr.
 */
typedef struct {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} CrypShiftBuffer;

/**
 * @title CrypShiftStatus
 * @notice Deterministic C-ABI status codes returned by all CrypShift FFI functions.
 */
typedef enum {
    CRYPSHIFT_OK = 0,
    CRYPSHIFT_ERR_NULL_PTR = 1,
    CRYPSHIFT_ERR_INVALID_POLICY = 2,
    CRYPSHIFT_ERR_POLICY_VIOLATION = 3,
    CRYPSHIFT_ERR_CRYPTO_FAILURE = 4,
    CRYPSHIFT_ERR_INVALID_UTF8 = 5,
    CRYPSHIFT_ERR_INTERNAL_PANIC = 99
} CrypShiftStatus;

/**
 * @notice Creates a CrypShiftEngine configured with the default NIST Category 3 Hybrid policy.
 * @param out_engine Writable non-null pointer receiving the allocated CrypShiftEngine handle.
 * @return CRYPSHIFT_OK on success, or an error status code.
 */
CrypShiftStatus crypshift_engine_new_default(CrypShiftEngine **out_engine);

/**
 * @notice Creates a CrypShiftEngine from a null-terminated UTF-8 YAML policy string.
 * @dev Performs full Shift-Left security validation before allocating the engine handle.
 * @param yaml_cstr Null-terminated UTF-8 YAML policy string.
 * @param out_engine Writable non-null pointer receiving the allocated CrypShiftEngine handle.
 * @return CRYPSHIFT_OK on success, CRYPSHIFT_ERR_POLICY_VIOLATION on Shift-Left failure, or an error code.
 */
CrypShiftStatus crypshift_engine_from_yaml(const char *yaml_cstr, CrypShiftEngine **out_engine);

/**
 * @notice Creates a CrypShiftEngine from a null-terminated UTF-8 JSON policy string.
 * @dev Performs full Shift-Left security validation before allocating the engine handle.
 * @param json_cstr Null-terminated UTF-8 JSON policy string.
 * @param out_engine Writable non-null pointer receiving the allocated CrypShiftEngine handle.
 * @return CRYPSHIFT_OK on success, CRYPSHIFT_ERR_POLICY_VIOLATION on Shift-Left failure, or an error code.
 */
CrypShiftStatus crypshift_engine_from_json(const char *json_cstr, CrypShiftEngine **out_engine);

/**
 * @notice Atomically hot-reloads a YAML policy into an existing CrypShiftEngine without downtime.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param yaml_cstr Null-terminated UTF-8 YAML replacement policy string.
 * @return CRYPSHIFT_OK on success, leaving the prior policy intact if validation fails.
 */
CrypShiftStatus crypshift_engine_reload_yaml(const CrypShiftEngine *engine, const char *yaml_cstr);

/**
 * @notice Releases a CrypShiftEngine handle.
 * @dev Passing NULL is a safe no-op.
 * @param engine Handle previously allocated by crypshift_engine_new_default / from_yaml / from_json.
 */
void crypshift_engine_free(CrypShiftEngine *engine);

/**
 * @notice Generates a WireHeader-tagged hybrid KEM keypair under the active policy suite.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param out_pk Non-null destination CrypShiftBuffer receiving the tagged public key.
 * @param out_sk Non-null destination CrypShiftBuffer receiving the tagged secret key.
 * @return CRYPSHIFT_OK on success, or an error status code.
 */
CrypShiftStatus crypshift_kem_keygen(
    const CrypShiftEngine *engine,
    CrypShiftBuffer *out_pk,
    CrypShiftBuffer *out_sk
);

/**
 * @notice Encapsulates a 32-byte shared secret to a recipient's tagged public key.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param pk_ptr Pointer to recipient WireHeader-tagged public key bytes.
 * @param pk_len Length in bytes of the recipient public key.
 * @param out_ct Non-null destination CrypShiftBuffer receiving the tagged KEM ciphertext.
 * @param out_ss Non-null destination CrypShiftBuffer receiving the 32-byte shared secret.
 * @return CRYPSHIFT_OK on success, or an error status code.
 */
CrypShiftStatus crypshift_kem_encapsulate(
    const CrypShiftEngine *engine,
    const uint8_t *pk_ptr,
    size_t pk_len,
    CrypShiftBuffer *out_ct,
    CrypShiftBuffer *out_ss
);

/**
 * @notice Decapsulates a tagged KEM ciphertext using the recipient's tagged secret key.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param sk_ptr Pointer to recipient WireHeader-tagged secret key bytes.
 * @param sk_len Length in bytes of the recipient secret key.
 * @param ct_ptr Pointer to WireHeader-tagged KEM ciphertext bytes.
 * @param ct_len Length in bytes of the KEM ciphertext.
 * @param out_ss Non-null destination CrypShiftBuffer receiving the recovered 32-byte shared secret.
 * @return CRYPSHIFT_OK on success, or an error status code.
 */
CrypShiftStatus crypshift_kem_decapsulate(
    const CrypShiftEngine *engine,
    const uint8_t *sk_ptr,
    size_t sk_len,
    const uint8_t *ct_ptr,
    size_t ct_len,
    CrypShiftBuffer *out_ss
);

/**
 * @notice Generates a WireHeader-tagged hybrid digital signature keypair under the active policy suite.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param out_pk Non-null destination CrypShiftBuffer receiving the tagged public verification key.
 * @param out_sk Non-null destination CrypShiftBuffer receiving the tagged secret signing seed.
 * @return CRYPSHIFT_OK on success, or an error status code.
 */
CrypShiftStatus crypshift_sig_keygen(
    const CrypShiftEngine *engine,
    CrypShiftBuffer *out_pk,
    CrypShiftBuffer *out_sk
);

/**
 * @notice Signs a message payload using a WireHeader-tagged signing secret key.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param sk_ptr Pointer to WireHeader-tagged signing secret key bytes.
 * @param sk_len Length in bytes of the signing secret key.
 * @param msg_ptr Pointer to message bytes (may be NULL only when msg_len == 0).
 * @param msg_len Length in bytes of the message payload.
 * @param out_sig Non-null destination CrypShiftBuffer receiving the tagged hybrid signature.
 * @return CRYPSHIFT_OK on success, or an error status code.
 */
CrypShiftStatus crypshift_sign(
    const CrypShiftEngine *engine,
    const uint8_t *sk_ptr,
    size_t sk_len,
    const uint8_t *msg_ptr,
    size_t msg_len,
    CrypShiftBuffer *out_sig
);

/**
 * @notice Verifies a WireHeader-tagged hybrid signature over msg against pk and active policy rules.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param pk_ptr Pointer to WireHeader-tagged public verification key bytes.
 * @param pk_len Length in bytes of the public verification key.
 * @param msg_ptr Pointer to message bytes (may be NULL only when msg_len == 0).
 * @param msg_len Length in bytes of the message payload.
 * @param sig_ptr Pointer to WireHeader-tagged signature bytes.
 * @param sig_len Length in bytes of the signature.
 * @return CRYPSHIFT_OK iff policy permits the suite and both classical and PQC signatures verify.
 */
CrypShiftStatus crypshift_verify(
    const CrypShiftEngine *engine,
    const uint8_t *pk_ptr,
    size_t pk_len,
    const uint8_t *msg_ptr,
    size_t msg_len,
    const uint8_t *sig_ptr,
    size_t sig_len
);

/**
 * @notice Seals plaintext inside a Hybrid Post-Quantum AEAD Envelope (KEM + HKDF-SHA384 + AEAD).
 * @param engine Active non-null CrypShiftEngine handle.
 * @param pk_ptr Pointer to recipient WireHeader-tagged KEM public key bytes.
 * @param pk_len Length in bytes of the recipient public key.
 * @param aad_ptr Pointer to associated data bytes (may be NULL if aad_len == 0).
 * @param aad_len Length in bytes of associated data.
 * @param pt_ptr Pointer to plaintext bytes (may be NULL if pt_len == 0).
 * @param pt_len Length in bytes of plaintext.
 * @param out_envelope Non-null destination CrypShiftBuffer receiving the serialized envelope.
 * @return CRYPSHIFT_OK on success, or an error status code.
 */
CrypShiftStatus crypshift_seal_envelope(
    const CrypShiftEngine *engine,
    const uint8_t *pk_ptr,
    size_t pk_len,
    const uint8_t *aad_ptr,
    size_t aad_len,
    const uint8_t *pt_ptr,
    size_t pt_len,
    CrypShiftBuffer *out_envelope
);

/**
 * @notice Opens and authenticates a Hybrid Post-Quantum AEAD Envelope.
 * @param engine Active non-null CrypShiftEngine handle.
 * @param sk_ptr Pointer to recipient WireHeader-tagged KEM secret key bytes.
 * @param sk_len Length in bytes of the recipient secret key.
 * @param aad_ptr Pointer to associated data bytes (may be NULL if aad_len == 0).
 * @param aad_len Length in bytes of associated data.
 * @param env_ptr Pointer to serialized envelope bytes.
 * @param env_len Length in bytes of the envelope.
 * @param out_plaintext Non-null destination CrypShiftBuffer receiving authenticated plaintext.
 * @return CRYPSHIFT_OK on authentic decryption, or CRYPSHIFT_ERR_CRYPTO_FAILURE / POLICY_VIOLATION.
 */
CrypShiftStatus crypshift_open_envelope(
    const CrypShiftEngine *engine,
    const uint8_t *sk_ptr,
    size_t sk_len,
    const uint8_t *aad_ptr,
    size_t aad_len,
    const uint8_t *env_ptr,
    size_t env_len,
    CrypShiftBuffer *out_plaintext
);

/**
 * @notice Overwrites buffer memory with zeros in place, frees the allocation, and resets ptr/len/cap to zero.
 * @dev Safe no-op when buf is NULL or already freed.
 * @param buf Pointer to CrypShiftBuffer to scrub and deallocate.
 */
void crypshift_buffer_free_zeroize(CrypShiftBuffer *buf);

/**
 * @notice Allocates an empty CrypShiftKemKeySet handle.
 * @param out_keyset Writable non-null pointer receiving the allocated keyset handle.
 * @return CRYPSHIFT_OK on success, or CRYPSHIFT_ERR_NULL_PTR.
 */
CrypShiftStatus crypshift_kem_keyset_new(CrypShiftKemKeySet **out_keyset);

/**
 * @notice Releases a CrypShiftKemKeySet handle, zeroizing all secret key material in RAM.
 * @dev Passing NULL is a safe no-op.
 * @param keyset Handle previously allocated by crypshift_kem_keyset_new().
 */
void crypshift_kem_keyset_free(CrypShiftKemKeySet *keyset);

/**
 * @notice Generates a new KEM keypair under engine's active policy, promotes it to Primary,
 *         demotes any prior Primary key to DecryptOnly, and writes its 16-byte ASCII hex KeyId to out_key_id_hex.
 */
CrypShiftStatus crypshift_kem_keyset_generate_primary(
    CrypShiftKemKeySet *keyset,
    const CrypShiftEngine *engine,
    CrypShiftBuffer *out_key_id_hex
);

/**
 * @notice Permanently revokes key_id_hex inside keyset and immediately zeroizes its secret key bytes.
 */
CrypShiftStatus crypshift_kem_keyset_revoke(
    CrypShiftKemKeySet *keyset,
    const char *key_id_hex
);

/**
 * @notice Evaluates whether an envelope needs migration under engine's active policy and optional keyset.
 * @param keyset Optional CrypShiftKemKeySet (may be NULL to check suite/version only).
 * @param out_needs_migration Writable non-null pointer receiving 1 if migration is needed, 0 otherwise.
 */
CrypShiftStatus crypshift_needs_migration(
    const CrypShiftEngine *engine,
    const CrypShiftKemKeySet *keyset,
    const uint8_t *env_ptr,
    size_t env_len,
    uint8_t *out_needs_migration
);

/**
 * @notice Seals plaintext into a Version 2 KeyId-tagged envelope using keyset's active Primary key.
 */
CrypShiftStatus crypshift_seal_envelope_with_keyset(
    const CrypShiftEngine *engine,
    const CrypShiftKemKeySet *keyset,
    const uint8_t *aad_ptr,
    size_t aad_len,
    const uint8_t *pt_ptr,
    size_t pt_len,
    CrypShiftBuffer *out_envelope
);

/**
 * @notice Opens a Version 1 or Version 2 envelope by automatically resolving its recipient key from keyset.
 */
CrypShiftStatus crypshift_open_envelope_with_keyset(
    const CrypShiftEngine *engine,
    const CrypShiftKemKeySet *keyset,
    const uint8_t *aad_ptr,
    size_t aad_len,
    const uint8_t *env_ptr,
    size_t env_len,
    CrypShiftBuffer *out_plaintext
);

/**
 * @notice Idempotently migrates an envelope to the active policy suite and keyset's Primary key.
 * @param out_migrated Writable non-null pointer receiving 1 if re-sealed, 0 if already current.
 */
CrypShiftStatus crypshift_re_seal_envelope(
    const CrypShiftEngine *engine,
    const CrypShiftKemKeySet *keyset,
    const uint8_t *aad_ptr,
    size_t aad_len,
    const uint8_t *env_ptr,
    size_t env_len,
    CrypShiftBuffer *out_envelope,
    uint8_t *out_migrated
);

/**
 * @notice Encrypts a CrypShiftKemKeySet into CSKS AES-256-GCM bytes using a 32-byte KEK.
 */
CrypShiftStatus crypshift_kem_keyset_to_sealed_bytes(
    const CrypShiftKemKeySet *keyset,
    const uint8_t *kek_ptr,
    size_t kek_len,
    CrypShiftBuffer *out_sealed
);

/**
 * @notice Decrypts and restores a CrypShiftKemKeySet from CSKS AES-256-GCM bytes using a 32-byte KEK.
 */
CrypShiftStatus crypshift_kem_keyset_from_sealed_bytes(
    const uint8_t *sealed_ptr,
    size_t sealed_len,
    const uint8_t *kek_ptr,
    size_t kek_len,
    CrypShiftKemKeySet **out_keyset
);

/**
 * @notice Allocates an empty CrypShiftSigningKeySet handle.
 */
CrypShiftStatus crypshift_signing_keyset_new(CrypShiftSigningKeySet **out_keyset);

/**
 * @notice Releases a CrypShiftSigningKeySet handle, zeroizing all secret signing seeds in RAM.
 */
void crypshift_signing_keyset_free(CrypShiftSigningKeySet *keyset);

/**
 * @notice Generates a new signing keypair under engine's active policy and promotes it to Primary.
 */
CrypShiftStatus crypshift_signing_keyset_generate_primary(
    CrypShiftSigningKeySet *keyset,
    const CrypShiftEngine *engine,
    CrypShiftBuffer *out_key_id_hex
);

/**
 * @notice Permanently revokes key_id_hex inside keyset and immediately zeroizes its secret seed.
 */
CrypShiftStatus crypshift_signing_keyset_revoke(
    CrypShiftSigningKeySet *keyset,
    const char *key_id_hex
);

/**
 * @notice Exports a public-only UTF-8 JSON PublicTrustBundle from keyset.
 */
CrypShiftStatus crypshift_signing_keyset_export_trust_bundle_json(
    const CrypShiftSigningKeySet *keyset,
    CrypShiftBuffer *out_json
);

/**
 * @notice Encrypts a CrypShiftSigningKeySet into CSSK AES-256-GCM bytes using a 32-byte KEK.
 */
CrypShiftStatus crypshift_signing_keyset_to_sealed_bytes(
    const CrypShiftSigningKeySet *keyset,
    const uint8_t *kek_ptr,
    size_t kek_len,
    CrypShiftBuffer *out_sealed
);

/**
 * @notice Decrypts and restores a CrypShiftSigningKeySet from CSSK AES-256-GCM bytes using a 32-byte KEK.
 */
CrypShiftStatus crypshift_signing_keyset_from_sealed_bytes(
    const uint8_t *sealed_ptr,
    size_t sealed_len,
    const uint8_t *kek_ptr,
    size_t kek_len,
    CrypShiftSigningKeySet **out_keyset
);

/**
 * @notice Signs msg with keyset's active Primary key, emitting a Version 2 KeyId-tagged signature.
 */
CrypShiftStatus crypshift_sign_with_keyset(
    const CrypShiftEngine *engine,
    const CrypShiftSigningKeySet *keyset,
    const uint8_t *msg_ptr,
    size_t msg_len,
    CrypShiftBuffer *out_sig
);

/**
 * @notice Verifies a Version 2 signature against a NUL-terminated JSON PublicTrustBundle.
 */
CrypShiftStatus crypshift_verify_with_trust_bundle(
    const CrypShiftEngine *engine,
    const char *trust_bundle_json_cstr,
    const uint8_t *msg_ptr,
    size_t msg_len,
    const uint8_t *sig_ptr,
    size_t sig_len
);

/**
 * @notice Unwraps a legacy RSA-OAEP ciphertext in zeroized RAM and re-seals into a Version 2 PQC envelope.
 */
CrypShiftStatus crypshift_re_seal_from_legacy_rsa_oaep(
    const CrypShiftEngine *engine,
    const char *alg_cstr,
    const uint8_t *pkcs8_sk_ptr,
    size_t pkcs8_sk_len,
    const uint8_t *label_ptr,
    size_t label_len,
    const uint8_t *ct_ptr,
    size_t ct_len,
    const CrypShiftKemKeySet *target_keyset,
    const uint8_t *aad_ptr,
    size_t aad_len,
    CrypShiftBuffer *out_envelope
);

/**
 * @notice Issues a 3-part URL-safe compact PQC token (CS-PQC+JWT) signed by keyset's active Primary key.
 */
CrypShiftStatus crypshift_issue_token_with_keyset(
    const CrypShiftEngine *engine,
    const CrypShiftSigningKeySet *keyset,
    const uint8_t *payload_ptr,
    size_t payload_len,
    CrypShiftBuffer *out_token_utf8
);

/**
 * @notice Verifies a 3-part compact PQC token against a NUL-terminated JSON PublicTrustBundle and optional claims.
 * @param has_now_unix Set to 1 to enforce temporal exp/nbf/iat checks at now_unix, or 0 to skip temporal check.
 * @param expected_issuer_cstr Optional NUL-terminated expected "iss" claim (may be NULL).
 * @param expected_audience_cstr Optional NUL-terminated expected "aud" claim (may be NULL).
 */
CrypShiftStatus crypshift_verify_token_with_trust_bundle(
    const CrypShiftEngine *engine,
    const char *trust_bundle_json_cstr,
    const char *token_cstr,
    uint8_t has_now_unix,
    uint64_t now_unix,
    const char *expected_issuer_cstr,
    const char *expected_audience_cstr,
    CrypShiftBuffer *out_payload
);

/**
 * @notice Extended compact PQC token verification supporting clock_skew_secs and optional authenticated
 *         signature suite and KeyId output buffers while preserving v0.2.0 ABI compatibility.
 * @param clock_skew_secs Permitted clock skew tolerance in seconds for exp, nbf, and iat (0 for strict).
 * @param out_payload Mandatory non-null destination CrypShiftBuffer receiving decoded token payload bytes.
 * @param out_suite_utf8 Optional destination CrypShiftBuffer receiving verified suite string (may be NULL).
 * @param out_key_id_utf8 Optional destination CrypShiftBuffer receiving 16-hex signer KeyId (may be NULL).
 */
CrypShiftStatus crypshift_verify_token_with_trust_bundle_ex(
    const CrypShiftEngine *engine,
    const char *trust_bundle_json_cstr,
    const char *token_cstr,
    uint8_t has_now_unix,
    uint64_t now_unix,
    uint64_t clock_skew_secs,
    const char *expected_issuer_cstr,
    const char *expected_audience_cstr,
    CrypShiftBuffer *out_payload,
    CrypShiftBuffer *out_suite_utf8,
    CrypShiftBuffer *out_key_id_utf8
);

/**
 * @notice Exports a UTF-8 JSON snapshot of live PQC vs legacy runtime migration metrics for engine.
 */
CrypShiftStatus crypshift_engine_metrics_json(
    const CrypShiftEngine *engine,
    CrypShiftBuffer *out_json_utf8
);

/**
 * @notice Inspects a Version 1 or Version 2 envelope without decrypting or touching secret keys,
 *         writing UTF-8 JSON metadata (`version`, `kem_suite`, `aead_suite`, `key_id`) to out_json_utf8.
 */
CrypShiftStatus crypshift_inspect_envelope(
    const uint8_t *env_ptr,
    size_t env_len,
    CrypShiftBuffer *out_json_utf8
);

/**
 * @notice Verifies a legacy classical RSA/ECDSA signature strictly when `allow_legacy_transition_verify` is enabled.
 */
CrypShiftStatus crypshift_verify_legacy_transition(
    const CrypShiftEngine *engine,
    const char *alg_cstr,
    const uint8_t *pk_ptr,
    size_t pk_len,
    const uint8_t *msg_ptr,
    size_t msg_len,
    const uint8_t *sig_ptr,
    size_t sig_len
);

/**
 * @notice Signs a validated YAML policy into a canonical UTF-8 JSON SignedPolicyBundle using signing_keyset.
 */
CrypShiftStatus crypshift_sign_policy_bundle_json(
    const CrypShiftEngine *signing_engine,
    const CrypShiftSigningKeySet *signing_keyset,
    uint64_t sequence,
    uint64_t issued_at_unix,
    uint64_t expires_at_unix,
    const char *target_policy_yaml_cstr,
    CrypShiftBuffer *out_bundle_json_utf8
);

/**
 * @notice Verifies a Control Plane SignedPolicyBundle JSON against trust_bundle_json_cstr (enforcing PQC signature,
 *         monotonic anti-rollback sequence, TTL window, and revocation tombstones) and atomically hot-reloads it.
 */
CrypShiftStatus crypshift_engine_reload_signed_bundle(
    const CrypShiftEngine *engine,
    const char *bundle_json_cstr,
    const char *trust_bundle_json_cstr,
    uint64_t now_unix,
    uint64_t *out_applied_sequence
);

#ifdef __cplusplus
}
#endif

#endif /* CRYPSHIFT_H */
