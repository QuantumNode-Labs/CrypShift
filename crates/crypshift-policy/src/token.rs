//! @title CrypShift Hybrid Post-Quantum Compact Signed Tokens
//! @author CrypShift Contributors
//! @notice Provides URL-safe JWT/JWS-style compact signed tokens (`<b64url(header)>.<b64url(payload)>.<b64url(wire_sig)>`)
//!         backed by `PolicyEngine` post-quantum signatures, rotatable `SigningKeySet` issuance, and JWKS-style
//!         `PublicTrustBundle` verification with mandatory size bounds and claim validation.
//! @dev Signs the exact `header_b64 || "." || payload_b64` signing input per RFC 7515, strictly rejecting
//!      `alg: "none"`, `typ` mismatches, oversized payloads/headers, revoked keys, and header-vs-WireHeader
//!      algorithm confusion attacks. Claim JSON parsing is performed strictly AFTER cryptographic verification.
//! @custom:security Enforces `#![forbid(unsafe_code)]`, active policy allow-lists, and revocation tombstones.

#![forbid(unsafe_code)]

use crate::engine::PolicyEngine;
use crate::error::PolicyError;
use crate::pem::{decode_base64url, encode_base64url};
use crate::signing_keyset::{PublicTrustBundle, SigningKeySet};
use crate::wire::{KeyId, WireHeader};
use crypshift_core::{CryptoError, SigSuite};
use serde::{Deserialize, Serialize};

/// @notice Canonical compact token media type tag.
pub const TOKEN_TYPE: &str = "CS-PQC+JWT";
/// @notice Maximum permitted raw payload size (`32 KiB`) when issuing compact tokens.
pub const MAX_TOKEN_PAYLOAD_BYTES: usize = 32 * 1024;
/// @notice Maximum permitted encoded compact token length (`64 KiB`) accepted by verifiers to prevent DoS.
pub const MAX_COMPACT_TOKEN_BYTES: usize = 64 * 1024;
/// @notice Maximum permitted Base64url header segment length (`1 KiB`) parsed prior to signature verification.
pub const MAX_TOKEN_HEADER_B64_BYTES: usize = 1024;

/// @title TokenHeader
/// @notice JSON header embedded in the first segment of a CrypShift Compact Token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenHeader {
    /// @notice Token media type (must equal `"CS-PQC+JWT"`).
    pub typ: String,
    /// @notice Canonical signature suite string (e.g. `"ed25519-mldsa65"`, `"ed25519-mldsa87"`, `"mldsa87"`).
    pub alg: String,
    /// @notice Optional 16-hex key identifier aiding `PublicTrustBundle` key rotation lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// @title TokenValidationOptions
/// @notice Post-verification temporal (`exp`, `nbf`, `iat`) and identity (`iss`, `aud`) claim requirements.
#[derive(Debug, Clone, Default)]
pub struct TokenValidationOptions<'a> {
    /// @notice Current Unix timestamp in seconds. When `Some(now)`, requires a valid integer `exp > now`
    ///         and enforces optional `nbf` and `iat` bounds.
    pub now_unix: Option<u64>,
    /// @notice Expected `"iss"` (issuer) string claim.
    pub expected_issuer: Option<&'a str>,
    /// @notice Expected `"aud"` (audience) string claim (matches string or element in string array per RFC 7519).
    pub expected_audience: Option<&'a str>,
    /// @notice Permitted clock skew tolerance in seconds for `exp`, `nbf`, and `iat` (defaults to `0`).
    pub max_clock_skew_secs: u64,
}

impl<'a> TokenValidationOptions<'a> {
    /// @notice Constructs empty validation options (cryptographic + policy + revocation verification only).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// @notice Requires JSON claim validation at Unix timestamp `now_unix` (`exp` mandatory; `nbf`/`iat` checked if present).
    #[must_use]
    pub fn with_now(mut self, now_unix: u64) -> Self {
        self.now_unix = Some(now_unix);
        self
    }

    /// @notice Requires `"iss"` claim to match `issuer`.
    #[must_use]
    pub fn with_issuer(mut self, issuer: &'a str) -> Self {
        self.expected_issuer = Some(issuer);
        self
    }

    /// @notice Requires `"aud"` claim (string or string array) to contain `audience`.
    #[must_use]
    pub fn with_audience(mut self, audience: &'a str) -> Self {
        self.expected_audience = Some(audience);
        self
    }

    /// @notice Configures clock skew tolerance in seconds.
    #[must_use]
    pub fn with_clock_skew(mut self, skew_secs: u64) -> Self {
        self.max_clock_skew_secs = skew_secs;
        self
    }
}

/// @title VerifiedToken
/// @notice Authenticated output produced by `verify_compact_token` and `verify_compact_token_with_trust_bundle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    /// @notice Parsed and validated `TokenHeader`.
    pub header: TokenHeader,
    /// @notice Authenticated `SigSuite` verified under the active policy.
    pub suite: SigSuite,
    /// @notice Decoded raw payload bytes (e.g. UTF-8 JSON claims).
    pub payload: Vec<u8>,
}

/// @notice Signs `payload` into a 3-part URL-safe compact token governed by `engine`.
/// @dev Enforces `payload.len() <= MAX_TOKEN_PAYLOAD_BYTES` and binds `header.alg` directly to the `WireHeader`
///      suite of `tagged_secret_key`.
pub fn sign_compact_token(
    engine: &PolicyEngine,
    tagged_secret_key: &[u8],
    kid: Option<&str>,
    payload: &[u8],
) -> Result<String, PolicyError> {
    if payload.len() > MAX_TOKEN_PAYLOAD_BYTES {
        return Err(PolicyError::InvalidWireHeader);
    }
    let (sk_hdr, _) = WireHeader::decode(tagged_secret_key)?;
    let suite = SigSuite::from_wire_id(sk_hdr.suite_id)
        .ok_or(PolicyError::Crypto(CryptoError::InvalidKey))?;

    let header = TokenHeader {
        typ: TOKEN_TYPE.to_owned(),
        alg: suite.as_str().to_owned(),
        kid: kid.map(str::to_owned),
    };
    let header_json = serde_json::to_vec(&header)?;
    let header_b64 = encode_base64url(&header_json);
    let payload_b64 = encode_base64url(payload);

    let mut signing_input = String::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.push_str(&header_b64);
    signing_input.push('.');
    signing_input.push_str(&payload_b64);

    let tagged_sig = engine.sign(tagged_secret_key, signing_input.as_bytes())?;
    let sig_b64 = encode_base64url(&tagged_sig);

    let mut token = String::with_capacity(signing_input.len() + 1 + sig_b64.len());
    token.push_str(&signing_input);
    token.push('.');
    token.push_str(&sig_b64);
    Ok(token)
}

/// @notice Issues a 3-part URL-safe compact token signed by `keyset`'s active `Primary` key,
///         embedding the 16-hex `KeyId` in `header.kid` for zero-downtime verifier key lookup.
pub fn sign_compact_token_with_keyset(
    engine: &PolicyEngine,
    keyset: &SigningKeySet,
    payload: &[u8],
) -> Result<String, PolicyError> {
    let (primary_kid, tagged_sk) = keyset.primary_secret_key()?;
    let kid_hex = primary_kid.to_hex();
    sign_compact_token(engine, tagged_sk, Some(&kid_hex), payload)
}

/// @notice Verifies a 3-part compact token against `tagged_public_key` and `engine`'s active policy.
/// @dev Enforces strict size bounds before decoding, rejects `alg: "none"`, unknown `typ`, malformed Base64url,
///      and any mismatch between JSON `header.alg` and the authenticated `WireHeader` signature suite.
pub fn verify_compact_token(
    engine: &PolicyEngine,
    tagged_public_key: &[u8],
    token: &str,
) -> Result<VerifiedToken, PolicyError> {
    if token.is_empty() || token.len() > MAX_COMPACT_TOKEN_BYTES {
        return Err(PolicyError::InvalidWireHeader);
    }
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or(PolicyError::InvalidWireHeader)?;
    let payload_b64 = parts.next().ok_or(PolicyError::InvalidWireHeader)?;
    let sig_b64 = parts.next().ok_or(PolicyError::InvalidWireHeader)?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || header_b64.len() > MAX_TOKEN_HEADER_B64_BYTES
        || sig_b64.is_empty()
    {
        return Err(PolicyError::InvalidWireHeader);
    }

    let header_bytes = decode_base64url(header_b64)?;
    let header: TokenHeader = serde_json::from_slice(&header_bytes)?;
    if header.typ != TOKEN_TYPE || header.alg.eq_ignore_ascii_case("none") {
        return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
    }
    let header_suite =
        SigSuite::parse(&header.alg).ok_or(PolicyError::Crypto(CryptoError::VerificationFailed))?;

    let tagged_sig = decode_base64url(sig_b64)?;
    let (sig_hdr, _) = WireHeader::decode(&tagged_sig)?;
    if sig_hdr.suite_id != header_suite.wire_id() {
        return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
    }

    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &token.as_bytes()[..signing_input_len];
    let verified_suite = engine.verify(tagged_public_key, signing_input, &tagged_sig)?;

    if verified_suite != header_suite {
        return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
    }

    let payload = decode_base64url(payload_b64)?;
    if payload.len() > MAX_TOKEN_PAYLOAD_BYTES {
        return Err(PolicyError::InvalidWireHeader);
    }
    Ok(VerifiedToken {
        header,
        suite: verified_suite,
        payload,
    })
}

/// @notice Verifies a 3-part compact token against a JWKS-style `PublicTrustBundle` and `engine`'s active policy,
///         enforcing key revocation tombstones and post-verification claim constraints (`options`).
pub fn verify_compact_token_with_trust_bundle(
    engine: &PolicyEngine,
    trust_bundle: &PublicTrustBundle,
    token: &str,
    options: &TokenValidationOptions<'_>,
) -> Result<VerifiedToken, PolicyError> {
    if token.is_empty() || token.len() > MAX_COMPACT_TOKEN_BYTES {
        return Err(PolicyError::InvalidWireHeader);
    }
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or(PolicyError::InvalidWireHeader)?;
    let _payload_b64 = parts.next().ok_or(PolicyError::InvalidWireHeader)?;
    let sig_b64 = parts.next().ok_or(PolicyError::InvalidWireHeader)?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || header_b64.len() > MAX_TOKEN_HEADER_B64_BYTES
        || sig_b64.is_empty()
    {
        return Err(PolicyError::InvalidWireHeader);
    }

    let header_bytes = decode_base64url(header_b64)?;
    let header: TokenHeader = serde_json::from_slice(&header_bytes)?;
    if header.typ != TOKEN_TYPE || header.alg.eq_ignore_ascii_case("none") {
        return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
    }

    let kid_hex = header.kid.as_deref().ok_or(PolicyError::InvalidKeyId)?;
    let kid = KeyId::from_hex(kid_hex)?;

    // Resolve public key (strictly rejects Revoked keys with PolicyError::KeyRevoked and unknown keys with KeyNotFound).
    let tagged_pk = trust_bundle.public_key_for_verification(kid)?;

    // Defense-in-depth: confirm trust bundle metadata suite matches token header.alg.
    if let Some(entry) = trust_bundle.keys.iter().find(|k| k.key_id == kid.to_hex()) {
        if entry.suite != header.alg {
            return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
        }
    }

    let verified = verify_compact_token(engine, &tagged_pk, token)?;
    validate_authenticated_claims(&verified.payload, options)?;
    Ok(verified)
}

fn validate_authenticated_claims(
    payload: &[u8],
    options: &TokenValidationOptions<'_>,
) -> Result<(), PolicyError> {
    if options.now_unix.is_none()
        && options.expected_issuer.is_none()
        && options.expected_audience.is_none()
    {
        return Ok(());
    }

    let val: serde_json::Value = serde_json::from_slice(payload).map_err(|_| {
        PolicyError::TokenClaimValidationFailed("payload is not valid UTF-8 JSON".into())
    })?;
    let obj = val.as_object().ok_or_else(|| {
        PolicyError::TokenClaimValidationFailed("payload must be a JSON object".into())
    })?;

    if let Some(now) = options.now_unix {
        let exp = obj
            .get("exp")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                PolicyError::TokenClaimValidationFailed(
                    "missing or non-integer 'exp' claim".into(),
                )
            })?;
        if u128::from(now) >= u128::from(exp) + u128::from(options.max_clock_skew_secs) {
            return Err(PolicyError::TokenClaimValidationFailed(format!(
                "token expired at {exp} (now={now})"
            )));
        }

        if let Some(nbf_val) = obj.get("nbf") {
            let nbf = nbf_val.as_u64().ok_or_else(|| {
                PolicyError::TokenClaimValidationFailed("non-integer 'nbf' claim".into())
            })?;
            if u128::from(now) + u128::from(options.max_clock_skew_secs) < u128::from(nbf) {
                return Err(PolicyError::TokenClaimValidationFailed(format!(
                    "token not valid before {nbf} (now={now})"
                )));
            }
        }

        if let Some(iat_val) = obj.get("iat") {
            let iat = iat_val.as_u64().ok_or_else(|| {
                PolicyError::TokenClaimValidationFailed("non-integer 'iat' claim".into())
            })?;
            let max_future = u128::from(now) + u128::from(options.max_clock_skew_secs.max(60));
            if u128::from(iat) > max_future {
                return Err(PolicyError::TokenClaimValidationFailed(format!(
                    "token 'iat' ({iat}) exceeds maximum allowed timestamp ({max_future})"
                )));
            }
        }
    }

    if let Some(exp_iss) = options.expected_issuer {
        let actual_iss = obj.get("iss").and_then(serde_json::Value::as_str);
        if actual_iss != Some(exp_iss) {
            return Err(PolicyError::TokenClaimValidationFailed(
                "issuer ('iss') claim mismatch".into(),
            ));
        }
    }

    if let Some(exp_aud) = options.expected_audience {
        let aud_ok = match obj.get("aud") {
            Some(serde_json::Value::String(s)) => s == exp_aud,
            Some(serde_json::Value::Array(arr)) => {
                !arr.is_empty()
                    && arr.iter().all(|v| v.is_string())
                    && arr.iter().any(|v| v.as_str() == Some(exp_aud))
            }
            _ => false,
        };
        if !aud_ok {
            return Err(PolicyError::TokenClaimValidationFailed(
                "audience ('aud') claim mismatch".into(),
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::CryptoPolicy;

    #[test]
    fn multi_key_token_rotation_claims_validation_and_revocation() {
        let engine = PolicyEngine::default_hybrid().unwrap();
        let mut ks = SigningKeySet::new();
        let kid1 = ks.generate_and_set_primary(&engine).unwrap();

        let claims1 = serde_json::json!({
            "sub": "svc:payments",
            "iss": "https://auth.quantumnode.com.co",
            "aud": ["payments-api", "ledger-api"],
            "iat": 1_800_000_000u64,
            "nbf": 1_800_000_010u64,
            "exp": 1_800_003_600u64
        });
        let tok1 =
            sign_compact_token_with_keyset(&engine, &ks, claims1.to_string().as_bytes()).unwrap();

        // Rotate primary key -> kid1 becomes VerifyOnly, kid2 becomes Primary.
        let kid2 = ks.generate_and_set_primary(&engine).unwrap();
        let tok2 =
            sign_compact_token_with_keyset(&engine, &ks, claims1.to_string().as_bytes()).unwrap();
        let tb = ks.export_public_trust_bundle();

        let valid_opts = TokenValidationOptions::new()
            .with_now(1_800_000_500)
            .with_issuer("https://auth.quantumnode.com.co")
            .with_audience("payments-api");

        // Both VerifyOnly (tok1) and Primary (tok2) verify cleanly during rollover!
        let v1 =
            verify_compact_token_with_trust_bundle(&engine, &tb, &tok1, &valid_opts).unwrap();
        assert_eq!(v1.header.kid.as_deref(), Some(kid1.to_hex().as_str()));
        let v2 =
            verify_compact_token_with_trust_bundle(&engine, &tb, &tok2, &valid_opts).unwrap();
        assert_eq!(v2.header.kid.as_deref(), Some(kid2.to_hex().as_str()));

        // Expired token rejected.
        let expired_opts = TokenValidationOptions::new().with_now(1_800_003_600);
        assert!(matches!(
            verify_compact_token_with_trust_bundle(&engine, &tb, &tok1, &expired_opts),
            Err(PolicyError::TokenClaimValidationFailed(_))
        ));

        // Before nbf rejected.
        let early_opts = TokenValidationOptions::new().with_now(1_800_000_005);
        assert!(matches!(
            verify_compact_token_with_trust_bundle(&engine, &tb, &tok1, &early_opts),
            Err(PolicyError::TokenClaimValidationFailed(_))
        ));

        // Wrong issuer / wrong audience rejected.
        let bad_iss = valid_opts.clone().with_issuer("https://evil.example");
        assert!(matches!(
            verify_compact_token_with_trust_bundle(&engine, &tb, &tok1, &bad_iss),
            Err(PolicyError::TokenClaimValidationFailed(_))
        ));
        let bad_aud = valid_opts.clone().with_audience("admin-internal");
        assert!(matches!(
            verify_compact_token_with_trust_bundle(&engine, &tb, &tok1, &bad_aud),
            Err(PolicyError::TokenClaimValidationFailed(_))
        ));

        // Revoke kid1 -> tok1 immediately rejected with KeyRevoked while tok2 remains valid!
        ks.revoke(kid1).unwrap();
        let tb_revoked = ks.export_public_trust_bundle();
        assert!(matches!(
            verify_compact_token_with_trust_bundle(&engine, &tb_revoked, &tok1, &valid_opts),
            Err(PolicyError::KeyRevoked { .. })
        ));
        assert!(
            verify_compact_token_with_trust_bundle(&engine, &tb_revoked, &tok2, &valid_opts)
                .is_ok()
        );

        // Oversized token DoS rejected before decoding.
        let huge = "a.".to_owned() + &"b".repeat(MAX_COMPACT_TOKEN_BYTES) + ".c";
        assert!(matches!(
            verify_compact_token_with_trust_bundle(&engine, &tb_revoked, &huge, &valid_opts),
            Err(PolicyError::InvalidWireHeader)
        ));

        // Pure PQC CNSA 2.0 token roundtrip (mldsa87).
        let cnsa_engine = PolicyEngine::new(CryptoPolicy::pure_pqc_cnsa_l5().validate().unwrap()).unwrap();
        let mut cnsa_ks = SigningKeySet::new();
        cnsa_ks.generate_and_set_primary(&cnsa_engine).unwrap();
        let cnsa_tok = sign_compact_token_with_keyset(&cnsa_engine, &cnsa_ks, b"{\"exp\":9999999999}").unwrap();
        let cnsa_tb = cnsa_ks.export_public_trust_bundle();
        let cnsa_ver = verify_compact_token_with_trust_bundle(
            &cnsa_engine,
            &cnsa_tb,
            &cnsa_tok,
            &TokenValidationOptions::new().with_now(1_900_000_000),
        )
        .unwrap();
        assert_eq!(cnsa_ver.suite, SigSuite::MlDsa87);
    }
}
