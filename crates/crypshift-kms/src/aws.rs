//! @title AWS KMS Connector
//! @author CrypShift Contributors
//! @notice Implements `KmsWrapPort` using AWS KMS JSON 1.1 RPC targets
//!         (`TrentService.Encrypt` and `TrentService.Decrypt`) with SigV4-ready
//!         credential and session token headers.

use crate::http::{
    base64_decode, base64_encode, http_post_json_with_roots, parse_endpoint,
};
use crypshift_core::{CryptoError, KmsWrapPort, SecretBytes};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// @notice AWS KMS adapter implementing `KmsWrapPort`.
#[derive(Clone, Debug)]
pub struct AwsKmsAdapter {
    endpoint: String,
    region: String,
    key_id: String,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
    extra_roots_der: Vec<Vec<u8>>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct AwsEncryptRequest<'a> {
    key_id: &'a str,
    plaintext: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AwsEncryptResponse {
    ciphertext_blob: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct AwsDecryptRequest<'a> {
    key_id: &'a str,
    ciphertext_blob: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AwsDecryptResponse {
    plaintext: String,
}

impl AwsKmsAdapter {
    /// @notice Creates an AWS KMS adapter for a given CMK ARN or alias.
    /// @param endpoint AWS KMS HTTP endpoint or local TLS/LocalStack proxy.
    /// @param region AWS region (e.g. `us-east-1`).
    /// @param key_id KMS Key ID, ARN, or `alias/...`.
    /// @param access_key_id AWS IAM access key ID.
    /// @param secret_access_key AWS IAM secret access key.
    /// @return Initialized `AwsKmsAdapter`.
    pub fn new(
        endpoint: impl Into<String>,
        region: impl Into<String>,
        key_id: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            region: region.into(),
            key_id: key_id.into(),
            access_key_id: access_key_id.into(),
            secret_access_key: Zeroizing::new(secret_access_key.into()),
            session_token: None,
            extra_roots_der: Vec::new(),
        }
    }

    /// @notice Constructs an `AwsKmsAdapter` targeting `https://kms.<region>.amazonaws.com` using
    ///         standard `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional `AWS_SESSION_TOKEN` env vars.
    pub fn from_env(
        region: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Result<Self, CryptoError> {
        let region_str = region.into();
        let access_key = std::env::var("AWS_ACCESS_KEY_ID").map_err(|_| CryptoError::InvalidKey)?;
        let secret_key =
            std::env::var("AWS_SECRET_ACCESS_KEY").map_err(|_| CryptoError::InvalidKey)?;
        let endpoint = format!("https://kms.{region_str}.amazonaws.com");
        let mut adapter = Self::new(endpoint, region_str, key_id, access_key, secret_key);
        if let Ok(tok) = std::env::var("AWS_SESSION_TOKEN") {
            if !tok.is_empty() {
                adapter = adapter.with_session_token(tok);
            }
        }
        Ok(adapter)
    }

    /// @notice Registers an additional DER-encoded Root CA certificate for private TLS proxies or tests.
    pub fn with_custom_root_ca_der(mut self, root_ca_der: Vec<u8>) -> Self {
        self.extra_roots_der.push(root_ca_der);
        self
    }

    /// @notice Attaches an STS session token (`X-Amz-Security-Token`) for temporary IAM roles.
    /// @param token STS session token string.
    /// @return Updated `AwsKmsAdapter`.
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(Zeroizing::new(token.into()));
        self
    }

    /// @notice Computes an AWS SigV4 HMAC signature header using the live system UTC clock and `Host` binding.
    fn build_sigv4_auth(&self, target: &str, payload: &[u8]) -> Result<(String, String), CryptoError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CryptoError::BackendFailure)?
            .as_secs();
        let (date_stamp, amz_date) = format_utc_sigv4_timestamps(now_secs);
        let ep = parse_endpoint(&self.endpoint)?;
        let req_path = if ep.base_path.is_empty() {
            "/"
        } else {
            ep.base_path.as_str()
        };
        let payload_hash = hex_lower(&Sha256::digest(payload));
        let canonical_headers = format!(
            "content-type:application/x-amz-json-1.1\nhost:{}\nx-amz-date:{amz_date}\nx-amz-target:{target}\n",
            ep.host_header
        );
        let signed_headers = "content-type;host;x-amz-date;x-amz-target";
        let canonical_request = format!(
            "POST\n{req_path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let credential_scope = format!("{date_stamp}/{}/kms/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            hex_lower(&Sha256::digest(canonical_request.as_bytes()))
        );

        let k_secret = Zeroizing::new(format!("AWS4{}", self.secret_access_key.as_str()));
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
        let k_region = hmac_sha256(&k_date, self.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, b"kms")?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={}",
            self.access_key_id,
            hex_lower(&sig)
        );
        Ok((amz_date, auth))
    }
}

/// @notice Pure-Rust civil UTC formatter converting Unix epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)`.
/// @dev Uses Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm without external time crates.
fn format_utc_sigv4_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }

    let date_stamp = format!("{y:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (date_stamp, amz_date)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
    mac.update(data);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

impl KmsWrapPort for AwsKmsAdapter {
    /// @notice Returns the provider identifier `"aws-kms"`.
    fn provider_name(&self) -> &'static str {
        "aws-kms"
    }

    /// @notice Wraps a 32-byte KEK via AWS KMS `TrentService.Encrypt`.
    /// @param kek 32-byte KEK wrapped in `SecretBytes<32>`.
    /// @return Raw AWS KMS `CiphertextBlob` bytes.
    fn wrap_kek(&self, kek: &SecretBytes<32>) -> Result<Vec<u8>, CryptoError> {
        let b64 = Zeroizing::new(base64_encode(kek.as_slice()));
        let req = AwsEncryptRequest {
            key_id: &self.key_id,
            plaintext: &b64,
        };
        let body = Zeroizing::new(
            serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?,
        );
        let target = "TrentService.Encrypt";
        let (amz_date, auth) = self.build_sigv4_auth(target, &body)?;
        let mut headers = vec![
            ("X-Amz-Target", target),
            ("X-Amz-Date", amz_date.as_str()),
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/x-amz-json-1.1"),
        ];
        if let Some(tok) = &self.session_token {
            headers.push(("X-Amz-Security-Token", tok.as_str()));
        }
        let resp =
            http_post_json_with_roots(&self.endpoint, "/", &headers, &body, &self.extra_roots_der)?;
        if resp.status >= 400 {
            return Err(CryptoError::BackendFailure);
        }
        let parsed: AwsEncryptResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::BackendFailure)?;
        base64_decode(&parsed.ciphertext_blob)
    }

    /// @notice Unwraps an AWS KMS `CiphertextBlob` via `TrentService.Decrypt`.
    /// @param wrapped_kek Raw `CiphertextBlob` bytes returned by `wrap_kek`.
    /// @return Unwrapped 32-byte `SecretBytes<32>`.
    fn unwrap_kek(&self, wrapped_kek: &[u8]) -> Result<SecretBytes<32>, CryptoError> {
        let blob_b64 = base64_encode(wrapped_kek);
        let req = AwsDecryptRequest {
            key_id: &self.key_id,
            ciphertext_blob: &blob_b64,
        };
        let body = serde_json::to_vec(&req).map_err(|_| CryptoError::BackendFailure)?;
        let target = "TrentService.Decrypt";
        let (amz_date, auth) = self.build_sigv4_auth(target, &body)?;
        let mut headers = vec![
            ("X-Amz-Target", target),
            ("X-Amz-Date", amz_date.as_str()),
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/x-amz-json-1.1"),
        ];
        if let Some(tok) = &self.session_token {
            headers.push(("X-Amz-Security-Token", tok.as_str()));
        }
        let resp =
            http_post_json_with_roots(&self.endpoint, "/", &headers, &body, &self.extra_roots_der)?;
        if resp.status >= 400 {
            return Err(CryptoError::DecapsulationFailed);
        }
        let mut parsed: AwsDecryptResponse =
            serde_json::from_slice(&resp.body).map_err(|_| CryptoError::DecapsulationFailed)?;
        let raw_res = base64_decode(&parsed.plaintext);
        zeroize::Zeroize::zeroize(&mut parsed.plaintext);
        let raw = Zeroizing::new(raw_res?);
        if raw.len() != 32 {
            return Err(CryptoError::InvalidLength {
                context: "aws-kms-unwrapped-kek",
                expected: 32,
                actual: raw.len(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        let secret = SecretBytes::new(arr);
        zeroize::Zeroize::zeroize(&mut arr);
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn unit_sigv4_utc_calendar_kats_and_leap_years() {
        assert_eq!(
            format_utc_sigv4_timestamps(0),
            ("19700101".to_string(), "19700101T000000Z".to_string())
        );
        // 2000-02-29T12:00:00Z (divisible by 400 -> leap year)
        assert_eq!(
            format_utc_sigv4_timestamps(951_825_600),
            ("20000229".to_string(), "20000229T120000Z".to_string())
        );
        // 2024-02-29T23:59:59Z (leap day boundary)
        assert_eq!(
            format_utc_sigv4_timestamps(1_709_251_199),
            ("20240229".to_string(), "20240229T235959Z".to_string())
        );
        // 2024-03-01T00:00:00Z (+1 second)
        assert_eq!(
            format_utc_sigv4_timestamps(1_709_251_200),
            ("20240301".to_string(), "20240301T000000Z".to_string())
        );
        // 2100-02-28T23:59:59Z -> +1s must be 2100-03-01 (century non-leap year!)
        assert_eq!(
            format_utc_sigv4_timestamps(4_107_542_399),
            ("21000228".to_string(), "21000228T235959Z".to_string())
        );
        assert_eq!(
            format_utc_sigv4_timestamps(4_107_542_400),
            ("21000301".to_string(), "21000301T000000Z".to_string())
        );
    }

    #[test]
    fn unit_sigv4_hmac_derivation_and_header_structure() {
        let aws = AwsKmsAdapter::new(
            "https://kms.us-east-1.amazonaws.com",
            "us-east-1",
            "alias/pqc-kek",
            "TESTKEYID00000000000",
            "test-secret-signing-key",
        );
        let (amz_date, auth) = aws
            .build_sigv4_auth("TrentService.Encrypt", b"{\"KeyId\":\"alias/pqc-kek\"}")
            .expect("sigv4");
        assert_eq!(amz_date.len(), 16);
        assert!(amz_date.ends_with('Z'));
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=TESTKEYID00000000000/"));
        assert!(auth.contains("/us-east-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn prop_sigv4_timestamps_are_strictly_monotonic_and_well_formed(
            t1 in 0u64..=4_133_980_800u64,
            delta in 1u64..=100_000_000u64
        ) {
            let t2 = t1 + delta;
            let (d1, ts1) = format_utc_sigv4_timestamps(t1);
            let (d2, ts2) = format_utc_sigv4_timestamps(t2);
            prop_assert_eq!(d1.len(), 8);
            prop_assert_eq!(ts1.len(), 16);
            prop_assert!(ts1 < ts2, "ISO-8601 basic UTC timestamps must preserve lexicographic order");
            prop_assert!(d1 <= d2);
        }
    }
}
