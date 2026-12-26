//! @title HTTP/1.1 & HTTPS (rustls TLS 1.2/1.3) Transport and Base64 Utilities for KMS Adapters
//! @author CrypShift Contributors
//! @notice Provides `#![forbid(unsafe_code)]` HTTP/1.1 and native HTTPS (`rustls` + Mozilla WebPKI roots
//!         backed by `aws-lc-rs`) transport primitives, chunked-encoding decoding, and RFC 4648 Base64 codecs.
//! @dev Enforces `https://` (TLS 1.2/1.3 with hostname & certificate verification) for all remote Cloud KMS /
//!      Vault endpoints, permitting cleartext `http://` strictly on loopback interfaces (`127.0.0.1`, `localhost`,
//!      `::1`) for co-located local sidecar agents, with bounded zeroizing response reads.

use crypshift_core::CryptoError;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// @notice Parsed HTTP/1.1 response status and zeroizing body buffer.
#[derive(Debug, Clone)]
pub(crate) struct HttpResponse {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
}

/// @notice Parsed endpoint components (`use_tls`, `connect_addr`, `host_header`, `tls_host`, `base_path`).
#[derive(Debug, Clone)]
pub(crate) struct ParsedEndpoint {
    pub use_tls: bool,
    pub connect_addr: String,
    pub host_header: String,
    pub tls_host: String,
    pub base_path: String,
}

/// @notice Encodes arbitrary bytes into standard Base64 (RFC 4648).
pub(crate) fn base64_encode(input: &[u8]) -> String {
    encode_with_alphabet(input, B64_STD, true)
}

/// @notice Encodes arbitrary bytes into URL-safe Base64 without padding (RFC 4648 Section 5).
pub(crate) fn base64url_encode_nopad(input: &[u8]) -> String {
    encode_with_alphabet(input, B64_URL, false)
}

fn encode_with_alphabet(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 { chunk[1] as usize } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as usize } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(alphabet[(triple >> 18) & 0x3f] as char);
        out.push(alphabet[(triple >> 12) & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(triple >> 6) & 0x3f] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[triple & 0x3f] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

/// @notice Decodes standard or URL-safe Base64 (with or without canonical trailing padding).
/// @dev Rejects mid-string `=` padding, dangling 6-bit characters (`data_len % 4 == 1`),
///      excessive padding (`> 2` `=` characters or misaligned padded length), and non-zero unused trailing bits.
pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }

    let pad_start = cleaned.iter().position(|&b| b == b'=');
    let data = if let Some(idx) = pad_start {
        if !cleaned.len().is_multiple_of(4) {
            return Err(CryptoError::InvalidKey);
        }
        let pad_len = cleaned.len() - idx;
        if pad_len > 2 || cleaned[idx..].iter().any(|&b| b != b'=') {
            return Err(CryptoError::InvalidKey);
        }
        &cleaned[..idx]
    } else {
        cleaned.as_slice()
    };

    if data.len() % 4 == 1 {
        return Err(CryptoError::InvalidKey);
    }

    let mut out = Vec::with_capacity((data.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;

    for &b in data {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(CryptoError::InvalidKey),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return Err(CryptoError::InvalidKey);
    }
    Ok(out)
}

/// @notice Parses an `https://` or loopback-only `http://` endpoint URL into normalized connection and Host header targets.
/// @dev Rejects ASCII whitespace, control characters (preventing CRLF header injection), malformed ports,
///      unclosed IPv6 brackets, and any non-loopback cleartext `http://` endpoint.
pub(crate) fn parse_endpoint(endpoint: &str) -> Result<ParsedEndpoint, CryptoError> {
    if endpoint.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(CryptoError::InvalidKey);
    }
    let (use_tls, rest, default_port) = if let Some(r) = endpoint.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = endpoint.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(CryptoError::InvalidKey);
    };

    let (authority, base_path) = match rest.split_once('/') {
        Some((hp, p)) => {
            let trimmed = p.trim_end_matches('/');
            let bp = if trimmed.is_empty() {
                String::new()
            } else {
                format!("/{trimmed}")
            };
            (hp, bp)
        }
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(CryptoError::InvalidKey);
    }

    let (tls_host, connect_addr) = if authority.starts_with('[') {
        let close_idx = authority.find(']').ok_or(CryptoError::InvalidKey)?;
        let raw_ip = &authority[1..close_idx];
        if raw_ip.is_empty() || !raw_ip.contains(':') {
            return Err(CryptoError::InvalidKey);
        }
        let remainder = &authority[close_idx + 1..];
        if remainder.is_empty() {
            (raw_ip.to_string(), format!("{authority}:{default_port}"))
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            let port: u16 = port_str.parse().map_err(|_| CryptoError::InvalidKey)?;
            if port == 0 {
                return Err(CryptoError::InvalidKey);
            }
            (raw_ip.to_string(), authority.to_string())
        } else {
            return Err(CryptoError::InvalidKey);
        }
    } else if let Some((h, p)) = authority.split_once(':') {
        if h.is_empty() || h.contains(']') || p.contains(':') {
            return Err(CryptoError::InvalidKey);
        }
        let port: u16 = p.parse().map_err(|_| CryptoError::InvalidKey)?;
        if port == 0 {
            return Err(CryptoError::InvalidKey);
        }
        (h.to_string(), authority.to_string())
    } else {
        if authority.contains(']') {
            return Err(CryptoError::InvalidKey);
        }
        (authority.to_string(), format!("{authority}:{default_port}"))
    };

    let is_loopback = tls_host.eq_ignore_ascii_case("localhost")
        || tls_host == "127.0.0.1"
        || tls_host == "::1";
    if !use_tls && !is_loopback {
        return Err(CryptoError::InvalidKey);
    }

    Ok(ParsedEndpoint {
        use_tls,
        connect_addr,
        host_header: authority.to_string(),
        tls_host,
        base_path,
    })
}

fn build_tls_client_config(extra_roots_der: &[Vec<u8>]) -> Result<Arc<ClientConfig>, CryptoError> {
    let mut root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for der in extra_roots_der {
        root_store
            .add(CertificateDer::from(der.as_slice()))
            .map_err(|_| CryptoError::InvalidKey)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| CryptoError::BackendFailure)?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// @notice Sends an HTTP/1.1 or HTTPS (`rustls`) POST request allowing extra trusted CA DER roots (for TLS testing or private PKI).
pub(crate) fn http_post_json_with_roots(
    endpoint: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    extra_roots_der: &[Vec<u8>],
) -> Result<HttpResponse, CryptoError> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(CryptoError::InvalidKey);
    }
    for (name, value) in headers {
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b':')
            || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(CryptoError::InvalidKey);
        }
    }

    let ep = parse_endpoint(endpoint)?;
    let full_path = if ep.base_path.is_empty() {
        path.to_string()
    } else if path == "/" {
        ep.base_path.clone()
    } else {
        format!("{}{path}", ep.base_path)
    };

    let tcp = TcpStream::connect(&ep.connect_addr).map_err(|_| CryptoError::BackendFailure)?;
    let timeout = Some(Duration::from_secs(10));
    let _ = tcp.set_read_timeout(timeout);
    let _ = tcp.set_write_timeout(timeout);

    let has_content_type = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let mut req = Zeroizing::new(format!(
        "POST {full_path} HTTP/1.1\r\nHost: {}\r\n",
        ep.host_header
    ));
    if !has_content_type {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    ));
    for (name, value) in headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let mut raw = Zeroizing::new(Vec::new());
    if ep.use_tls {
        let tls_cfg = build_tls_client_config(extra_roots_der)?;
        let server_name = ServerName::try_from(ep.tls_host.clone())
            .map_err(|_| CryptoError::InvalidKey)?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|_| CryptoError::BackendFailure)?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req.as_bytes())
            .and_then(|_| tls_stream.write_all(body))
            .and_then(|_| tls_stream.flush())
            .map_err(|_| CryptoError::BackendFailure)?;
        read_until_eof_allow_close_notify(&mut tls_stream, &mut raw)?;
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.write_all(body))
            .and_then(|_| stream.flush())
            .map_err(|_| CryptoError::BackendFailure)?;
        stream
            .take(MAX_HTTP_RESPONSE_BYTES as u64)
            .read_to_end(&mut raw)
            .map_err(|_| CryptoError::BackendFailure)?;
    }

    parse_http_response(&raw)
}

fn read_until_eof_allow_close_notify<R: Read>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    let mut chunk = [0u8; 4096];
    let res = (|| -> Result<(), CryptoError> {
        while out.len() < MAX_HTTP_RESPONSE_BYTES {
            let max_read = (MAX_HTTP_RESPONSE_BYTES - out.len()).min(chunk.len());
            match reader.read(&mut chunk[..max_read]) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => break,
                Err(_) => return Err(CryptoError::BackendFailure),
            }
        }
        Ok(())
    })();
    chunk.zeroize();
    res
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, CryptoError> {
    let split_idx = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(CryptoError::BackendFailure)?;
    let header_str =
        std::str::from_utf8(&raw[..split_idx]).map_err(|_| CryptoError::BackendFailure)?;
    let mut lines = header_str.lines();
    let status_line = lines.next().ok_or(CryptoError::BackendFailure)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(CryptoError::BackendFailure)?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let raw_body = &raw[split_idx + 4..];
    let body = Zeroizing::new(if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    });

    Ok(HttpResponse { status, body })
}

fn decode_chunked_body(mut rest: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::new();
    while !rest.is_empty() {
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(CryptoError::BackendFailure)?;
        let size_hdr =
            std::str::from_utf8(&rest[..crlf]).map_err(|_| CryptoError::BackendFailure)?;
        let size_token = size_hdr.split(';').next().unwrap_or("").trim();
        if size_token.is_empty() {
            return Err(CryptoError::BackendFailure);
        }
        let chunk_len =
            usize::from_str_radix(size_token, 16).map_err(|_| CryptoError::BackendFailure)?;
        rest = &rest[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if chunk_len > MAX_HTTP_RESPONSE_BYTES
            || out.len().saturating_add(chunk_len) > MAX_HTTP_RESPONSE_BYTES
        {
            return Err(CryptoError::BackendFailure);
        }
        let needed = chunk_len.checked_add(2).ok_or(CryptoError::BackendFailure)?;
        if rest.len() < needed || &rest[chunk_len..needed] != b"\r\n" {
            return Err(CryptoError::BackendFailure);
        }
        out.extend_from_slice(&rest[..chunk_len]);
        rest = &rest[needed..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn unit_base64_and_base64url_strict_rfc4648_validation() {
        assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode_nopad(b"\xfb\xff\xfe"), "-__-");
        assert_eq!(base64_decode("-__-").unwrap(), vec![0xfb, 0xff, 0xfe]);

        // Reject mid-string '=' padding, single dangling char, excessive padding, and non-zero trailing bits.
        assert!(base64_decode("Zg==Zg==").is_err());
        assert!(base64_decode("A").is_err());
        assert!(base64_decode("A===").is_err());
        assert!(base64_decode("Zg=").is_err());
        assert!(base64_decode("AR==").is_err());
    }

    #[test]
    fn unit_parse_endpoint_ipv4_ipv6_ports_and_crlf_injection_rejection() {
        let ep1 = parse_endpoint("https://kms.us-east-1.amazonaws.com/").unwrap();
        assert!(ep1.use_tls);
        assert_eq!(ep1.connect_addr, "kms.us-east-1.amazonaws.com:443");
        assert_eq!(ep1.tls_host, "kms.us-east-1.amazonaws.com");
        assert_eq!(ep1.base_path, "");

        let ep2 = parse_endpoint("http://[::1]:8200/vault/api/").unwrap();
        assert!(!ep2.use_tls);
        assert_eq!(ep2.connect_addr, "[::1]:8200");
        assert_eq!(ep2.tls_host, "::1");
        assert_eq!(ep2.base_path, "/vault/api");

        let ep3 = parse_endpoint("https://[2001:db8::1]").unwrap();
        assert_eq!(ep3.connect_addr, "[2001:db8::1]:443");
        assert_eq!(ep3.tls_host, "2001:db8::1");

        // Cleartext http:// MUST be rejected for non-loopback remote hosts, allowed only on loopback.
        assert!(parse_endpoint("http://kms.us-east-1.amazonaws.com").is_err());
        assert!(parse_endpoint("http://10.0.0.25:8200").is_err());
        assert!(parse_endpoint("http://[2001:db8::1]:8200").is_err());
        assert!(parse_endpoint("http://127.0.0.1:8200").is_ok());
        assert!(parse_endpoint("http://localhost:8200").is_ok());

        // Adversarial inputs: CRLF injection, bad scheme, unclosed IPv6, port 0 / overflow, spaces.
        assert!(parse_endpoint("https://kms.local\r\nX-Injected:1").is_err());
        assert!(parse_endpoint("ftp://kms.local").is_err());
        assert!(parse_endpoint("https://[::1:8443").is_err());
        assert!(parse_endpoint("https://[not-ipv6]:8443").is_err());
        assert!(parse_endpoint("https://localhost:0").is_err());
        assert!(parse_endpoint("https://localhost:70000").is_err());
        assert!(parse_endpoint("https:///missing-host").is_err());

        // Header / path CRLF injection rejected before opening any TCP socket.
        assert!(
            http_post_json_with_roots(
                "http://127.0.0.1:9",
                "/v1/encrypt\r\nEvil: 1",
                &[],
                b"{}",
                &[]
            )
            .is_err()
        );
        assert!(
            http_post_json_with_roots(
                "http://127.0.0.1:9",
                "/v1/encrypt",
                &[("Authorization", "Bearer tok\r\nX-Smuggled: true")],
                b"{}",
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn unit_chunked_http_decoder_blocks_usize_max_overflow_and_bad_trailers() {
        let valid_raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let parsed = parse_http_response(valid_raw).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body.as_slice(), b"Wikipedia");

        // Exploit PoC: chunk_len = usize::MAX ("ffffffffffffffff") must NOT overflow `chunk_len + 2` or panic!
        let overflow_raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nboom\r\n0\r\n\r\n";
        assert!(parse_http_response(overflow_raw).is_err());

        // Missing CRLF terminator after chunk payload must be rejected.
        let bad_trailer =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWikiXX0\r\n\r\n";
        assert!(parse_http_response(bad_trailer).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn prop_kms_base64_and_base64url_roundtrip(data in prop::collection::vec(any::<u8>(), 0..=1024)) {
            let std_b64 = base64_encode(&data);
            prop_assert_eq!(base64_decode(&std_b64).unwrap(), data.as_slice());
            let url_b64 = base64url_encode_nopad(&data);
            prop_assert_eq!(base64_decode(&url_b64).unwrap(), data.as_slice());
        }

        #[test]
        fn prop_kms_http_and_endpoint_parsers_never_panic(
            raw in prop::collection::vec(any::<u8>(), 0..=512),
            text in ".*"
        ) {
            let _ = parse_http_response(&raw);
            let _ = decode_chunked_body(&raw);
            let _ = parse_endpoint(&text);
            let _ = base64_decode(&text);
        }
    }
}
