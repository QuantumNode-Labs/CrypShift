//! @title Standard PKI / X.509 v3 / PKCS#8 / SPKI Interoperability
//! @author CrypShift Contributors
//! @notice Pure-Rust ASN.1 DER and RFC 7468 PEM codecs for SubjectPublicKeyInfo (RFC 5280),
//!         PKCS#8 PrivateKeyInfo (RFC 5958), and X.509 v3 Certificates using official NIST
//!         ML-KEM / ML-DSA OIDs and RFC 8410 X25519 / Ed25519 OIDs for interoperability with
//!         OpenSSL 3.5+, Envoy/NGINX mTLS proxies, and corporate PKIs.
//! @custom:security Strictly `#![forbid(unsafe_code)]`. All private key DER/PEM outputs are
//!                  wrapped in `Zeroizing` or `SecretVec`, and ASN.1 decoding rejects trailing
//!                  bytes, non-canonical lengths, and unsupported OIDs.

#![forbid(unsafe_code)]

use crate::error::PolicyError;
use crate::pem::{decode_base64, encode_base64};
use crypshift_core::{CryptoBackend, CryptoError, SecretVec, SigSuite};
use zeroize::Zeroizing;

/// @notice Official NIST CSOR OID bytes for ML-KEM-768 (`2.16.840.1.101.3.4.4.2`).
pub const OID_ML_KEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
/// @notice Official NIST CSOR OID bytes for ML-KEM-1024 (`2.16.840.1.101.3.4.4.3`).
pub const OID_ML_KEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
/// @notice Official NIST CSOR OID bytes for ML-DSA-65 (`2.16.840.1.101.3.4.3.18`).
pub const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// @notice Official NIST CSOR OID bytes for ML-DSA-87 (`2.16.840.1.101.3.4.3.19`).
pub const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
/// @notice RFC 8410 OID bytes for X25519 (`1.3.101.110`).
pub const OID_X25519: &[u8] = &[0x2B, 0x65, 0x6E];
/// @notice RFC 8410 OID bytes for Ed25519 (`1.3.101.112`).
pub const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG: &[u8] = &[0x55, 0x04, 0x0A];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

/// @notice Standard PKI algorithm identifiers supported by CrypShift DER/PEM codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiAlgorithm {
    /// NIST FIPS 203 ML-KEM-768 (`2.16.840.1.101.3.4.4.2`).
    MlKem768,
    /// NIST FIPS 203 ML-KEM-1024 (`2.16.840.1.101.3.4.4.3`).
    MlKem1024,
    /// NIST FIPS 204 ML-DSA-65 (`2.16.840.1.101.3.4.3.18`).
    MlDsa65,
    /// NIST FIPS 204 ML-DSA-87 (`2.16.840.1.101.3.4.3.19`).
    MlDsa87,
    /// RFC 8410 X25519 (`1.3.101.110`).
    X25519,
    /// RFC 8410 Ed25519 (`1.3.101.112`).
    Ed25519,
}

impl PkiAlgorithm {
    /// @notice Returns the DER-encoded OID value bytes (without tag/length).
    #[must_use]
    pub const fn oid_bytes(self) -> &'static [u8] {
        match self {
            Self::MlKem768 => OID_ML_KEM_768,
            Self::MlKem1024 => OID_ML_KEM_1024,
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa87 => OID_ML_DSA_87,
            Self::X25519 => OID_X25519,
            Self::Ed25519 => OID_ED25519,
        }
    }

    /// @notice Returns the human-readable dotted OID string.
    #[must_use]
    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::MlKem768 => "2.16.840.1.101.3.4.4.2",
            Self::MlKem1024 => "2.16.840.1.101.3.4.4.3",
            Self::MlDsa65 => "2.16.840.1.101.3.4.3.18",
            Self::MlDsa87 => "2.16.840.1.101.3.4.3.19",
            Self::X25519 => "1.3.101.110",
            Self::Ed25519 => "1.3.101.112",
        }
    }

    /// @notice Resolves a `PkiAlgorithm` from raw DER OID value bytes.
    pub fn from_oid_bytes(oid: &[u8]) -> Result<Self, PolicyError> {
        match oid {
            OID_ML_KEM_768 => Ok(Self::MlKem768),
            OID_ML_KEM_1024 => Ok(Self::MlKem1024),
            OID_ML_DSA_65 => Ok(Self::MlDsa65),
            OID_ML_DSA_87 => Ok(Self::MlDsa87),
            OID_X25519 => Ok(Self::X25519),
            OID_ED25519 => Ok(Self::Ed25519),
            _ => Err(PolicyError::InvalidWireHeader),
        }
    }

    const fn uses_rfc8410_inner_octet_string(self) -> bool {
        matches!(self, Self::X25519 | Self::Ed25519)
    }

    /// @notice Maps signature-capable PKI OIDs (`ML-DSA-65`, `ML-DSA-87`, `Ed25519`) to their `SigSuite`.
    #[must_use]
    pub const fn sig_suite(self) -> Option<SigSuite> {
        match self {
            Self::MlDsa65 => Some(SigSuite::MlDsa65),
            Self::MlDsa87 => Some(SigSuite::MlDsa87),
            Self::Ed25519 => Some(SigSuite::ClassicalEd25519),
            Self::MlKem768 | Self::MlKem1024 | Self::X25519 => None,
        }
    }
}

/// @notice X.500 Distinguished Name attributes for X.509 issuer/subject fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Subject {
    /// Common Name (`CN`, OID `2.5.4.3`).
    pub common_name: String,
    /// Optional Organization (`O`, OID `2.5.4.10`).
    pub organization: Option<String>,
}

/// @notice Parameters governing X.509 v3 certificate issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509CertificateParams {
    /// Positive big-endian serial number bytes.
    pub serial_number: Vec<u8>,
    /// Issuer Distinguished Name.
    pub issuer: X509Subject,
    /// Subject Distinguished Name.
    pub subject: X509Subject,
    /// Validity `notBefore` in ASN.1 UTCTime (`YYMMDDHHMMSSZ`).
    pub not_before_utc: String,
    /// Validity `notAfter` in ASN.1 UTCTime (`YYMMDDHHMMSSZ`).
    pub not_after_utc: String,
    /// Whether to include `BasicConstraints (CA:TRUE)` extension.
    pub is_ca: bool,
}

/// @notice Parsed and cryptographically verified X.509 v3 certificate fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedX509Certificate {
    /// Serial number bytes.
    pub serial_number: Vec<u8>,
    /// Subject Public Key algorithm OID.
    pub subject_algorithm: PkiAlgorithm,
    /// Raw subject public key bytes.
    pub subject_public_key: Vec<u8>,
    /// Signature algorithm OID.
    pub signature_algorithm: PkiAlgorithm,
    /// Raw signature bytes.
    pub signature: Vec<u8>,
    /// Raw DER bytes of the signed `tbsCertificate` structure.
    pub tbs_certificate_der: Vec<u8>,
}

/// @notice Encodes a public key as RFC 5280 `SubjectPublicKeyInfo` DER (`SEQUENCE { AlgorithmIdentifier, BIT STRING }`).
#[must_use]
pub fn encode_spki_der(alg: PkiAlgorithm, raw_public_key: &[u8]) -> Vec<u8> {
    let alg_id = der_algorithm_identifier(alg);
    let bit_string = der_bit_string(raw_public_key);
    let mut inner = Vec::with_capacity(alg_id.len() + bit_string.len());
    inner.extend_from_slice(&alg_id);
    inner.extend_from_slice(&bit_string);
    der_tlv(0x30, &inner)
}

/// @notice Decodes an RFC 5280 `SubjectPublicKeyInfo` DER structure into `(PkiAlgorithm, raw_public_key)`.
pub fn decode_spki_der(der: &[u8]) -> Result<(PkiAlgorithm, Vec<u8>), PolicyError> {
    let (spki_body, rem) = read_der_tlv(der, 0x30)?;
    if !rem.is_empty() {
        return Err(PolicyError::InvalidWireHeader);
    }
    let (alg_body, rest) = read_der_tlv(spki_body, 0x30)?;
    let (oid_bytes, _alg_params) = read_der_tlv(alg_body, 0x06)?;
    let alg = PkiAlgorithm::from_oid_bytes(oid_bytes)?;

    let (bit_body, tail) = read_der_tlv(rest, 0x03)?;
    if !tail.is_empty() || bit_body.is_empty() || bit_body[0] != 0 {
        return Err(PolicyError::InvalidWireHeader);
    }
    Ok((alg, bit_body[1..].to_vec()))
}

/// @notice Encodes a public key as RFC 7468 `-----BEGIN PUBLIC KEY-----` PEM.
#[must_use]
pub fn encode_spki_pem(alg: PkiAlgorithm, raw_public_key: &[u8]) -> String {
    let der = encode_spki_der(alg, raw_public_key);
    armor_pem("PUBLIC KEY", &der)
}

/// @notice Decodes a `-----BEGIN PUBLIC KEY-----` PEM into `(PkiAlgorithm, raw_public_key)`.
pub fn decode_spki_pem(pem: &str) -> Result<(PkiAlgorithm, Vec<u8>), PolicyError> {
    let der = unarmor_pem(pem, "PUBLIC KEY")?;
    decode_spki_der(&der)
}

/// @notice Encodes a private key as RFC 5958 PKCS#8 v1 `PrivateKeyInfo` DER.
/// @dev For `X25519` and `Ed25519`, wraps the 32-byte seed in an inner `OCTET STRING` per RFC 8410.
#[must_use]
pub fn encode_pkcs8_der(alg: PkiAlgorithm, raw_secret_key: &[u8]) -> Zeroizing<Vec<u8>> {
    let version = der_integer(&[0x00]);
    let alg_id = der_algorithm_identifier(alg);
    let pk_octet = if alg.uses_rfc8410_inner_octet_string() {
        let inner = Zeroizing::new(der_tlv(0x04, raw_secret_key));
        Zeroizing::new(der_tlv(0x04, &inner))
    } else {
        Zeroizing::new(der_tlv(0x04, raw_secret_key))
    };

    let mut body = Zeroizing::new(Vec::with_capacity(
        version.len() + alg_id.len() + pk_octet.len(),
    ));
    body.extend_from_slice(&version);
    body.extend_from_slice(&alg_id);
    body.extend_from_slice(&pk_octet);
    Zeroizing::new(der_tlv(0x30, &body))
}

/// @notice Decodes a PKCS#8 v1 `PrivateKeyInfo` DER into `(PkiAlgorithm, SecretVec)`.
pub fn decode_pkcs8_der(der: &[u8]) -> Result<(PkiAlgorithm, SecretVec), PolicyError> {
    let (pki_body, rem) = read_der_tlv(der, 0x30)?;
    if !rem.is_empty() {
        return Err(PolicyError::InvalidWireHeader);
    }
    let (ver, rest) = read_der_tlv(pki_body, 0x02)?;
    if ver != [0x00] {
        return Err(PolicyError::InvalidWireHeader);
    }
    let (alg_body, rest) = read_der_tlv(rest, 0x30)?;
    let (oid_bytes, _) = read_der_tlv(alg_body, 0x06)?;
    let alg = PkiAlgorithm::from_oid_bytes(oid_bytes)?;

    let (pk_bytes, _attrs) = read_der_tlv(rest, 0x04)?;
    let key_material = if alg.uses_rfc8410_inner_octet_string() {
        let (inner, inner_rem) = read_der_tlv(pk_bytes, 0x04)?;
        if !inner_rem.is_empty() {
            return Err(PolicyError::InvalidWireHeader);
        }
        SecretVec::new(inner.to_vec())
    } else {
        SecretVec::new(pk_bytes.to_vec())
    };
    Ok((alg, key_material))
}

/// @notice Encodes a private key as RFC 7468 `-----BEGIN PRIVATE KEY-----` PEM.
#[must_use]
pub fn encode_pkcs8_pem(alg: PkiAlgorithm, raw_secret_key: &[u8]) -> Zeroizing<String> {
    let der = encode_pkcs8_der(alg, raw_secret_key);
    Zeroizing::new(armor_pem("PRIVATE KEY", &der))
}

/// @notice Decodes a `-----BEGIN PRIVATE KEY-----` PEM into `(PkiAlgorithm, SecretVec)`.
pub fn decode_pkcs8_pem(pem: &str) -> Result<(PkiAlgorithm, SecretVec), PolicyError> {
    let der = Zeroizing::new(unarmor_pem(pem, "PRIVATE KEY")?);
    decode_pkcs8_der(&der)
}

/// @notice Issues an X.509 v3 DER certificate signed by `signer(tbs_der) -> signature_bytes`.
pub fn issue_x509_certificate_der<F>(
    subject_alg: PkiAlgorithm,
    subject_public_key: &[u8],
    sig_alg: PkiAlgorithm,
    params: &X509CertificateParams,
    signer: F,
) -> Result<Vec<u8>, PolicyError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PolicyError>,
{
    if params.serial_number.is_empty() {
        return Err(PolicyError::InvalidWireHeader);
    }
    let version = der_tlv(0xA0, &der_integer(&[0x02])); // v3 = 2
    let serial = der_positive_integer(&params.serial_number);
    let sig_alg_id = der_algorithm_identifier(sig_alg);
    let issuer = der_name(&params.issuer);
    let validity = {
        let nb = der_asn1_time(&params.not_before_utc)?;
        let na = der_asn1_time(&params.not_after_utc)?;
        let mut v = Vec::with_capacity(nb.len() + na.len());
        v.extend_from_slice(&nb);
        v.extend_from_slice(&na);
        der_tlv(0x30, &v)
    };
    let subject = der_name(&params.subject);
    let spki = encode_spki_der(subject_alg, subject_public_key);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&sig_alg_id);
    tbs_inner.extend_from_slice(&issuer);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&subject);
    tbs_inner.extend_from_slice(&spki);

    if params.is_ca {
        // Extensions [3] EXPLICIT SEQUENCE { BasicConstraints { cA TRUE } }
        let bc_val = der_tlv(0x30, &[0x01, 0x01, 0xFF]);
        let ext_oid = der_tlv(0x06, OID_BASIC_CONSTRAINTS);
        let crit = [0x01u8, 0x01, 0xFF];
        let ext_oct = der_tlv(0x04, &bc_val);
        let mut ext_seq = Vec::new();
        ext_seq.extend_from_slice(&ext_oid);
        ext_seq.extend_from_slice(&crit);
        ext_seq.extend_from_slice(&ext_oct);
        let exts = der_tlv(0x30, &der_tlv(0x30, &ext_seq));
        tbs_inner.extend_from_slice(&der_tlv(0xA3, &exts));
    }

    let tbs_der = der_tlv(0x30, &tbs_inner);
    let sig_bytes = signer(&tbs_der)?;
    let sig_bits = der_bit_string(&sig_bytes);

    let mut cert_inner = Vec::with_capacity(tbs_der.len() + sig_alg_id.len() + sig_bits.len());
    cert_inner.extend_from_slice(&tbs_der);
    cert_inner.extend_from_slice(&sig_alg_id);
    cert_inner.extend_from_slice(&sig_bits);
    Ok(der_tlv(0x30, &cert_inner))
}

/// @notice Issues a self-signed X.509 v3 DER certificate for `ML-DSA-65`, `ML-DSA-87`, or `Ed25519`
///         using standard raw PKIX `tbsCertificate` signing (`RFC 5280 / RFC 8032 / RFC 9881`).
pub fn issue_self_signed_x509_der(
    alg: PkiAlgorithm,
    subject_pk: &[u8],
    issuer_sk: &[u8],
    backend: &dyn CryptoBackend,
    params: &X509CertificateParams,
) -> Result<Vec<u8>, PolicyError> {
    let suite = alg
        .sig_suite()
        .ok_or(PolicyError::Crypto(CryptoError::InvalidKey))?;
    issue_x509_certificate_der(alg, subject_pk, alg, params, |tbs| {
        backend
            .sign_raw_pkix(suite, issuer_sk, tbs)
            .map_err(PolicyError::from)
    })
}

/// @notice Issues a self-signed Ed25519 X.509 v3 DER certificate using a `CryptoBackend`.
pub fn issue_self_signed_ed25519_x509_der(
    subject_pk: &[u8],
    issuer_sk: &[u8],
    backend: &dyn CryptoBackend,
    params: &X509CertificateParams,
) -> Result<Vec<u8>, PolicyError> {
    issue_self_signed_x509_der(
        PkiAlgorithm::Ed25519,
        subject_pk,
        issuer_sk,
        backend,
        params,
    )
}

/// @notice Parses an X.509 v3 DER certificate into `ParsedX509Certificate`, enforcing RFC 5280 Section 4.1.1.2
///         (`tbsCertificate.signature == Certificate.signatureAlgorithm`) and canonical `UTCTime`/`GeneralizedTime` framing.
pub fn parse_x509_der(cert_der: &[u8]) -> Result<ParsedX509Certificate, PolicyError> {
    let (cert_body, rem) = read_der_tlv(cert_der, 0x30)?;
    if !rem.is_empty() {
        return Err(PolicyError::InvalidWireHeader);
    }
    let (tbs_body, after_tbs) = read_der_tlv(cert_body, 0x30)?;
    let tbs_total_len = cert_body.len() - after_tbs.len();
    let tbs_certificate_der = cert_body[..tbs_total_len].to_vec();

    // Parse inside tbsCertificate: [0] version, serial, sigAlg, issuer, validity, subject, spki
    let rest = if tbs_body.first() == Some(&0xA0) {
        let (_, r) = read_der_tlv(tbs_body, 0xA0)?;
        r
    } else {
        tbs_body
    };
    let (serial_bytes, rest) = read_der_tlv(rest, 0x02)?;
    let (tbs_sig_alg, rest) = read_der_tlv(rest, 0x30)?;
    let (_issuer, rest) = read_der_tlv(rest, 0x30)?;
    let (validity_body, rest) = read_der_tlv(rest, 0x30)?;
    let after_nb = validate_asn1_time_tlv(validity_body)?;
    let after_na = validate_asn1_time_tlv(after_nb)?;
    if !after_na.is_empty() {
        return Err(PolicyError::InvalidWireHeader);
    }
    let (_subject, rest) = read_der_tlv(rest, 0x30)?;
    let (spki_body, _) = read_der_tlv(rest, 0x30)?;

    let (spki_alg_body, spki_rest) = read_der_tlv(spki_body, 0x30)?;
    let (spki_oid, _) = read_der_tlv(spki_alg_body, 0x06)?;
    let subject_algorithm = PkiAlgorithm::from_oid_bytes(spki_oid)?;
    let (spki_bits, spki_tail) = read_der_tlv(spki_rest, 0x03)?;
    if !spki_tail.is_empty() || spki_bits.is_empty() || spki_bits[0] != 0 {
        return Err(PolicyError::InvalidWireHeader);
    }

    // Parse outer signatureAlgorithm and enforce RFC 5280 Section 4.1.1.2 exact match with tbsCertificate.signature!
    let (sig_alg_body, after_sig_alg) = read_der_tlv(after_tbs, 0x30)?;
    if tbs_sig_alg != sig_alg_body {
        return Err(PolicyError::InvalidWireHeader);
    }
    let (sig_oid, _) = read_der_tlv(sig_alg_body, 0x06)?;
    let signature_algorithm = PkiAlgorithm::from_oid_bytes(sig_oid)?;

    let (sig_bits, tail) = read_der_tlv(after_sig_alg, 0x03)?;
    if !tail.is_empty() || sig_bits.is_empty() || sig_bits[0] != 0 {
        return Err(PolicyError::InvalidWireHeader);
    }

    Ok(ParsedX509Certificate {
        serial_number: serial_bytes.to_vec(),
        subject_algorithm,
        subject_public_key: spki_bits[1..].to_vec(),
        signature_algorithm,
        signature: sig_bits[1..].to_vec(),
        tbs_certificate_der,
    })
}

/// @notice Parses and cryptographically verifies an X.509 v3 DER certificate signed with
///         `ML-DSA-65`, `ML-DSA-87`, or `Ed25519` using standard raw PKIX verification (`RFC 5280 / RFC 8032 / RFC 9881`).
pub fn verify_x509_der(
    cert_der: &[u8],
    issuer_pk: &[u8],
    backend: &dyn CryptoBackend,
) -> Result<ParsedX509Certificate, PolicyError> {
    let parsed = parse_x509_der(cert_der)?;
    let suite = parsed
        .signature_algorithm
        .sig_suite()
        .ok_or(PolicyError::Crypto(CryptoError::VerificationFailed))?;
    backend.verify_raw_pkix(
        suite,
        issuer_pk,
        &parsed.tbs_certificate_der,
        &parsed.signature,
    )?;
    Ok(parsed)
}

/// @notice Parses and cryptographically verifies an Ed25519 X.509 v3 DER certificate.
pub fn verify_ed25519_x509_der(
    cert_der: &[u8],
    issuer_pk: &[u8],
    backend: &dyn CryptoBackend,
) -> Result<ParsedX509Certificate, PolicyError> {
    let parsed = verify_x509_der(cert_der, issuer_pk, backend)?;
    if parsed.signature_algorithm != PkiAlgorithm::Ed25519 {
        return Err(PolicyError::Crypto(CryptoError::VerificationFailed));
    }
    Ok(parsed)
}

/// @notice Encodes an X.509 DER certificate as `-----BEGIN CERTIFICATE-----` PEM.
#[must_use]
pub fn encode_x509_pem(cert_der: &[u8]) -> String {
    armor_pem("CERTIFICATE", cert_der)
}

/// @notice Decodes a `-----BEGIN CERTIFICATE-----` PEM into raw DER bytes.
pub fn decode_x509_pem(pem: &str) -> Result<Vec<u8>, PolicyError> {
    unarmor_pem(pem, "CERTIFICATE")
}

fn der_algorithm_identifier(alg: PkiAlgorithm) -> Vec<u8> {
    // RFC 8410 & NIST PQC PKIX specs: AlgorithmIdentifier parameters are ABSENT (not NULL).
    let oid = der_tlv(0x06, alg.oid_bytes());
    der_tlv(0x30, &oid)
}

fn der_asn1_time(ts: &str) -> Result<Vec<u8>, PolicyError> {
    let raw = ts.as_bytes();
    if !ts.ends_with('Z') || !raw[..raw.len().saturating_sub(1)].iter().all(u8::is_ascii_digit) {
        return Err(PolicyError::InvalidWireHeader);
    }
    match raw.len() {
        13 => Ok(der_tlv(0x17, raw)), // UTCTime: YYMMDDHHMMSSZ (years <= 2049)
        15 => Ok(der_tlv(0x18, raw)), // GeneralizedTime: YYYYMMDDHHMMSSZ (years >= 2050)
        _ => Err(PolicyError::InvalidWireHeader),
    }
}

fn validate_asn1_time_tlv(input: &[u8]) -> Result<&[u8], PolicyError> {
    let tag = *input.first().ok_or(PolicyError::InvalidWireHeader)?;
    let expected_len = match tag {
        0x17 => 13usize,
        0x18 => 15usize,
        _ => return Err(PolicyError::InvalidWireHeader),
    };
    let (body, rem) = read_der_tlv(input, tag)?;
    if body.len() != expected_len
        || body.last() != Some(&b'Z')
        || !body[..expected_len - 1].iter().all(u8::is_ascii_digit)
    {
        return Err(PolicyError::InvalidWireHeader);
    }
    Ok(rem)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut val = Vec::with_capacity(1 + bytes.len());
    val.push(0x00); // unused bits = 0
    val.extend_from_slice(bytes);
    der_tlv(0x03, &val)
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x02, bytes)
}

fn der_positive_integer(bytes: &[u8]) -> Vec<u8> {
    if bytes.first().copied().unwrap_or(0) & 0x80 != 0 {
        let mut padded = Vec::with_capacity(1 + bytes.len());
        padded.push(0x00);
        padded.extend_from_slice(bytes);
        der_tlv(0x02, &padded)
    } else {
        der_tlv(0x02, bytes)
    }
}

fn der_name(subject: &X509Subject) -> Vec<u8> {
    let mut rdns = Vec::new();
    if let Some(org) = &subject.organization {
        let oid = der_tlv(0x06, OID_ORG);
        let val = der_tlv(0x0C, org.as_bytes()); // UTF8String
        let mut atv = Vec::with_capacity(oid.len() + val.len());
        atv.extend_from_slice(&oid);
        atv.extend_from_slice(&val);
        rdns.extend_from_slice(&der_tlv(0x31, &der_tlv(0x30, &atv)));
    }
    let oid = der_tlv(0x06, OID_CN);
    let val = der_tlv(0x0C, subject.common_name.as_bytes());
    let mut atv = Vec::with_capacity(oid.len() + val.len());
    atv.extend_from_slice(&oid);
    atv.extend_from_slice(&val);
    rdns.extend_from_slice(&der_tlv(0x31, &der_tlv(0x30, &atv)));
    der_tlv(0x30, &rdns)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let num_bytes = be.len() - first_nz;
        out.push(0x80 | (num_bytes as u8));
        out.extend_from_slice(&be[first_nz..]);
    }
    out.extend_from_slice(value);
    out
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), PolicyError> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(PolicyError::InvalidWireHeader);
    }
    let l0 = input[1];
    let (len, offset) = if l0 < 0x80 {
        (l0 as usize, 2usize)
    } else {
        let num = (l0 & 0x7F) as usize;
        if num == 0 || num > 4 || input.len() < 2 + num {
            return Err(PolicyError::InvalidWireHeader);
        }
        let mut val = 0usize;
        for &b in &input[2..2 + num] {
            val = (val << 8) | (b as usize);
        }
        // Reject non-canonical long-form lengths
        if val < 0x80 || input[2] == 0 {
            return Err(PolicyError::InvalidWireHeader);
        }
        (val, 2 + num)
    };
    let end = offset.checked_add(len).ok_or(PolicyError::InvalidWireHeader)?;
    if input.len() < end {
        return Err(PolicyError::InvalidWireHeader);
    }
    Ok((&input[offset..end], &input[end..]))
}

fn armor_pem(label: &str, der: &[u8]) -> String {
    let b64 = encode_base64(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn unarmor_pem(pem: &str, expected_label: &str) -> Result<Vec<u8>, PolicyError> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let start = pem
        .find(&begin)
        .ok_or(PolicyError::InvalidWireHeader)?
        + begin.len();
    let rest = &pem[start..];
    let finish = rest.find(&end).ok_or(PolicyError::InvalidWireHeader)?;
    let b64: String = rest[..finish]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    decode_base64(&b64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_core::{backends::rustcrypto::RustCryptoBackend, KemPort, KemSuite, SignaturePort};
    use std::process::Command;

    /// @notice Verifies SPKI and PKCS#8 DER/PEM roundtrips for all 6 NIST PQC and RFC 8410 OIDs.
    #[test]
    fn test_spki_and_pkcs8_roundtrip_all_oids() {
        let backend = RustCryptoBackend;

        let (mlkem_pk, mlkem_sk) = backend.kem_keygen(KemSuite::X25519MlKem768).unwrap();
        // Extract X25519 (32B) and ML-KEM-768 (1184B) components
        let x25519_spki_pem = encode_spki_pem(PkiAlgorithm::X25519, &mlkem_pk[..32]);
        let (alg1, dec1) = decode_spki_pem(&x25519_spki_pem).unwrap();
        assert_eq!(alg1, PkiAlgorithm::X25519);
        assert_eq!(dec1, &mlkem_pk[..32]);

        let mlkem_spki_pem = encode_spki_pem(PkiAlgorithm::MlKem768, &mlkem_pk[32..]);
        let (alg2, dec2) = decode_spki_pem(&mlkem_spki_pem).unwrap();
        assert_eq!(alg2, PkiAlgorithm::MlKem768);
        assert_eq!(dec2, &mlkem_pk[32..]);

        let mlkem_pkcs8_pem = encode_pkcs8_pem(PkiAlgorithm::MlKem768, &mlkem_sk.as_slice()[32..]);
        let (alg_sk, dec_sk) = decode_pkcs8_pem(&mlkem_pkcs8_pem).unwrap();
        assert_eq!(alg_sk, PkiAlgorithm::MlKem768);
        assert_eq!(dec_sk.as_slice(), &mlkem_sk.as_slice()[32..]);

        // Test ML-DSA-65, ML-DSA-87, ML-KEM-1024, Ed25519 SPKI/PKCS#8 DER
        for (alg, sample_pk, sample_sk) in [
            (PkiAlgorithm::MlKem1024, vec![0x11u8; 1568], vec![0x22u8; 3168]),
            (PkiAlgorithm::MlDsa65, vec![0x33u8; 1952], vec![0x44u8; 4032]),
            (PkiAlgorithm::MlDsa87, vec![0x55u8; 2592], vec![0x66u8; 4896]),
            (PkiAlgorithm::Ed25519, vec![0x77u8; 32], vec![0x88u8; 32]),
        ] {
            let spki = encode_spki_der(alg, &sample_pk);
            let (d_alg, d_pk) = decode_spki_der(&spki).unwrap();
            assert_eq!(d_alg, alg);
            assert_eq!(d_pk, sample_pk);

            let pkcs8 = encode_pkcs8_der(alg, &sample_sk);
            let (s_alg, s_sk) = decode_pkcs8_der(&pkcs8).unwrap();
            assert_eq!(s_alg, alg);
            assert_eq!(s_sk.as_slice(), sample_sk.as_slice());
        }
    }

    /// @notice Issues a self-signed Ed25519 X.509 v3 cert, verifies it cryptographically, and checks OpenSSL parsing.
    #[test]
    fn test_x509_ed25519_cert_and_openssl_interop() {
        let backend = RustCryptoBackend;
        let (pk, sk) = backend.sig_keygen(SigSuite::ClassicalEd25519).unwrap();
        let params = X509CertificateParams {
            serial_number: vec![0x01, 0x23, 0x45, 0x67],
            issuer: X509Subject {
                common_name: "CrypShift Root CA".into(),
                organization: Some("Example Security Corp".into()),
            },
            subject: X509Subject {
                common_name: "CrypShift Root CA".into(),
                organization: Some("Example Security Corp".into()),
            },
            not_before_utc: "260101000000Z".into(),
            not_after_utc: "360101000000Z".into(),
            is_ca: true,
        };

        let cert_der =
            issue_self_signed_ed25519_x509_der(&pk, sk.as_slice(), &backend, &params).unwrap();
        let parsed = verify_ed25519_x509_der(&cert_der, &pk, &backend).unwrap();
        assert_eq!(parsed.subject_algorithm, PkiAlgorithm::Ed25519);
        assert_eq!(parsed.subject_public_key, pk);

        // Adversarial: tampering 1 byte in tbsCertificate must fail signature verification.
        let mut tampered = cert_der.clone();
        tampered[12] ^= 0xFF;
        assert!(verify_ed25519_x509_der(&tampered, &pk, &backend).is_err());

        // PEM roundtrip
        let pem = encode_x509_pem(&cert_der);
        assert_eq!(decode_x509_pem(&pem).unwrap(), cert_der);

        // Verify with system OpenSSL CLI if available
        if let Ok(out) = Command::new("openssl")
            .args(["version"])
            .output()
        {
            if out.status.success() {
                let tmp = std::env::temp_dir().join("crypshift_test_ed25519_cert.pem");
                std::fs::write(&tmp, pem.as_bytes()).unwrap();
                let verify_out = Command::new("openssl")
                    .args(["x509", "-in", tmp.to_str().unwrap(), "-noout", "-text"])
                    .output()
                    .unwrap();
                let sig_verify_out = Command::new("openssl")
                    .args([
                        "verify",
                        "-CAfile",
                        tmp.to_str().unwrap(),
                        tmp.to_str().unwrap(),
                    ])
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&tmp);
                let stdout = String::from_utf8_lossy(&verify_out.stdout);
                assert!(verify_out.status.success(), "openssl x509 parse failed");
                assert!(
                    sig_verify_out.status.success(),
                    "openssl verify cryptographic X.509 signature check failed: {}",
                    String::from_utf8_lossy(&sig_verify_out.stderr)
                );
                assert!(stdout.contains("CrypShift Root CA"));
                assert!(stdout.contains("ED25519"));
                assert!(stdout.contains("CA:TRUE"));
            }
        }
    }

    /// @notice Adversarial test: rejects truncated DER, non-canonical lengths, and trailing garbage.
    #[test]
    fn test_rejects_malformed_der() {
        let spki = encode_spki_der(PkiAlgorithm::MlDsa65, &[0xAB; 1952]);
        let mut with_trailer = spki.clone();
        with_trailer.push(0x00);
        assert!(decode_spki_der(&with_trailer).is_err());
        assert!(decode_spki_der(&spki[..spki.len() - 5]).is_err());
        // Non-canonical long-form length (0x81 0x05 instead of 0x05)
        assert!(read_der_tlv(&[0x30, 0x81, 0x05, 1, 2, 3, 4, 5], 0x30).is_err());
    }

    /// @notice Issues and cross-verifies pure Post-Quantum X.509 v3 certificates (`ML-DSA-65` and `ML-DSA-87`,
    ///         including RFC 5280 `GeneralizedTime` >= 2050 and Sec 4.1.1.2 `AlgorithmIdentifier` mismatch rejection).
    #[test]
    fn test_pqc_mldsa65_and_mldsa87_x509_v3_certificates_and_rfc5280_alg_binding() {
        let rc = RustCryptoBackend;
        for (alg, suite) in [
            (PkiAlgorithm::MlDsa65, SigSuite::MlDsa65),
            (PkiAlgorithm::MlDsa87, SigSuite::MlDsa87),
        ] {
            let (pk, sk) = rc.sig_keygen(suite).expect("pqc sig keygen");
            let params = X509CertificateParams {
                serial_number: vec![0x80, 0x01, 0x02, 0x03],
                issuer: X509Subject {
                    common_name: "QuantumNode PQC Root CA".into(),
                    organization: Some("QuantumNode Labs".into()),
                },
                subject: X509Subject {
                    common_name: "QuantumNode PQC Root CA".into(),
                    organization: Some("QuantumNode Labs".into()),
                },
                not_before_utc: "260101000000Z".into(),
                not_after_utc: "20550101000000Z".into(), // GeneralizedTime (0x18)
                is_ca: true,
            };
            let cert_der =
                issue_self_signed_x509_der(alg, &pk, sk.as_slice(), &rc, &params).expect("issue pqc x509");
            let parsed = verify_x509_der(&cert_der, &pk, &rc).expect("verify pqc x509");
            assert_eq!(parsed.subject_algorithm, alg);
            assert_eq!(parsed.signature_algorithm, alg);
            assert_eq!(parsed.subject_public_key, pk);

            // Signature bit flip must fail cryptographic verification.
            let mut bad_sig = cert_der.clone();
            let last = bad_sig.len() - 1;
            bad_sig[last] ^= 0x01;
            assert!(verify_x509_der(&bad_sig, &pk, &rc).is_err());

            // RFC 5280 Sec 4.1.1.2 attack: mismatching outer signatureAlgorithm OID vs tbsCertificate.signature OID!
            let forged_outer_alg = der_algorithm_identifier(if alg == PkiAlgorithm::MlDsa65 {
                PkiAlgorithm::MlDsa87
            } else {
                PkiAlgorithm::MlDsa65
            });
            let sig_bits = der_bit_string(&parsed.signature);
            let mut forged_inner = Vec::new();
            forged_inner.extend_from_slice(&parsed.tbs_certificate_der);
            forged_inner.extend_from_slice(&forged_outer_alg);
            forged_inner.extend_from_slice(&sig_bits);
            let forged_cert = der_tlv(0x30, &forged_inner);
            assert!(
                parse_x509_der(&forged_cert).is_err(),
                "RFC 5280 Sec 4.1.1.2 algorithm substitution must be rejected at parse time"
            );
        }
    }
}

