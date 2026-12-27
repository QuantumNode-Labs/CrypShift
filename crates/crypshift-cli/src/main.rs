//! @title CrypShift Shift-Left Policy Gate and CBOM CLI
//! @author CrypShift Contributors
//! @notice Provides CI/CD policy validation (`check-policy`), Cryptography Bill of Materials (`cbom`) export,
//!         and in-process cryptographic self-testing (`self-test`).
//! @dev Enforces `#![forbid(unsafe_code)]`, bounded policy file reads (`MAX_POLICY_FILE_BYTES = 1 MiB`) to prevent OOM DoS,
//!      and deterministic exit codes for automated DevSecOps gates.
//! @custom:security Zero secret material is written to stdout; temporary self-test keys are zeroized on drop.

#![forbid(unsafe_code)]

pub mod scanner;

use crypshift_policy::{
    DEFAULT_STREAM_CHUNK_SIZE, KemKeySet, KeyId, PolicyEngine, PolicyError, PublicTrustBundle,
    SigningKeySet, ValidatedPolicy, open_stream, seal_stream,
};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

/// @notice Hard upper bound (`1 MiB`) on declarative policy file size to prevent YAML/JSON memory exhaustion DoS.
pub const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;
/// @notice Hard upper bound (`64 MiB`) on detached-signature input files in `crypshift sign` / `crypshift verify`.
pub const MAX_CLI_SIGN_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// @notice Hard upper bound (`64 KiB`) on detached `.sig` files in `crypshift verify`.
pub const MAX_CLI_SIGNATURE_BYTES: u64 = 64 * 1024;

/// @title CbomDocument
/// @notice Cryptography Bill of Materials (CBOM) JSON inventory derived from a Shift-Left validated policy.
/// @dev Structured for automated ingestion by compliance, PQC migration, and security posture pipelines.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomDocument {
    /// @notice BOM format identifier (`"CrypShift-CBOM"`).
    pub bom_format: &'static str,
    /// @notice CBOM schema version (`"1.0"`).
    pub spec_version: &'static str,
    /// @notice Auditable policy identifier.
    pub policy_id: String,
    /// @notice Schema version of the source CrypShift policy.
    pub policy_schema_version: String,
    /// @notice Active outbound cryptographic backend selector.
    pub backend: String,
    /// @notice Whether hybrid classical+PQC composition is strictly enforced.
    pub hybrid_enforced: bool,
    /// @notice Minimum NIST Post-Quantum Security Category enforced by this policy.
    pub minimum_nist_level: u8,
    /// @notice Enumerated cryptographic algorithm assets governed by the policy.
    pub cryptographic_assets: Vec<CbomAsset>,
}

/// @title CbomAsset
/// @notice Individual cryptographic primitive entry within a `CbomDocument`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomAsset {
    /// @notice Canonical CrypShift suite identifier.
    pub suite: &'static str,
    /// @notice Primitive category (`"kem"`, `"signature"`, or `"aead"`).
    pub primitive: &'static str,
    /// @notice Whether this suite is currently active for newly generated traffic/keys.
    pub active: bool,
    /// @notice Whether this suite is accepted for decapsulation/verification/decryption during rollover.
    pub allowed_rollover: bool,
    /// @notice Whether the suite combines classical and post-quantum primitives.
    pub hybrid: bool,
    /// @notice Whether the suite provides post-quantum resistance (NIST category >= 1).
    pub quantum_safe: bool,
    /// @notice NIST Post-Quantum Security Category (`0`, `3`, or `5`; `null` for symmetric AEAD).
    pub nist_category: Option<u8>,
    /// @notice Compact 1-byte wire identifier formatted in hexadecimal (`"0x01"`, etc.).
    pub wire_id: String,
    /// @notice Public key size in bytes (if asymmetric).
    pub public_key_bytes: Option<usize>,
    /// @notice Secret key size in bytes (if asymmetric).
    pub secret_key_bytes: Option<usize>,
}

/// @notice Safely reads a policy file from disk enforcing `MAX_POLICY_FILE_BYTES` before allocating memory.
/// @dev Rejects symlinks/special files exceeding the bound and checks exact read byte limits via `Read::take`.
/// @param path Filesystem path to a `.yaml`, `.yml`, or `.json` policy file.
/// @return `Ok(ValidatedPolicy)` on full Shift-Left compliance, or `Err(String)` describing the failure.
pub fn load_bounded_validated_policy(path: &Path) -> Result<ValidatedPolicy, String> {
    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "policy file '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_POLICY_FILE_BYTES
        ));
    }

    let mut content = String::with_capacity(meta.len() as usize);
    file.take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_string(&mut content)
        .map_err(|e| format!("failed to read '{}' as UTF-8: {e}", path.display()))?;
    if content.len() as u64 > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "policy file '{}' exceeded {} byte read cap",
            path.display(),
            MAX_POLICY_FILE_BYTES
        ));
    }

    let parsed = match path.extension().and_then(|e| e.to_str()) {
        Some("json") => ValidatedPolicy::from_json_str(&content),
        _ => ValidatedPolicy::from_yaml_str(&content),
    };
    parsed.map_err(|e: PolicyError| e.to_string())
}

/// @notice Generates a deterministic `CbomDocument` inventory from a validated cryptographic policy.
/// @param validated Shift-Left validated cryptographic policy.
/// @return Populated `CbomDocument` ready for JSON serialization.
#[must_use]
pub fn build_cbom(validated: &ValidatedPolicy) -> CbomDocument {
    let p = validated.as_policy();
    let mut assets = Vec::new();

    for &suite in &p.kem.allowed_decapsulation_suites {
        assets.push(CbomAsset {
            suite: suite.as_str(),
            primitive: "kem",
            active: suite == p.kem.active_suite,
            allowed_rollover: true,
            hybrid: suite.is_hybrid(),
            quantum_safe: suite.nist_level() >= 1,
            nist_category: Some(suite.nist_level()),
            wire_id: format!("0x{:02x}", suite.wire_id()),
            public_key_bytes: Some(suite.public_key_len()),
            secret_key_bytes: Some(suite.secret_key_len()),
        });
    }

    for &suite in &p.signature.allowed_verification_suites {
        assets.push(CbomAsset {
            suite: suite.as_str(),
            primitive: "signature",
            active: suite == p.signature.active_suite,
            allowed_rollover: true,
            hybrid: suite.is_hybrid(),
            quantum_safe: suite.nist_level() >= 1,
            nist_category: Some(suite.nist_level()),
            wire_id: format!("0x{:02x}", suite.wire_id()),
            public_key_bytes: Some(suite.public_key_len()),
            secret_key_bytes: Some(suite.secret_key_len()),
        });
    }

    for &cipher in &p.aead.allowed_decryption_ciphers {
        assets.push(CbomAsset {
            suite: cipher.as_str(),
            primitive: "aead",
            active: cipher == p.aead.active_cipher,
            allowed_rollover: true,
            hybrid: false,
            quantum_safe: true,
            nist_category: None,
            wire_id: format!("0x{:02x}", cipher.wire_id()),
            public_key_bytes: None,
            secret_key_bytes: Some(crypshift_core::AeadSuite::KEY_LEN),
        });
    }

    CbomDocument {
        bom_format: "CrypShift-CBOM",
        spec_version: "1.0",
        policy_id: p.policy_id.clone(),
        policy_schema_version: p.version.clone(),
        backend: format!("{:?}", p.backend),
        hybrid_enforced: p.require_hybrid,
        minimum_nist_level: p.minimum_nist_level,
        cryptographic_assets: assets,
    }
}

/// @notice Builds an industry-standard CycloneDX 1.6 JSON CBOM value for enterprise compliance platforms.
#[must_use]
pub fn build_cyclonedx_cbom(validated: &ValidatedPolicy) -> serde_json::Value {
    let cbom = build_cbom(validated);
    let components: Vec<serde_json::Value> = cbom
        .cryptographic_assets
        .iter()
        .map(|asset| {
            let primitive_str = match asset.primitive {
                "kem" => "kem",
                "signature" => "signature",
                _ => "ae",
            };
            serde_json::json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("crypshift:{}:{}", asset.primitive, asset.suite),
                "name": asset.suite,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": primitive_str,
                        "nistQuantumSecurityLevel": asset.nist_category,
                        "executionEnvironment": "software-plain-ram",
                        "cryptoFunctions": [if asset.active { "keygen" } else { "verify" }]
                    },
                    "oid": asset.wire_id
                }
            })
        })
        .collect();

    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": cbom.policy_id,
                "version": cbom.policy_schema_version
            }
        },
        "components": components
    })
}

/// @notice Executes an end-to-end cryptographic self-test under the validated policy (`KEM + AEAD + Signature`).
/// @param validated Shift-Left validated policy governing the self-test.
/// @return `Ok(String)` summarizing the active backend and verified suites, or `Err(String)` on failure.
pub fn run_policy_self_test(validated: ValidatedPolicy) -> Result<String, String> {
    let engine = PolicyEngine::new(validated).map_err(|e| e.to_string())?;
    let backend = engine.backend_name().map_err(|e| e.to_string())?;

    let (kem_pk, kem_sk) = engine.generate_kem_keypair().map_err(|e| e.to_string())?;
    let msg = b"crypshift-cli-self-test-payload";
    let env = engine
        .seal_envelope(&kem_pk, b"self-test-aad", msg)
        .map_err(|e| e.to_string())?;
    let opened = engine
        .open_envelope(kem_sk.as_slice(), b"self-test-aad", &env)
        .map_err(|e| e.to_string())?;
    if opened.as_slice() != msg {
        return Err("self-test envelope plaintext mismatch".to_owned());
    }

    let (sig_pk, sig_sk) = engine
        .generate_signing_keypair()
        .map_err(|e| e.to_string())?;
    let sig = engine
        .sign(sig_sk.as_slice(), msg)
        .map_err(|e| e.to_string())?;
    let sig_suite = engine
        .verify(&sig_pk, msg, &sig)
        .map_err(|e| e.to_string())?;

    let active = engine.active_policy().map_err(|e| e.to_string())?;
    Ok(format!(
        "PASS policy='{}' backend='{}' kem='{}' sig='{}' aead='{}'",
        active.policy_id,
        backend,
        active.kem.active_suite.as_str(),
        sig_suite.as_str(),
        active.aead.active_cipher.as_str()
    ))
}

/// @notice Prints CLI usage instructions without exposing sensitive environment details.
fn print_usage() {
    eprintln!(
        "CrypShift CLI (Shift-Left Post-Quantum Crypto-Agility)\n\
         Usage:\n\
         \tcrypshift check-policy <policy.yaml|policy.json>\n\
         \tcrypshift cbom <policy.yaml|policy.json> [--format cyclonedx]\n\
         \tcrypshift scan <file|dir> [--format text|json|cyclonedx|sarif] [--fail-on-findings]\n\
         \tcrypshift estimate [policy.yaml|policy.json]\n\
         \tcrypshift self-test [policy.yaml|policy.json]\n\
         \tcrypshift seal --keyset <path.csks> --in <file> --out <file.csst> [--aad <str>] [--policy <policy.yaml>]\n\
         \tcrypshift open --keyset <path.csks> --in <file.csst> --out <file> [--aad <str>] [--policy <policy.yaml>]\n\
         \tcrypshift sign --keyset <path.cssk> --in <file> --out <file.sig> [--policy <policy.yaml>]\n\
         \tcrypshift verify --trust-bundle <bundle.json> --in <file> --sig <file.sig> [--policy <policy.yaml>]\n\
         \tcrypshift keyset init --kind <kem|sig> --out <path> [--policy <policy.yaml>]\n\
         \tcrypshift keyset rotate --kind <kem|sig> --file <path> [--policy <policy.yaml>]\n\
         \tcrypshift keyset revoke --kind <kem|sig> --file <path> --key-id <16-hex>\n\
         \tcrypshift keyset inspect --kind <kem|sig> --file <path>\n\
         \tcrypshift keyset export-trust-bundle --file <path.cssk>\n\
         \t(keyset, seal, open, and sign commands read 64-hex 256-bit KEK from CRYPSHIFT_KEK_HEX)"
    );
}

fn read_kek_from_env() -> Result<Zeroizing<[u8; 32]>, String> {
    let raw_env = Zeroizing::new(
        std::env::var("CRYPSHIFT_KEK_HEX")
            .map_err(|_| "CRYPSHIFT_KEK_HEX environment variable is not set (expected 64 hex chars)".to_string())?,
    );
    decode_kek_hex(&raw_env)
}

/// @notice Decodes a 64-character hexadecimal string into a zeroizing 32-byte KEK array.
pub fn decode_kek_hex(hex: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "CRYPSHIFT_KEK_HEX must be 64 hex characters (32 bytes), got {} chars",
            trimmed.len()
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let bytes = trimmed.as_bytes();
    for i in 0..32 {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "CRYPSHIFT_KEK_HEX contains non-hexadecimal character".to_string())?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "CRYPSHIFT_KEK_HEX contains non-hexadecimal character".to_string())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn find_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn load_cli_engine(policy_opt: Option<&str>) -> Result<PolicyEngine, String> {
    let validated = match policy_opt {
        Some(p) => load_bounded_validated_policy(Path::new(p))?,
        None => crypshift_policy::CryptoPolicy::default_hybrid_l3()
            .validate()
            .map_err(|e| e.to_string())?,
    };
    PolicyEngine::new(validated).map_err(|e| e.to_string())
}

fn open_regular_input_file(path: &Path) -> Result<(File, u64), String> {
    let sym_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat input '{}': {e}", path.display()))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return Err(format!(
            "input '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    let file =
        File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    Ok((file, sym_meta.len()))
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let (file, len) = open_regular_input_file(path)?;
    if len > max_bytes {
        return Err(format!(
            "file '{}' ({} bytes) exceeds maximum allowed size of {} bytes",
            path.display(),
            len,
            max_bytes
        ));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "file '{}' exceeded {} byte read cap",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

fn prepare_atomic_output_temp(in_path: &Path, out_path: &Path) -> Result<(PathBuf, File), String> {
    if let Ok(sym_out) = fs::symlink_metadata(out_path) {
        if sym_out.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink output '{}'",
                out_path.display()
            ));
        }
        if sym_out.is_dir() {
            return Err(format!(
                "output path '{}' is an existing directory",
                out_path.display()
            ));
        }
        let canon_in = fs::canonicalize(in_path)
            .map_err(|e| format!("failed to canonicalize '{}': {e}", in_path.display()))?;
        let canon_out = fs::canonicalize(out_path)
            .map_err(|e| format!("failed to canonicalize '{}': {e}", out_path.display()))?;
        if canon_in == canon_out {
            return Err("input and output paths must not point to the same file".into());
        }
    } else if in_path == out_path {
        return Err("input and output paths must not be identical".into());
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create parent directory '{}': {e}", parent.display()))?;
        }
    }

    let suffix_kid = KeyId::generate().map_err(|e| e.to_string())?;
    let mut tmp_os = out_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", suffix_kid.to_hex()));
    let tmp_path = PathBuf::from(tmp_os);

    let file = File::create(&tmp_path)
        .map_err(|e| format!("failed to create temporary output '{}': {e}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!("failed to enforce 0600 permissions on '{}': {e}", tmp_path.display())
            })?;
    }
    Ok((tmp_path, file))
}

/// @notice Executes `crypshift seal` streaming file encryption (`CSST`).
pub fn execute_file_seal(args: &[String], kek: &[u8; 32]) -> Result<String, String> {
    let ks_path = find_flag_value(args, "--keyset").ok_or("missing --keyset <path.csks>")?;
    let in_str = find_flag_value(args, "--in").ok_or("missing --in <file>")?;
    let out_str = find_flag_value(args, "--out").ok_or("missing --out <file.csst>")?;
    let aad = find_flag_value(args, "--aad").unwrap_or("").as_bytes();
    let engine = load_cli_engine(find_flag_value(args, "--policy"))?;

    let ks = KemKeySet::load_sealed_auto(ks_path, kek).map_err(|e| e.to_string())?;
    let primary_kid = ks
        .primary_key_id()
        .ok_or_else(|| "keyset has no active primary key".to_string())?;

    let in_path = Path::new(in_str);
    let out_path = Path::new(out_str);
    let (in_file, _) = open_regular_input_file(in_path)?;
    let (tmp_path, tmp_file) = prepare_atomic_output_temp(in_path, out_path)?;

    let seal_res = (|| -> Result<u64, String> {
        let mut reader = BufReader::new(in_file);
        let mut writer = BufWriter::new(tmp_file);
        let total = seal_stream(
            &engine,
            &ks,
            aad,
            DEFAULT_STREAM_CHUNK_SIZE,
            &mut reader,
            &mut writer,
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let inner = writer.into_inner().map_err(|e| e.error().to_string())?;
        inner.sync_all().map_err(|e| e.to_string())?;
        Ok(total)
    })();

    match seal_res {
        Ok(bytes) => {
            if let Err(e) = crypshift_core::atomic_rename_and_sync(&tmp_path, out_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("failed to finalize '{}': {e}", out_path.display()));
            }
            Ok(format!(
                "OK action='seal' key_id='{}' plaintext_bytes={} out='{}'",
                primary_kid.to_hex(),
                bytes,
                out_path.display()
            ))
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// @notice Executes `crypshift open` streaming file decryption (`CSST`), strictly deleting temporary files on auth failure.
pub fn execute_file_open(args: &[String], kek: &[u8; 32]) -> Result<String, String> {
    let ks_path = find_flag_value(args, "--keyset").ok_or("missing --keyset <path.csks>")?;
    let in_str = find_flag_value(args, "--in").ok_or("missing --in <file.csst>")?;
    let out_str = find_flag_value(args, "--out").ok_or("missing --out <file>")?;
    let aad = find_flag_value(args, "--aad").unwrap_or("").as_bytes();
    let engine = load_cli_engine(find_flag_value(args, "--policy"))?;

    let ks = KemKeySet::load_sealed_auto(ks_path, kek).map_err(|e| e.to_string())?;
    let in_path = Path::new(in_str);
    let out_path = Path::new(out_str);
    let (in_file, _) = open_regular_input_file(in_path)?;
    let (tmp_path, tmp_file) = prepare_atomic_output_temp(in_path, out_path)?;

    let open_res = (|| -> Result<u64, String> {
        let mut reader = BufReader::new(in_file);
        let mut writer = BufWriter::new(tmp_file);
        let total =
            open_stream(&engine, &ks, aad, &mut reader, &mut writer).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
        let inner = writer.into_inner().map_err(|e| e.error().to_string())?;
        inner.sync_all().map_err(|e| e.to_string())?;
        Ok(total)
    })();

    match open_res {
        Ok(bytes) => {
            if let Err(e) = crypshift_core::atomic_rename_and_sync(&tmp_path, out_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("failed to finalize '{}': {e}", out_path.display()));
            }
            Ok(format!(
                "OK action='open' plaintext_bytes={} out='{}'",
                bytes,
                out_path.display()
            ))
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// @notice Executes `crypshift sign` creating an atomic Version 2 `KeyId`-tagged detached signature.
pub fn execute_file_sign(args: &[String], kek: &[u8; 32]) -> Result<String, String> {
    let ks_path = find_flag_value(args, "--keyset").ok_or("missing --keyset <path.cssk>")?;
    let in_str = find_flag_value(args, "--in").ok_or("missing --in <file>")?;
    let out_str = find_flag_value(args, "--out").ok_or("missing --out <file.sig>")?;
    let engine = load_cli_engine(find_flag_value(args, "--policy"))?;

    let ks = SigningKeySet::load_sealed_auto(ks_path, kek).map_err(|e| e.to_string())?;
    let primary_kid = ks
        .primary_key_id()
        .ok_or_else(|| "signing keyset has no active primary key".to_string())?;

    let in_path = Path::new(in_str);
    let out_path = Path::new(out_str);
    let msg = Zeroizing::new(read_bounded_regular_file(in_path, MAX_CLI_SIGN_FILE_BYTES)?);
    let sig = engine.sign_with_keyset(&ks, &msg).map_err(|e| e.to_string())?;

    let (tmp_path, mut tmp_file) = prepare_atomic_output_temp(in_path, out_path)?;
    if let Err(e) = tmp_file.write_all(&sig).and_then(|()| tmp_file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write signature '{}': {e}", out_path.display()));
    }
    drop(tmp_file);
    if let Err(e) = crypshift_core::atomic_rename_and_sync(&tmp_path, out_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to finalize signature '{}': {e}", out_path.display()));
    }

    Ok(format!(
        "OK action='sign' key_id='{}' sig_bytes={} out='{}'",
        primary_kid.to_hex(),
        sig.len(),
        out_path.display()
    ))
}

/// @notice Executes `crypshift verify` verifying a detached Version 2 signature against a `PublicTrustBundle`.
pub fn execute_file_verify(args: &[String]) -> Result<String, String> {
    let tb_str =
        find_flag_value(args, "--trust-bundle").ok_or("missing --trust-bundle <bundle.json>")?;
    let in_str = find_flag_value(args, "--in").ok_or("missing --in <file>")?;
    let sig_str = find_flag_value(args, "--sig").ok_or("missing --sig <file.sig>")?;
    let engine = load_cli_engine(find_flag_value(args, "--policy"))?;

    let tb_bytes = read_bounded_regular_file(Path::new(tb_str), MAX_POLICY_FILE_BYTES)?;
    let tb_json = std::str::from_utf8(&tb_bytes)
        .map_err(|e| format!("trust bundle '{}' is not valid UTF-8: {e}", tb_str))?;
    let trust_bundle = PublicTrustBundle::from_json_str(tb_json).map_err(|e| e.to_string())?;

    let msg = Zeroizing::new(read_bounded_regular_file(
        Path::new(in_str),
        MAX_CLI_SIGN_FILE_BYTES,
    )?);
    let sig = read_bounded_regular_file(Path::new(sig_str), MAX_CLI_SIGNATURE_BYTES)?;

    let (suite, key_id) = engine
        .verify_with_trust_bundle(&trust_bundle, &msg, &sig)
        .map_err(|e| e.to_string())?;

    Ok(format!(
        "OK action='verify' suite='{}' key_id='{}' file='{}'",
        suite.as_str(),
        key_id.to_hex(),
        in_str
    ))
}

/// @notice Executes `crypshift keyset` operational subcommands using `kek`.
pub fn execute_keyset_command(args: &[String], kek: &[u8; 32]) -> Result<String, String> {
    if args.is_empty() {
        return Err("missing keyset subcommand (init|rotate|revoke|inspect|export-trust-bundle)".into());
    }
    let sub = args[0].as_str();
    let rest = &args[1..];

    let load_engine = |policy_opt: Option<&str>| -> Result<PolicyEngine, String> {
        let validated = match policy_opt {
            Some(p) => load_bounded_validated_policy(Path::new(p))?,
            None => crypshift_policy::CryptoPolicy::default_hybrid_l3()
                .validate()
                .map_err(|e| e.to_string())?,
        };
        PolicyEngine::new(validated).map_err(|e| e.to_string())
    };

    match sub {
        "init" => {
            let kind = find_flag_value(rest, "--kind").ok_or("missing --kind <kem|sig>")?;
            let out_path = find_flag_value(rest, "--out").ok_or("missing --out <path>")?;
            let engine = load_engine(find_flag_value(rest, "--policy"))?;
            match kind {
                "kem" => {
                    let mut ks = KemKeySet::new();
                    let kid = ks.generate_and_set_primary(&engine).map_err(|e| e.to_string())?;
                    ks.save_sealed_auto(out_path, kek).map_err(|e| e.to_string())?;
                    Ok(format!("OK action='init' kind='kem' primary='{}' path='{out_path}'", kid.to_hex()))
                }
                "sig" => {
                    let mut ks = SigningKeySet::new();
                    let kid = ks.generate_and_set_primary(&engine).map_err(|e| e.to_string())?;
                    ks.save_sealed_auto(out_path, kek).map_err(|e| e.to_string())?;
                    Ok(format!("OK action='init' kind='sig' primary='{}' path='{out_path}'", kid.to_hex()))
                }
                _ => Err(format!("invalid --kind '{kind}' (expected 'kem' or 'sig')")),
            }
        }
        "rotate" => {
            let kind = find_flag_value(rest, "--kind").ok_or("missing --kind <kem|sig>")?;
            let file_path = find_flag_value(rest, "--file").ok_or("missing --file <path>")?;
            let engine = load_engine(find_flag_value(rest, "--policy"))?;
            match kind {
                "kem" => {
                    let mut ks = KemKeySet::load_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    let kid = ks.generate_and_set_primary(&engine).map_err(|e| e.to_string())?;
                    ks.save_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    Ok(format!(
                        "OK action='rotate' kind='kem' new_primary='{}' total_keys={}",
                        kid.to_hex(),
                        ks.len()
                    ))
                }
                "sig" => {
                    let mut ks = SigningKeySet::load_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    let kid = ks.generate_and_set_primary(&engine).map_err(|e| e.to_string())?;
                    ks.save_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    Ok(format!(
                        "OK action='rotate' kind='sig' new_primary='{}' total_keys={}",
                        kid.to_hex(),
                        ks.len()
                    ))
                }
                _ => Err(format!("invalid --kind '{kind}' (expected 'kem' or 'sig')")),
            }
        }
        "revoke" => {
            let kind = find_flag_value(rest, "--kind").ok_or("missing --kind <kem|sig>")?;
            let file_path = find_flag_value(rest, "--file").ok_or("missing --file <path>")?;
            let kid_str = find_flag_value(rest, "--key-id").ok_or("missing --key-id <16-hex>")?;
            let kid = KeyId::from_hex(kid_str).map_err(|e| e.to_string())?;
            match kind {
                "kem" => {
                    let mut ks = KemKeySet::load_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    ks.revoke(kid).map_err(|e| e.to_string())?;
                    ks.save_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    Ok(format!("OK action='revoke' kind='kem' key_id='{kid_str}'"))
                }
                "sig" => {
                    let mut ks = SigningKeySet::load_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    ks.revoke(kid).map_err(|e| e.to_string())?;
                    ks.save_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    Ok(format!("OK action='revoke' kind='sig' key_id='{kid_str}'"))
                }
                _ => Err(format!("invalid --kind '{kind}' (expected 'kem' or 'sig')")),
            }
        }
        "inspect" => {
            let kind = find_flag_value(rest, "--kind").ok_or("missing --kind <kem|sig>")?;
            let file_path = find_flag_value(rest, "--file").ok_or("missing --file <path>")?;
            match kind {
                "kem" => {
                    let ks = KemKeySet::load_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    let keys: Vec<serde_json::Value> = ks
                        .list_keys()
                        .into_iter()
                        .map(|m| {
                            serde_json::json!({
                                "key_id": m.key_id.to_hex(),
                                "suite": m.suite.as_str(),
                                "status": format!("{:?}", m.status).to_ascii_lowercase(),
                            })
                        })
                        .collect();
                    serde_json::to_string_pretty(&serde_json::json!({
                        "kind": "kem",
                        "primary_key_id": ks.primary_key_id().map(|k| k.to_hex()),
                        "total_keys": ks.len(),
                        "keys": keys,
                    }))
                    .map_err(|e| e.to_string())
                }
                "sig" => {
                    let ks = SigningKeySet::load_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
                    let keys: Vec<serde_json::Value> = ks
                        .list_keys()
                        .into_iter()
                        .map(|m| {
                            serde_json::json!({
                                "key_id": m.key_id.to_hex(),
                                "suite": m.suite.as_str(),
                                "status": format!("{:?}", m.status).to_ascii_lowercase(),
                            })
                        })
                        .collect();
                    serde_json::to_string_pretty(&serde_json::json!({
                        "kind": "sig",
                        "primary_key_id": ks.primary_key_id().map(|k| k.to_hex()),
                        "total_keys": ks.len(),
                        "keys": keys,
                    }))
                    .map_err(|e| e.to_string())
                }
                _ => Err(format!("invalid --kind '{kind}' (expected 'kem' or 'sig')")),
            }
        }
        "export-trust-bundle" => {
            let file_path = find_flag_value(rest, "--file").ok_or("missing --file <path.cssk>")?;
            let ks = SigningKeySet::load_sealed_auto(file_path, kek).map_err(|e| e.to_string())?;
            ks.export_public_trust_bundle()
                .to_json_string()
                .map_err(|e| e.to_string())
        }
        _ => Err(format!("unknown keyset subcommand '{sub}'")),
    }
}

/// @notice CLI entrypoint dispatching `check-policy`, `cbom`, and `self-test` subcommands.
/// @return `ExitCode::SUCCESS` (`0`) on compliance/pass, `ExitCode::from(2)` on policy/validation failure.
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "check-policy" => {
            if args.len() != 3 {
                print_usage();
                return ExitCode::from(2);
            }
            match load_bounded_validated_policy(Path::new(&args[2])) {
                Ok(validated) => {
                    let p = validated.as_policy();
                    println!(
                        "OK policy='{}' hybrid={} min_nist={} kem='{}' sig='{}' aead='{}'",
                        p.policy_id,
                        p.require_hybrid,
                        p.minimum_nist_level,
                        p.kem.active_suite.as_str(),
                        p.signature.active_suite.as_str(),
                        p.aead.active_cipher.as_str()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("FAIL {err}");
                    ExitCode::from(2)
                }
            }
        }
        "cbom" => {
            let use_cyclonedx = match args.len() {
                3 => false,
                5 if args[3] == "--format" && args[4] == "cyclonedx" => true,
                _ => {
                    print_usage();
                    return ExitCode::from(2);
                }
            };
            match load_bounded_validated_policy(Path::new(&args[2])) {
                Ok(validated) => {
                    let rendered = if use_cyclonedx {
                        serde_json::to_string_pretty(&build_cyclonedx_cbom(&validated))
                    } else {
                        serde_json::to_string_pretty(&build_cbom(&validated))
                    };
                    match rendered {
                        Ok(json) => {
                            println!("{json}");
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("FAIL serialization error: {e}");
                            ExitCode::from(1)
                        }
                    }
                }
                Err(err) => {
                    eprintln!("FAIL {err}");
                    ExitCode::from(2)
                }
            }
        }
        "self-test" => {
            let validated = if args.len() == 3 {
                match load_bounded_validated_policy(Path::new(&args[2])) {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!("FAIL {err}");
                        return ExitCode::from(2);
                    }
                }
            } else if args.len() == 2 {
                match crypshift_policy::CryptoPolicy::default_hybrid_l3().validate() {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!("FAIL {err}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                print_usage();
                return ExitCode::from(2);
            };

            match run_policy_self_test(validated) {
                Ok(summary) => {
                    println!("{summary}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("FAIL {err}");
                    ExitCode::from(1)
                }
            }
        }
        "scan" => {
            if args.len() < 3 {
                print_usage();
                return ExitCode::from(2);
            }
            let target_path = &args[2];
            let mut format = "text";
            let mut fail_on_findings = false;
            let mut i = 3usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--fail-on-findings" => {
                        fail_on_findings = true;
                        i += 1;
                    }
                    "--format" if i + 1 < args.len() => {
                        let f = args[i + 1].as_str();
                        if matches!(f, "text" | "json" | "cyclonedx" | "sarif") {
                            format = f;
                            i += 2;
                        } else {
                            print_usage();
                            return ExitCode::from(2);
                        }
                    }
                    _ => {
                        print_usage();
                        return ExitCode::from(2);
                    }
                }
            }
            match scanner::scan_path(Path::new(target_path)) {
                Ok(report) => {
                    let exit_code = if fail_on_findings && report.total_findings > 0 {
                        ExitCode::from(3)
                    } else {
                        ExitCode::SUCCESS
                    };
                    let rendered = match format {
                        "cyclonedx" => {
                            Some(serde_json::to_string_pretty(&scanner::build_scan_cyclonedx_cbom(
                                &report,
                            )))
                        }
                        "sarif" => Some(serde_json::to_string_pretty(
                            &scanner::build_scan_sarif_report(&report),
                        )),
                        "json" => Some(serde_json::to_string_pretty(&report)),
                        _ => None,
                    };
                    match rendered {
                        Some(Ok(json)) => {
                            println!("{json}");
                            exit_code
                        }
                        Some(Err(e)) => {
                            eprintln!("FAIL serialization error: {e}");
                            ExitCode::from(1)
                        }
                        None => {
                            println!(
                                "SCAN target='{}' files_scanned={} findings={}",
                                report.target, report.files_scanned, report.total_findings
                            );
                            for f in &report.findings {
                                println!(
                                    "[{}] {} ({}) {}:{} matched='{}' -> {}",
                                    f.severity,
                                    f.algorithm,
                                    f.quantum_risk,
                                    f.file,
                                    f.line,
                                    f.matched_pattern,
                                    f.recommendation
                                );
                            }
                            exit_code
                        }
                    }
                }
                Err(err) => {
                    eprintln!("FAIL {err}");
                    ExitCode::from(2)
                }
            }
        }
        "estimate" => {
            let validated = if args.len() == 3 {
                match load_bounded_validated_policy(Path::new(&args[2])) {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!("FAIL {err}");
                        return ExitCode::from(2);
                    }
                }
            } else if args.len() == 2 {
                match crypshift_policy::CryptoPolicy::default_hybrid_l3().validate() {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!("FAIL {err}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                print_usage();
                return ExitCode::from(2);
            };
            let p = validated.as_policy();
            let kem = p.kem.active_suite;
            let sig = p.signature.active_suite;
            let env_v2_overhead =
                crypshift_policy::EnvelopeHeaderV2::LEN + kem.ciphertext_len() + crypshift_core::AeadSuite::TAG_LEN;
            let sig_v2_bytes = crypshift_policy::SignatureHeaderV2::LEN + sig.signature_len();
            // Approximate base64url JWT size with ~200B JSON claims payload.
            let est_jwt_bytes = 96 + 268 + ((sig.signature_len() * 4).div_ceil(3));
            println!(
                "ESTIMATE policy='{}' kem='{}' sig='{}' aead='{}'",
                p.policy_id,
                kem.as_str(),
                sig.as_str(),
                p.aead.active_cipher.as_str()
            );
            println!(
                "  KEM public key:      {} B ({:.1}x vs classical X25519 32 B)",
                kem.public_key_len(),
                (kem.public_key_len() as f64) / 32.0
            );
            println!(
                "  Envelope v2 overhead: {} B (header 25 B + KEM ct {} B + AEAD tag 16 B)",
                env_v2_overhead,
                kem.ciphertext_len()
            );
            println!(
                "  Signature v2 size:   {} B ({:.1}x vs classical Ed25519 64 B)",
                sig_v2_bytes,
                (sig_v2_bytes as f64) / 64.0
            );
            println!(
                "  Est. CS-PQC+JWT:     ~{} B (with 200 B claims)",
                est_jwt_bytes
            );
            if env_v2_overhead > 255 || sig_v2_bytes > 255 {
                println!("  WARN [DB]: Exceeds VARCHAR(255); use BYTEA / VARBINARY / TEXT columns.");
            }
            if est_jwt_bytes > 4096 {
                println!("  WARN [COOKIE]: Exceeds 4 KiB browser cookie limit; pass token via Authorization header.");
            }
            if est_jwt_bytes > 8192 {
                println!("  WARN [PROXY]: Exceeds default 8 KiB NGINX/proxy header buffer; increase large_client_header_buffers.");
            }
            ExitCode::SUCCESS
        }
        "seal" => {
            let kek = match read_kek_from_env() {
                Ok(k) => k,
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    return ExitCode::from(2);
                }
            };
            match execute_file_seal(&args[2..], &kek) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    ExitCode::from(1)
                }
            }
        }
        "open" => {
            let kek = match read_kek_from_env() {
                Ok(k) => k,
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    return ExitCode::from(2);
                }
            };
            match execute_file_open(&args[2..], &kek) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    ExitCode::from(1)
                }
            }
        }
        "sign" => {
            let kek = match read_kek_from_env() {
                Ok(k) => k,
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    return ExitCode::from(2);
                }
            };
            match execute_file_sign(&args[2..], &kek) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    ExitCode::from(1)
                }
            }
        }
        "verify" => match execute_file_verify(&args[2..]) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("FAIL {msg}");
                ExitCode::from(1)
            }
        },
        "keyset" => {
            if args.len() < 3 {
                print_usage();
                return ExitCode::from(2);
            }
            let kek = match read_kek_from_env() {
                Ok(k) => k,
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    return ExitCode::from(2);
                }
            };
            match execute_keyset_command(&args[2..], &kek) {
                Ok(output) => {
                    println!("{output}");
                    ExitCode::SUCCESS
                }
                Err(msg) => {
                    eprintln!("FAIL {msg}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_policy::CryptoPolicy;

    /// @notice Verifies `build_cbom` emits accurate quantum-safe, hybrid, and wire ID fields.
    #[test]
    fn cli_cbom_generation_captures_all_policy_assets() {
        let validated = CryptoPolicy::default_hybrid_l3().validate().expect("valid");
        let cbom = build_cbom(&validated);
        assert_eq!(cbom.bom_format, "CrypShift-CBOM");
        assert!(cbom.hybrid_enforced);
        assert_eq!(cbom.minimum_nist_level, 3);
        assert_eq!(cbom.cryptographic_assets.len(), 6);
        assert!(cbom.cryptographic_assets.iter().all(|a| a.quantum_safe));
    }

    /// @notice Verifies `run_policy_self_test` executes cleanly under default policy.
    #[test]
    fn cli_self_test_passes_default_hybrid() {
        let validated = CryptoPolicy::default_hybrid_l3().validate().expect("valid");
        let report = run_policy_self_test(validated).expect("self test");
        assert!(report.starts_with("PASS policy='default-hybrid-nist-l3'"));
    }

    /// @notice Verifies `load_bounded_validated_policy` rejects oversized files (> 1 MiB) before OOM.
    #[test]
    fn cli_rejects_oversized_policy_file_dos() {
        let mut path = std::env::temp_dir();
        path.push("crypshift_oversized_test.yaml");
        let oversized = vec![b'a'; (MAX_POLICY_FILE_BYTES as usize) + 64];
        std::fs::write(&path, oversized).expect("write temp");
        let res = load_bounded_validated_policy(&path);
        let _ = std::fs::remove_file(&path);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("exceeds maximum allowed size"));
    }

    /// @notice Verifies `crypshift scan` detects RSA, ECDSA P-256, MD5, and classical-x25519
    ///         and exports a valid CycloneDX 1.6 CBOM with file/line evidence.
    #[test]
    fn cli_scanner_detects_legacy_crypto_and_emits_cyclonedx() {
        let mut dir = std::env::temp_dir();
        dir.push("crypshift_scan_unit_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sample = dir.join("legacy_service.py");
        std::fs::write(
            &sample,
            "import hashlib\n\
             h = hashlib.md5(b'x')\n\
             alg = \"RS256\"\n\
             curve = 'secp256r1'\n\
             suite = 'classical-x25519'\n",
        )
        .expect("write sample");

        let report = scanner::scan_path(&dir).expect("scan");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.total_findings, 4);
        assert_eq!(report.summary_by_algorithm.get("RSA"), Some(&1));
        assert_eq!(report.summary_by_algorithm.get("ECDSA-NIST"), Some(&1));
        assert_eq!(
            report.summary_by_algorithm.get("WEAK-HASH-OR-CIPHER"),
            Some(&1)
        );
        assert_eq!(
            report.summary_by_algorithm.get("CLASSICAL-CURVE25519"),
            Some(&1)
        );

        let cdx = scanner::build_scan_cyclonedx_cbom(&report);
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["specVersion"], "1.6");
        assert_eq!(cdx["components"].as_array().expect("components").len(), 4);

        let sarif = scanner::build_scan_sarif_report(&report);
        assert_eq!(sarif["version"], "2.1.0");
        let run0 = &sarif["runs"][0];
        assert_eq!(run0["tool"]["driver"]["rules"].as_array().unwrap().len(), 4);
        let results = run0["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        for r in results {
            let uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap();
            assert!(!uri.starts_with('/'), "SARIF URI must be relative: {uri}");
            assert!(!uri.contains(".."), "SARIF URI must not traverse: {uri}");
        }
    }

    /// @notice Verifies `seal`, `open`, `sign`, and `verify` CLI workflows, ensuring tampered ciphertext
    ///         never leaves unauthenticated plaintext or `.tmp` residue on disk and rejecting in-place aliasing.
    #[test]
    fn cli_file_seal_open_sign_verify_and_unauthenticated_plaintext_cleanup() {
        let kek = decode_kek_hex("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
            .expect("kek");
        let dir = std::env::temp_dir().join("crypshift_cli_file_crypto_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let csks = dir.join("backup.csks").to_str().unwrap().to_owned();
        let cssk = dir.join("release.cssk").to_str().unwrap().to_owned();
        let tb_path = dir.join("trust.json");
        let plain_in = dir.join("dump.sql");
        let sealed_out = dir.join("dump.sql.csst");
        let plain_out = dir.join("dump.restored.sql");
        let tampered_out = dir.join("dump.tampered.sql");
        let sig_out = dir.join("dump.sql.sig");

        let to_args = |s: &[&str]| -> Vec<String> { s.iter().map(|x| (*x).to_owned()).collect() };

        execute_keyset_command(&to_args(&["init", "--kind", "kem", "--out", &csks]), &kek).unwrap();
        execute_keyset_command(&to_args(&["init", "--kind", "sig", "--out", &cssk]), &kek).unwrap();
        let tb_json =
            execute_keyset_command(&to_args(&["export-trust-bundle", "--file", &cssk]), &kek)
                .unwrap();
        std::fs::write(&tb_path, &tb_json).unwrap();

        // Multi-chunk 150 KiB database backup payload.
        let payload: Vec<u8> = (0..(150 * 1024u32)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&plain_in, &payload).unwrap();

        // Reject in-place overwrite (--in == --out).
        assert!(
            execute_file_seal(
                &to_args(&[
                    "--keyset",
                    &csks,
                    "--in",
                    plain_in.to_str().unwrap(),
                    "--out",
                    plain_in.to_str().unwrap(),
                ]),
                &kek,
            )
            .is_err()
        );

        // Seal & open with AAD binding.
        execute_file_seal(
            &to_args(&[
                "--keyset",
                &csks,
                "--in",
                plain_in.to_str().unwrap(),
                "--out",
                sealed_out.to_str().unwrap(),
                "--aad",
                "backup:2026-12-25",
            ]),
            &kek,
        )
        .unwrap();

        execute_file_open(
            &to_args(&[
                "--keyset",
                &csks,
                "--in",
                sealed_out.to_str().unwrap(),
                "--out",
                plain_out.to_str().unwrap(),
                "--aad",
                "backup:2026-12-25",
            ]),
            &kek,
        )
        .unwrap();
        assert_eq!(std::fs::read(&plain_out).unwrap(), payload);

        // Wrong AAD and corrupted final byte MUST fail AND leave zero output / temp files behind!
        assert!(
            execute_file_open(
                &to_args(&[
                    "--keyset",
                    &csks,
                    "--in",
                    sealed_out.to_str().unwrap(),
                    "--out",
                    tampered_out.to_str().unwrap(),
                    "--aad",
                    "wrong-aad",
                ]),
                &kek,
            )
            .is_err()
        );
        assert!(!tampered_out.exists(), "unauthenticated output file must never exist");

        let mut corrupted_bytes = std::fs::read(&sealed_out).unwrap();
        let last_idx = corrupted_bytes.len() - 1;
        corrupted_bytes[last_idx] ^= 0xFF;
        let corrupted_csst = dir.join("corrupted.csst");
        std::fs::write(&corrupted_csst, &corrupted_bytes).unwrap();
        assert!(
            execute_file_open(
                &to_args(&[
                    "--keyset",
                    &csks,
                    "--in",
                    corrupted_csst.to_str().unwrap(),
                    "--out",
                    tampered_out.to_str().unwrap(),
                    "--aad",
                    "backup:2026-12-25",
                ]),
                &kek,
            )
            .is_err()
        );
        assert!(!tampered_out.exists());
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains(".tmp."), "leaked temporary file: {name}");
        }

        // Detached v2 sign + verify + revocation check.
        execute_file_sign(
            &to_args(&[
                "--keyset",
                &cssk,
                "--in",
                plain_in.to_str().unwrap(),
                "--out",
                sig_out.to_str().unwrap(),
            ]),
            &kek,
        )
        .unwrap();

        let ver_ok = execute_file_verify(&to_args(&[
            "--trust-bundle",
            tb_path.to_str().unwrap(),
            "--in",
            plain_in.to_str().unwrap(),
            "--sig",
            sig_out.to_str().unwrap(),
        ]))
        .unwrap();
        assert!(ver_ok.contains("action='verify'"));

        // Revoke signing key, re-export trust bundle, and verify signature is now rejected!
        let tb_val: serde_json::Value = serde_json::from_str(&tb_json).unwrap();
        let kid_hex = tb_val["keys"][0]["key_id"].as_str().unwrap();
        execute_keyset_command(
            &to_args(&["revoke", "--kind", "sig", "--file", &cssk, "--key-id", kid_hex]),
            &kek,
        )
        .unwrap();
        let revoked_tb =
            execute_keyset_command(&to_args(&["export-trust-bundle", "--file", &cssk]), &kek)
                .unwrap();
        std::fs::write(&tb_path, &revoked_tb).unwrap();
        assert!(
            execute_file_verify(&to_args(&[
                "--trust-bundle",
                tb_path.to_str().unwrap(),
                "--in",
                plain_in.to_str().unwrap(),
                "--sig",
                sig_out.to_str().unwrap(),
            ]))
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// @notice Verifies `crypshift keyset` lifecycle (`init` -> `rotate` -> `inspect` -> `export-trust-bundle` -> `revoke`)
    ///         for both `.csks` (`KemKeySet`) and `.cssk` (`SigningKeySet`).
    #[test]
    fn cli_keyset_lifecycle_init_rotate_inspect_trust_bundle_and_revoke() {
        let kek = decode_kek_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("valid 64-hex kek");
        let dir = std::env::temp_dir().join("crypshift_cli_keyset_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let csks = dir.join("prod.csks").to_str().unwrap().to_owned();
        let cssk = dir.join("prod.cssk").to_str().unwrap().to_owned();

        let to_args = |s: &[&str]| -> Vec<String> { s.iter().map(|x| (*x).to_owned()).collect() };

        // 1. KEM KeySet init + rotate + inspect
        let out_init = execute_keyset_command(&to_args(&["init", "--kind", "kem", "--out", &csks]), &kek).unwrap();
        assert!(out_init.contains("action='init' kind='kem'"));
        let out_rot = execute_keyset_command(
            &to_args(&["rotate", "--kind", "kem", "--file", &csks, "--policy", "../../policies/cnsa-2.0-pure-pqc-l5.yaml"]),
            &kek,
        )
        .or_else(|_| {
            execute_keyset_command(
                &to_args(&["rotate", "--kind", "kem", "--file", &csks, "--policy", "policies/cnsa-2.0-pure-pqc-l5.yaml"]),
                &kek,
            )
        })
        .unwrap();
        assert!(out_rot.contains("total_keys=2"));
        let inspected: serde_json::Value = serde_json::from_str(
            &execute_keyset_command(&to_args(&["inspect", "--kind", "kem", "--file", &csks]), &kek).unwrap(),
        )
        .unwrap();
        assert_eq!(inspected["total_keys"], 2);

        // 2. SigningKeySet init + export-trust-bundle + revoke
        execute_keyset_command(&to_args(&["init", "--kind", "sig", "--out", &cssk]), &kek).unwrap();
        let tb_json =
            execute_keyset_command(&to_args(&["export-trust-bundle", "--file", &cssk]), &kek).unwrap();
        let tb: serde_json::Value = serde_json::from_str(&tb_json).unwrap();
        let first_kid = tb["keys"][0]["key_id"].as_str().unwrap().to_owned();
        execute_keyset_command(
            &to_args(&["revoke", "--kind", "sig", "--file", &cssk, "--key-id", &first_kid]),
            &kek,
        )
        .unwrap();
        let tb_after: serde_json::Value = serde_json::from_str(
            &execute_keyset_command(&to_args(&["export-trust-bundle", "--file", &cssk]), &kek).unwrap(),
        )
        .unwrap();
        assert_eq!(tb_after["keys"][0]["status"], "revoked");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

