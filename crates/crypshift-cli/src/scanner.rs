//! @title CrypShift Shift-Left Repository Cryptographic Scanner
//! @author CrypShift Contributors
//! @notice Recursively scans source repositories, config files, and PEM artifacts to discover quantum-vulnerable
//!         (RSA, ECDSA P-256/P-384, classical-only) and classically broken (MD5, SHA-1, 3DES, RC4) primitives,
//!         emitting actionable migration reports or CycloneDX 1.6 CBOM inventories.
//! @custom:security Enforces `#![forbid(unsafe_code)]`, bounded per-file reads (`MAX_SCAN_FILE_BYTES = 2 MiB`),
//!                  and skips binary files and build directories to prevent resource exhaustion.

#![forbid(unsafe_code)]

use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// @notice Maximum file size (`2 MiB`) read per file during repository scanning.
pub const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// @notice Maximum directory recursion depth (`64`) to prevent deeply nested directory DoS.
pub const MAX_SCAN_DEPTH: usize = 64;
/// @notice Maximum number of regular files inspected per scan (`100_000`) to bound CI runtime.
pub const MAX_SCAN_FILES: usize = 100_000;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "vendor",
];

struct ScanRule {
    rule_id: &'static str,
    algorithm: &'static str,
    primitive: &'static str,
    severity: &'static str,
    quantum_risk: &'static str,
    recommendation: &'static str,
    patterns: &'static [&'static str],
}

const SCAN_RULES: &[ScanRule] = &[
    ScanRule {
        rule_id: "CS-PQC-001",
        algorithm: "RSA",
        primitive: "pke",
        severity: "HIGH",
        quantum_risk: "shor-vulnerable",
        recommendation: "Migrate to x25519-mlkem768 (KEM) / ed25519-mldsa65 (Signature) using allow_legacy_transition_verify during rollover",
        patterns: &[
            "BEGIN RSA PRIVATE KEY",
            "BEGIN RSA PUBLIC KEY",
            "RSA_PKCS1",
            "RSA_PSS",
            "RsaPrivateKey",
            "RsaPublicKey",
            "openssl genrsa",
            "\"RS256\"",
            "\"RS384\"",
            "\"RS512\"",
        ],
    },
    ScanRule {
        rule_id: "CS-PQC-002",
        algorithm: "ECDSA-NIST",
        primitive: "signature",
        severity: "HIGH",
        quantum_risk: "shor-vulnerable",
        recommendation: "Migrate to ed25519-mldsa65 with allow_legacy_transition_verify enabled during rollover",
        patterns: &[
            "BEGIN EC PRIVATE KEY",
            "ECDSA_P256",
            "ECDSA_P384",
            "secp256r1",
            "prime256v1",
            "secp384r1",
            "\"ES256\"",
            "\"ES384\"",
        ],
    },
    ScanRule {
        rule_id: "CS-PQC-003",
        algorithm: "WEAK-HASH-OR-CIPHER",
        primitive: "hash",
        severity: "CRITICAL",
        quantum_risk: "classically-broken",
        recommendation: "Replace immediately with SHA3-256 / HKDF-SHA384 / AES-256-GCM or ChaCha20-Poly1305",
        patterns: &[
            "md5::",
            "hashlib.md5",
            "crypto.createHash('md5')",
            "crypto.createHash(\"md5\")",
            "sha1::",
            "hashlib.sha1",
            "crypto.createHash('sha1')",
            "crypto.createHash(\"sha1\")",
            "DES-EDE3",
            "RC4-SHA",
        ],
    },
    ScanRule {
        rule_id: "CS-PQC-004",
        algorithm: "CLASSICAL-CURVE25519",
        primitive: "kem",
        severity: "MEDIUM",
        quantum_risk: "shor-vulnerable-classical-only",
        recommendation: "Upgrade from classical-only suite to hybrid x25519-mlkem768 / ed25519-mldsa65",
        patterns: &["classical-x25519", "classical-ed25519"],
    },
];

/// @title ScanFinding
/// @notice Individual cryptographic risk finding discovered in a scanned file.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFinding {
    /// @notice Stable rule identifier (`"CS-PQC-001"` .. `"CS-PQC-004"`).
    pub rule_id: &'static str,
    /// @notice Relative or normalized file path where the finding was detected.
    pub file: String,
    /// @notice 1-based line number of the matching pattern.
    pub line: usize,
    /// @notice Detected algorithm family (e.g. `"RSA"`, `"ECDSA-NIST"`, `"WEAK-HASH-OR-CIPHER"`).
    pub algorithm: &'static str,
    /// @notice Cryptographic primitive category (`"pke"`, `"signature"`, `"hash"`, `"kem"`).
    pub primitive: &'static str,
    /// @notice Severity classification (`"CRITICAL"`, `"HIGH"`, `"MEDIUM"`).
    pub severity: &'static str,
    /// @notice Quantum/classical threat classification.
    pub quantum_risk: &'static str,
    /// @notice Matched pattern token.
    pub matched_pattern: &'static str,
    /// @notice Concrete CrypShift migration guidance.
    pub recommendation: &'static str,
}

/// @title ScanReport
/// @notice Aggregated repository scan report produced by `scan_path`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    /// @notice Root filesystem path scanned.
    pub target: String,
    /// @notice Total number of regular text files inspected.
    pub files_scanned: usize,
    /// @notice Total number of findings discovered.
    pub total_findings: usize,
    /// @notice Count of findings grouped by algorithm family.
    pub summary_by_algorithm: BTreeMap<String, usize>,
    /// @notice Ordered list of individual findings.
    pub findings: Vec<ScanFinding>,
}

/// @notice Recursively scans a file or directory for quantum-vulnerable and weak cryptographic primitives.
/// @param root Filesystem path to scan.
/// @return `Ok(ScanReport)` on completion, or `Err(String)` if `root` cannot be accessed.
pub fn scan_path(root: &Path) -> Result<ScanReport, String> {
    if !root.exists() {
        return Err(format!("scan target '{}' does not exist", root.display()));
    }
    let mut files_scanned = 0usize;
    let mut findings = Vec::new();
    walk_path(root, 0, &mut files_scanned, &mut findings)?;

    let mut summary_by_algorithm = BTreeMap::new();
    for f in &findings {
        *summary_by_algorithm
            .entry(f.algorithm.to_owned())
            .or_insert(0) += 1;
    }

    Ok(ScanReport {
        target: root.display().to_string(),
        files_scanned,
        total_findings: findings.len(),
        summary_by_algorithm,
        findings,
    })
}

fn walk_path(
    path: &Path,
    depth: usize,
    files_scanned: &mut usize,
    findings: &mut Vec<ScanFinding>,
) -> Result<(), String> {
    if depth > MAX_SCAN_DEPTH || *files_scanned >= MAX_SCAN_FILES {
        return Ok(());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if IGNORED_DIRS.contains(&name) {
                return Ok(());
            }
        }
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|e| format!("failed to read dir '{}': {e}", path.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();
        for entry in entries {
            if *files_scanned >= MAX_SCAN_FILES {
                break;
            }
            walk_path(&entry, depth + 1, files_scanned, findings)?;
        }
        return Ok(());
    }
    if !meta.is_file() || meta.len() > MAX_SCAN_FILE_BYTES {
        return Ok(());
    }

    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(()),
    };
    let mut raw = Vec::new();
    if file
        .take(MAX_SCAN_FILE_BYTES)
        .read_to_end(&mut raw)
        .is_err()
    {
        return Ok(());
    }
    // Skip binary files containing null bytes.
    if raw.contains(&0) {
        return Ok(());
    }
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    *files_scanned += 1;
    let file_label = path.display().to_string();
    for (idx, line) in text.lines().enumerate() {
        for rule in SCAN_RULES {
            for &pat in rule.patterns {
                if line.contains(pat) {
                    findings.push(ScanFinding {
                        rule_id: rule.rule_id,
                        file: file_label.clone(),
                        line: idx + 1,
                        algorithm: rule.algorithm,
                        primitive: rule.primitive,
                        severity: rule.severity,
                        quantum_risk: rule.quantum_risk,
                        matched_pattern: pat,
                        recommendation: rule.recommendation,
                    });
                    break;
                }
            }
        }
    }
    Ok(())
}

/// @notice Converts a repository `ScanReport` into a CycloneDX 1.6 CBOM JSON document with file/line evidence.
/// @param report Completed repository `ScanReport`.
/// @return CycloneDX 1.6 JSON value suitable for compliance and CISO dashboards.
#[must_use]
pub fn build_scan_cyclonedx_cbom(report: &ScanReport) -> serde_json::Value {
    let components: Vec<serde_json::Value> = report
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            serde_json::json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("crypshift:scan:{}:{}", f.algorithm.to_lowercase(), i + 1),
                "name": f.algorithm,
                "description": format!("{} ({}:{}) - {}", f.matched_pattern, f.file, f.line, f.recommendation),
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": f.primitive,
                        "nistQuantumSecurityLevel": 0
                    }
                },
                "evidence": {
                    "occurrences": [{
                        "location": format!("{}:{}", f.file, f.line)
                    }]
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
                "name": report.target
            }
        },
        "components": components
    })
}

fn normalize_sarif_uri(file_path: &str, target_root: &str) -> String {
    let norm_file = file_path.replace('\\', "/");
    let norm_root = target_root.replace('\\', "/");
    let stripped = if norm_root != "." && norm_root != "./" && norm_file.starts_with(&norm_root) {
        let rest = &norm_file[norm_root.len()..];
        if rest.is_empty() {
            Path::new(&norm_file)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("target")
                .to_owned()
        } else {
            rest.trim_start_matches('/').to_owned()
        }
    } else {
        norm_file
    };
    let clean = stripped
        .trim_start_matches("./")
        .trim_start_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect::<Vec<_>>()
        .join("/");
    if clean.is_empty() {
        "scanned-file".to_owned()
    } else {
        clean
    }
}

fn sarif_level(severity: &str) -> &'static str {
    match severity {
        "CRITICAL" | "HIGH" => "error",
        "MEDIUM" => "warning",
        _ => "note",
    }
}

/// @notice Converts a repository `ScanReport` into a SARIF 2.1.0 JSON document compatible with GitHub Code Scanning.
/// @param report Completed repository `ScanReport`.
/// @return SARIF 2.1.0 JSON value ready for `github/codeql-action/upload-sarif`.
#[must_use]
pub fn build_scan_sarif_report(report: &ScanReport) -> serde_json::Value {
    let rules: Vec<serde_json::Value> = SCAN_RULES
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.rule_id,
                "name": format!("QuantumRisk{}", r.algorithm.replace('-', "")),
                "shortDescription": {
                    "text": format!("{} ({}) primitive detected", r.algorithm, r.quantum_risk)
                },
                "help": {
                    "text": r.recommendation
                },
                "defaultConfiguration": {
                    "level": sarif_level(r.severity)
                },
                "properties": {
                    "tags": ["security", "cryptography", "post-quantum", r.quantum_risk],
                    "precision": "high"
                }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            let uri = normalize_sarif_uri(&f.file, &report.target);
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": sarif_level(f.severity),
                "message": {
                    "text": format!(
                        "Detected {} ({}) via token '{}'. Recommendation: {}",
                        f.algorithm, f.quantum_risk, f.matched_pattern, f.recommendation
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri,
                            "uriBaseId": "%SRCROOT%"
                        },
                        "region": {
                            "startLine": f.line.max(1)
                        }
                    }
                }]
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CrypShift PQC Scanner",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/QuantumNode-Labs/CrypShift",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

