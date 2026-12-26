//! @title CrypShift CLI End-to-End Binary Integration Suite
//! @author CrypShift Contributors
//! @notice Spawns the compiled `crypshift` binary across valid, policy-violating, malformed,
//!         and edge-case filesystem inputs to verify exit codes, stdout/stderr, and CBOM output.

use std::path::PathBuf;
use std::process::Command;

/// @notice Resolves the compiled `crypshift` binary path provided by Cargo for integration tests.
fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_crypshift")
}

/// @notice Resolves a path relative to the workspace root.
fn workspace_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(rel)
}

/// @notice Verifies `crypshift check-policy` exits with `0` on all three reference policies.
#[test]
fn e2e_check_policy_accepts_all_reference_policies() {
    for rel in [
        "policies/default-hybrid-l3.yaml",
        "policies/high-security-l5.yaml",
        "policies/rollover-l3-to-l5.json",
    ] {
        let out = Command::new(cli_bin())
            .arg("check-policy")
            .arg(workspace_path(rel))
            .output()
            .expect("spawn crypshift check-policy");

        assert!(
            out.status.success(),
            "expected exit 0 for {rel}, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.starts_with("OK policy="));
    }
}

/// @notice Verifies `crypshift check-policy` fails with exit code `2` on Shift-Left violations,
///         malformed syntax, missing files, and directory paths.
#[test]
fn e2e_check_policy_rejects_violations_malformed_and_invalid_paths() {
    // 1. Classical-only policy when require_hybrid = true
    let bad_hybrid_path = std::env::temp_dir().join("crypshift_e2e_bad_hybrid.yaml");
    std::fs::write(
        &bad_hybrid_path,
        "version: \"1.0\"\npolicy_id: \"bad-hybrid\"\nrequire_hybrid: true\n\
         kem:\n  active_suite: \"classical-x25519\"\n  allowed_decapsulation_suites: [\"classical-x25519\"]\n\
         signature:\n  active_suite: \"ed25519-mldsa65\"\n  allowed_verification_suites: [\"ed25519-mldsa65\"]\n\
         aead:\n  active_cipher: \"aes-256-gcm\"\n",
    )
    .expect("write bad hybrid");

    let out = Command::new(cli_bin())
        .arg("check-policy")
        .arg(&bad_hybrid_path)
        .output()
        .expect("run check-policy");
    let _ = std::fs::remove_file(&bad_hybrid_path);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Shift-Left policy violation"));

    // 2. Directory passed instead of regular file
    let out_dir = Command::new(cli_bin())
        .arg("check-policy")
        .arg(workspace_path("policies"))
        .output()
        .expect("run check-policy on dir");
    assert_eq!(out_dir.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_dir.stderr).contains("not a regular file"));

    // 3. Non-existent file
    let out_missing = Command::new(cli_bin())
        .arg("check-policy")
        .arg("/tmp/definitely_missing_crypshift_policy_xyz.yaml")
        .output()
        .expect("run check-policy missing");
    assert_eq!(out_missing.status.code(), Some(2));
}

/// @notice Verifies `crypshift cbom` emits valid JSON containing all expected cryptographic asset fields.
#[test]
fn e2e_cbom_emits_valid_json_inventory() {
    let out = Command::new(cli_bin())
        .arg("cbom")
        .arg(workspace_path("policies/rollover-l3-to-l5.json"))
        .output()
        .expect("run crypshift cbom");
    assert!(out.status.success());

    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON");
    assert_eq!(doc["bomFormat"], "CrypShift-CBOM");
    assert_eq!(doc["policyId"], "rollover-l3-to-l5-transition");
    assert_eq!(doc["hybridEnforced"], true);
    assert_eq!(doc["minimumNistLevel"], 3);

    let assets = doc["cryptographicAssets"]
        .as_array()
        .expect("cryptographicAssets array");
    assert_eq!(assets.len(), 6);
    assert!(assets.iter().any(|a| a["suite"] == "x25519-mlkem1024" && a["active"] == true));
    assert!(assets.iter().any(|a| a["suite"] == "x25519-mlkem768" && a["active"] == false));

    // Verify CycloneDX 1.6 CBOM export
    let cdx_out = Command::new(cli_bin())
        .args(["cbom"])
        .arg(workspace_path("policies/default-hybrid-l3.yaml"))
        .args(["--format", "cyclonedx"])
        .output()
        .expect("run crypshift cbom cyclonedx");
    assert!(cdx_out.status.success());
    let cdx: serde_json::Value =
        serde_json::from_slice(&cdx_out.stdout).expect("cyclonedx must be valid JSON");
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert_eq!(cdx["specVersion"], "1.6");
    let components = cdx["components"].as_array().expect("components array");
    assert_eq!(components.len(), 6);
    assert_eq!(components[0]["type"], "cryptographic-asset");
}

/// @notice Verifies `crypshift self-test` passes both with default policy and explicit NIST L5 policy,
///         and invalid CLI arguments exit cleanly with code `2`.
#[test]
fn e2e_self_test_and_invalid_cli_args() {
    let out_default = Command::new(cli_bin())
        .arg("self-test")
        .output()
        .expect("run self-test default");
    assert!(out_default.status.success());
    assert!(String::from_utf8_lossy(&out_default.stdout).starts_with("PASS policy="));

    let out_l5 = Command::new(cli_bin())
        .arg("self-test")
        .arg(workspace_path("policies/high-security-l5.yaml"))
        .output()
        .expect("run self-test l5");
    assert!(out_l5.status.success());
    assert!(String::from_utf8_lossy(&out_l5.stdout).contains("kem='x25519-mlkem1024'"));

    let out_unknown = Command::new(cli_bin())
        .arg("unknown-subcommand")
        .output()
        .expect("run unknown subcommand");
    assert_eq!(out_unknown.status.code(), Some(2));

    let out_no_args = Command::new(cli_bin())
        .output()
        .expect("run no args");
    assert_eq!(out_no_args.status.code(), Some(2));
}

