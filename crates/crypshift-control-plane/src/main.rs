//! @title CrypShift Control Plane Executable
//! @author CrypShift Contributors
//! @notice Launches the CrypShift Control Plane HTTP/1.1 service with rotatable `SigningKeySet` root custody,
//!         optional `0600` encrypted `"CSSK"` root key persistence, atomic disk sequence state persistence,
//!         and constant-time RBAC Bearer authentication configured via environment variables.
//! @dev Environment variables:
//!      - `CRYPSHIFT_CP_BIND`: TCP bind address (default `127.0.0.1:8080`, or CLI arg 1)
//!      - `CRYPSHIFT_CP_STATE_PATH`: Path to persisted JSON sequence/fleet state (`0600`)
//!      - `CRYPSHIFT_CP_ROOT_CSSK_PATH`: Path to encrypted `"CSSK"` root `SigningKeySet` (`0600`)
//!      - `CRYPSHIFT_CP_KEK_HEX`: 64-character hex 256-bit KEK protecting `CRYPSHIFT_CP_ROOT_CSSK_PATH`
//!      - `CRYPSHIFT_CP_ADMIN_TOKEN` & `CRYPSHIFT_CP_INGEST_TOKEN`: Constant-time RBAC Bearer tokens

#![forbid(unsafe_code)]

use crypshift_control_plane::ControlPlaneServer;
use crypshift_core::SecretBytes;
use crypshift_policy::{CryptoPolicy, PolicyEngine, SigningKeySet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use zeroize::Zeroizing;

fn decode_hex_32(hex: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err("CRYPSHIFT_CP_KEK_HEX must be exactly 64 hex characters (32 bytes)".into());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let raw = trimmed.as_bytes();
    for i in 0..32 {
        let hi = (raw[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character in CRYPSHIFT_CP_KEK_HEX".to_string())?;
        let lo = (raw[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character in CRYPSHIFT_CP_KEK_HEX".to_string())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn main() -> ExitCode {
    let bind_addr = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("CRYPSHIFT_CP_BIND").ok())
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());

    let root_policy = match CryptoPolicy::high_security_l5().validate() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FATAL root policy validation failed: {e}");
            return ExitCode::from(1);
        }
    };
    let signing_engine = match PolicyEngine::new(root_policy) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("FATAL signing engine initialization failed: {e}");
            return ExitCode::from(1);
        }
    };

    let (signing_keyset, cssk_persistence) = match std::env::var("CRYPSHIFT_CP_ROOT_CSSK_PATH") {
        Ok(cssk_path) if !cssk_path.trim().is_empty() => {
            let kek_hex = match std::env::var("CRYPSHIFT_CP_KEK_HEX") {
                Ok(h) => Zeroizing::new(h),
                Err(_) => {
                    eprintln!("FATAL CRYPSHIFT_CP_KEK_HEX is required when CRYPSHIFT_CP_ROOT_CSSK_PATH is set");
                    return ExitCode::from(2);
                }
            };
            let kek = match decode_hex_32(&kek_hex) {
                Ok(k) => k,
                Err(msg) => {
                    eprintln!("FATAL {msg}");
                    return ExitCode::from(2);
                }
            };
            let p = Path::new(&cssk_path);
            let ks = if p.exists() {
                match SigningKeySet::load_sealed_auto(p, &*kek) {
                    Ok(ks) => ks,
                    Err(e) => {
                        eprintln!("FATAL failed to decrypt root CSSK '{}': {e}", p.display());
                        return ExitCode::from(1);
                    }
                }
            } else {
                let mut ks = SigningKeySet::new();
                if let Err(e) = ks.generate_and_set_primary(&signing_engine) {
                    eprintln!("FATAL root keygen failed: {e}");
                    return ExitCode::from(1);
                }
                if let Err(e) = ks.save_sealed_auto(p, &*kek) {
                    eprintln!("FATAL failed to save root CSSK '{}': {e}", p.display());
                    return ExitCode::from(1);
                }
                ks
            };
            (ks, Some((PathBuf::from(cssk_path), SecretBytes::new(*kek))))
        }
        _ => {
            eprintln!("WARN CRYPSHIFT_CP_ROOT_CSSK_PATH unset; using ephemeral in-memory root SigningKeySet");
            let mut ks = SigningKeySet::new();
            if let Err(e) = ks.generate_and_set_primary(&signing_engine) {
                eprintln!("FATAL root keygen failed: {e}");
                return ExitCode::from(1);
            }
            (ks, None)
        }
    };

    let primary_kid = signing_keyset
        .primary_key_id()
        .map(|k| k.to_hex())
        .unwrap_or_else(|| "none".into());
    let mut server = ControlPlaneServer::new_with_signing_keyset(signing_engine, signing_keyset);
    if let Some((cssk_path, kek_secret)) = cssk_persistence {
        server = server.with_root_cssk_persistence(cssk_path, kek_secret);
    }

    match (
        std::env::var("CRYPSHIFT_CP_ADMIN_TOKEN").ok(),
        std::env::var("CRYPSHIFT_CP_INGEST_TOKEN").ok(),
    ) {
        (Some(adm), Some(ing)) if !adm.is_empty() && !ing.is_empty() => {
            server = server.with_api_tokens(adm, ing);
        }
        _ => {
            eprintln!("WARN CRYPSHIFT_CP_ADMIN_TOKEN / CRYPSHIFT_CP_INGEST_TOKEN unset; RBAC disabled");
        }
    }

    if let Ok(state_path) = std::env::var("CRYPSHIFT_CP_STATE_PATH") {
        if !state_path.trim().is_empty() {
            server = match server.with_persistence_path(state_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("FATAL failed to load persisted Control Plane state: {e}");
                    return ExitCode::from(1);
                }
            };
        }
    }

    if server.latest_bundle().ok().flatten().is_none() {
        let default_l3 = CryptoPolicy::default_hybrid_l3()
            .validate()
            .expect("validate default L3 policy");
        if let Err(e) = server.publish_policy(&default_l3, 86_400) {
            eprintln!("FATAL initial policy bundle signing failed: {e}");
            return ExitCode::from(1);
        }
    }

    let server = Arc::new(server);
    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, handle) = match server.spawn(&bind_addr, shutdown) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("FATAL bind failed on '{bind_addr}': {e}");
            return ExitCode::from(1);
        }
    };

    println!(
        "CrypShift Control Plane listening on http://{addr} (root_kid={primary_kid})"
    );
    let _ = handle.join();
    ExitCode::SUCCESS
}
