//! @title CrypShift Runtime Migration Telemetry and Audit Observer
//! @author CrypShift Contributors
//! @notice Provides a zero-overhead `CryptoObserver` trait and thread-safe `MigrationMetricsObserver`
//!         so operators can track PQC vs legacy cryptographic usage in real time and verify when
//!         legacy traffic reaches 0% before decommissioning old suites.
//! @custom:security Enforces `#![forbid(unsafe_code)]`. Events carry strictly non-sensitive metadata
//!                  (operation name, suite ID, wire version, public `KeyId`, policy ID, and outcome)
//!                  and never include plaintext, keys, or secrets.

#![forbid(unsafe_code)]

use crate::error::PolicyError;
use crate::wire::KeyId;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::RwLock;

/// @title CryptoOperation
/// @notice Logical cryptographic operation observed by `CryptoObserver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoOperation {
    /// @notice Sealing a new v1 or v2 hybrid AEAD envelope.
    SealEnvelope,
    /// @notice Opening a v1 or v2 hybrid AEAD envelope.
    OpenEnvelope,
    /// @notice Re-sealing an outdated envelope onto the active policy and primary key.
    ReSealEnvelope,
    /// @notice Signing a message with a hybrid or classical suite.
    Sign,
    /// @notice Verifying a hybrid or classical signature.
    Verify,
    /// @notice Verifying a legacy RSA-2048+ or ECDSA P-256/P-384 signature in transition mode.
    VerifyLegacyTransition,
    /// @notice Unwrapping a legacy RSA-OAEP ciphertext directly into a PQC `KemKeySet` envelope.
    MigrateLegacyRsaOaep,
    /// @notice Atomic hot-reload of a validated cryptographic policy.
    PolicyReload,
}

/// @title CryptoOutcome
/// @notice High-level outcome of an observed cryptographic operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoOutcome {
    /// @notice Operation completed and passed all policy and cryptographic checks.
    Success,
    /// @notice Operation was rejected by policy, revocation, or cryptographic authentication.
    Rejected,
}

/// @title CryptoEvent
/// @notice Non-sensitive structured telemetry record emitted by `PolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CryptoEvent {
    /// @notice Operation category.
    pub operation: CryptoOperation,
    /// @notice Canonical algorithm suite name (e.g. `"x25519-mlkem768"`, `"rsa-pkcs1-sha256"`).
    pub suite: String,
    /// @notice Wire protocol version if applicable (`1` or `2`).
    pub wire_version: Option<u8>,
    /// @notice Public 64-bit `KeyId` if applicable.
    pub key_id: Option<String>,
    /// @notice Active policy identifier at the time of the operation.
    pub policy_id: String,
    /// @notice `true` when the operation touched a classical/legacy suite or legacy v1 wire framing.
    pub is_legacy: bool,
    /// @notice Operation outcome (`Success` or `Rejected`).
    pub outcome: CryptoOutcome,
}

impl CryptoEvent {
    /// @notice Helper constructing a `CryptoEvent` from an optional `KeyId`.
    #[must_use]
    pub fn new(
        operation: CryptoOperation,
        suite: impl Into<String>,
        wire_version: Option<u8>,
        key_id: Option<KeyId>,
        policy_id: impl Into<String>,
        is_legacy: bool,
        outcome: CryptoOutcome,
    ) -> Self {
        Self {
            operation,
            suite: suite.into(),
            wire_version,
            key_id: key_id.map(|k| k.to_hex()),
            policy_id: policy_id.into(),
            is_legacy,
            outcome,
        }
    }
}

/// @title CryptoObserver
/// @notice Pluggable sink receiving non-sensitive `CryptoEvent` notifications from `PolicyEngine`.
/// @dev Implementors can forward events to Prometheus, OpenTelemetry, structured JSON logs,
///      or a central compliance Control Plane.
pub trait CryptoObserver: Send + Sync + fmt::Debug {
    /// @notice Records a single cryptographic telemetry event.
    /// @param event Non-sensitive `CryptoEvent` payload.
    fn on_event(&self, event: &CryptoEvent);
}

/// @title MigrationMetricsSnapshot
/// @notice Serializable point-in-time snapshot of fleet/process PQC migration readiness metrics.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MigrationMetricsSnapshot {
    /// @notice Total observed cryptographic operations.
    pub total_ops: u64,
    /// @notice Operations using post-quantum hybrid suites (v2 / non-legacy).
    pub pqc_ops: u64,
    /// @notice Operations touching legacy classical suites or v1 framing.
    pub legacy_ops: u64,
    /// @notice Envelopes actively migrated via `re_seal_envelope`.
    pub migrated_ops: u64,
    /// @notice Operations rejected by policy, revocation, or authentication failure.
    pub rejected_ops: u64,
    /// @notice Percentage of successful operations that are PQC-ready (`0.0..=100.0`).
    pub pqc_readiness_percent: f64,
    /// @notice Per-suite operation counts sorted alphabetically.
    pub ops_by_suite: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
struct MetricsInner {
    total_ops: u64,
    pqc_ops: u64,
    legacy_ops: u64,
    migrated_ops: u64,
    rejected_ops: u64,
    ops_by_suite: BTreeMap<String, u64>,
}

/// @title MigrationMetricsObserver
/// @notice Thread-safe in-memory `CryptoObserver` aggregating PQC vs legacy usage counters.
/// @dev Ideal for exposing `/metrics` endpoints or verifying zero legacy usage before suite retirement.
#[derive(Debug, Default)]
pub struct MigrationMetricsObserver {
    inner: RwLock<MetricsInner>,
}

impl MigrationMetricsObserver {
    /// @notice Constructs a zero-initialized `MigrationMetricsObserver`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// @notice Returns a consistent point-in-time `MigrationMetricsSnapshot`.
    #[must_use]
    pub fn snapshot(&self) -> MigrationMetricsSnapshot {
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let successful_data_ops = guard.pqc_ops.saturating_add(guard.legacy_ops);
        let pqc_readiness_percent = if successful_data_ops == 0 {
            100.0
        } else {
            ((guard.pqc_ops as f64) / (successful_data_ops as f64)) * 100.0
        };
        MigrationMetricsSnapshot {
            total_ops: guard.total_ops,
            pqc_ops: guard.pqc_ops,
            legacy_ops: guard.legacy_ops,
            migrated_ops: guard.migrated_ops,
            rejected_ops: guard.rejected_ops,
            pqc_readiness_percent,
            ops_by_suite: guard.ops_by_suite.clone(),
        }
    }

    /// @notice Serializes a point-in-time `MigrationMetricsSnapshot` directly into a JSON string.
    pub fn snapshot_json(&self) -> Result<String, PolicyError> {
        Ok(serde_json::to_string(&self.snapshot())?)
    }
}

impl CryptoObserver for MigrationMetricsObserver {
    fn on_event(&self, event: &CryptoEvent) {
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.total_ops = guard.total_ops.saturating_add(1);
        *guard.ops_by_suite.entry(event.suite.clone()).or_insert(0) += 1;

        if event.outcome == CryptoOutcome::Rejected {
            guard.rejected_ops = guard.rejected_ops.saturating_add(1);
            return;
        }
        if matches!(
            event.operation,
            CryptoOperation::ReSealEnvelope | CryptoOperation::MigrateLegacyRsaOaep
        ) {
            guard.migrated_ops = guard.migrated_ops.saturating_add(1);
        }
        if event.operation != CryptoOperation::PolicyReload {
            if event.is_legacy {
                guard.legacy_ops = guard.legacy_ops.saturating_add(1);
            } else {
                guard.pqc_ops = guard.pqc_ops.saturating_add(1);
            }
        }
    }
}

