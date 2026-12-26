//! @title CrypShift PQC Control Plane & Fleet Dashboard
//! @author CrypShift Contributors
//! @notice Reference HTTP/1.1 service providing monotonic `SignedPolicyBundle` distribution,
//!         constant-time RBAC Bearer authentication, atomic disk state persistence,
//!         `CycloneDX 1.6 CBOM` telemetry ingestion, and a CISO compliance dashboard.
//! @dev Supports optional constant-time RBAC tokens (`admin_token` for policy publishing,
//!      `ingest_token` for CBOM telemetry), atomic disk persistence preserving monotonic
//!      anti-rollback sequence numbers across restarts, and bounded concurrent TCP connections
//!      (`MAX_CONCURRENT_CONNECTIONS = 128`). Production deployments over untrusted networks
//!      should terminate TLS/mTLS at an ingress proxy or service mesh.
//! @custom:security Strictly `#![forbid(unsafe_code)]`. Signing keys and API tokens are wrapped in `Zeroizing`.

#![forbid(unsafe_code)]

use crypshift_core::{SecretBytes, SigSuite};
use crypshift_policy::{
    KeyId, PolicyEngine, PolicyError, PublicTrustBundle, PublicTrustKey, SignedPolicyBundle,
    SigningKeySet, SigningKeyStatus, ValidatedPolicy, WireHeader, encode_base64,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use zeroize::Zeroizing;

/// @notice Compares a presented Bearer token against a pre-hashed 32-byte `SHA3-256` token digest in constant time.
/// @dev Eliminates both prefix-timing and secret-length-leakage side-channels inherent in variable-length `[u8]::ct_eq`.
#[inline]
#[must_use]
pub fn constant_time_token_digest_eq(presented: &str, expected_sha3_256: &[u8; 32]) -> Choice {
    let d_pres = Sha3_256::digest(presented.as_bytes());
    let mut pres_arr = [0u8; 32];
    pres_arr.copy_from_slice(&d_pres);
    let eq = pres_arr.ct_eq(expected_sha3_256);
    zeroize::Zeroize::zeroize(&mut pres_arr);
    eq
}

const MAX_HTTP_REQ_BYTES: usize = 2 * 1024 * 1024;
const MAX_IDENTIFIER_BYTES: usize = 256;
const MAX_FLEET_NODES: usize = 10_000;

/// @notice Maximum concurrent TCP client connections accepted by `ControlPlaneServer::spawn`.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 128;

/// @notice Errors produced by Control Plane policy signing, persistence, and CBOM ingestion.
#[derive(Debug, Error)]
pub enum ControlPlaneError {
    /// @notice Policy signing or validation failed.
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
    /// @notice JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// @notice Disk state persistence I/O error.
    #[error("persistence I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// @notice Incoming CBOM, persisted state, or publish payload failed schema validation.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// @notice Internal lock was poisoned.
    #[error("control plane state lock poisoned")]
    LockPoisoned,
}

/// @notice Request payload for `POST /api/v1/policies/publish`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishPolicyRequest {
    /// Declarative CrypShift policy JSON string.
    pub policy_json: String,
    /// Validity window in seconds from issuance (defaults to 86400 if 0).
    #[serde(default)]
    pub ttl_secs: u64,
}

/// @notice Request payload for `POST /api/v1/keys/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeRootKeyRequest {
    /// 16-character lowercase hex `KeyId` of the root signing key to revoke.
    pub key_id: String,
}

/// @notice Request payload for `POST /api/v1/cbom/ingest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomIngestRequest {
    /// Unique fleet node or pod identifier.
    pub node_id: String,
    /// Logical microservice name.
    pub service_name: String,
    /// Active `SignedPolicyBundle` sequence number on the node.
    pub active_sequence: u64,
    /// Active KEM suite label reported by the node.
    pub kem_suite: String,
    /// Active signature suite label reported by the node.
    pub sig_suite: String,
    /// Full CycloneDX 1.6 CBOM JSON document.
    pub cbom: serde_json::Value,
}

/// @notice Evaluated cryptographic posture of a single fleet node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetNodeReport {
    pub node_id: String,
    pub service_name: String,
    pub reported_at_unix: u64,
    pub active_sequence: u64,
    pub kem_suite: String,
    pub sig_suite: String,
    pub nist_quantum_level: u8,
    pub pqc_compliant: bool,
    pub cbom: serde_json::Value,
}

/// @notice Fleet-wide migration posture summary returned by `GET /api/v1/fleet/summary`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetSummary {
    pub total_nodes: usize,
    pub compliant_l3_l5_nodes: usize,
    pub legacy_or_non_compliant_nodes: usize,
    pub compliance_percent: f64,
    pub latest_policy_sequence: Option<u64>,
    pub nodes: Vec<FleetNodeReport>,
}

#[derive(Serialize, Deserialize)]
struct PersistedControlPlaneState {
    next_sequence: u64,
    latest_bundle: Option<SignedPolicyBundle>,
    fleet_nodes: BTreeMap<String, FleetNodeReport>,
}

#[derive(Serialize)]
struct PersistedStateRef<'a> {
    next_sequence: u64,
    latest_bundle: Option<&'a SignedPolicyBundle>,
    fleet_nodes: &'a BTreeMap<String, FleetNodeReport>,
}

enum RootSigningMaterial {
    Pinned {
        root_sk: Zeroizing<Vec<u8>>,
        root_pk: Vec<u8>,
        issuer_kid: String,
    },
    KeySet(SigningKeySet),
}

struct InnerState {
    signing_engine: PolicyEngine,
    root_material: RootSigningMaterial,
    next_sequence: u64,
    latest_bundle: Option<SignedPolicyBundle>,
    fleet_nodes: BTreeMap<String, FleetNodeReport>,
}

/// @notice Central CrypShift Control Plane server state and HTTP/1.1 router.
pub struct ControlPlaneServer {
    state: RwLock<InnerState>,
    admin_token_sha3: Option<Zeroizing<[u8; 32]>>,
    ingest_token_sha3: Option<Zeroizing<[u8; 32]>>,
    persistence_path: Option<PathBuf>,
    root_cssk_persistence: Option<(PathBuf, SecretBytes<32>)>,
    active_connections: AtomicUsize,
}

impl std::fmt::Debug for ControlPlaneServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlPlaneServer")
            .field("state", &"[REDACTED]")
            .field("rbac_enabled", &self.rbac_enabled())
            .field("persistence_path", &self.persistence_path)
            .field(
                "root_cssk_path",
                &self.root_cssk_persistence.as_ref().map(|(p, _)| p),
            )
            .field(
                "active_connections",
                &self.active_connections.load(Ordering::Relaxed),
            )
            .finish()
    }
}

struct ConnectionGuard<'a>(&'a AtomicUsize);

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ControlPlaneServer {
    /// @notice Initializes a new Control Plane with a pinned hybrid signing keypair.
    /// @param signing_engine `PolicyEngine` configured for the signing key's `SigSuite`.
    /// @param root_sk `WireHeader`-tagged root signing secret key.
    /// @param root_pk `WireHeader`-tagged root public verification key.
    /// @param issuer_kid Key identifier embedded in emitted `SignedPolicyBundle`s.
    /// @return Initialized `ControlPlaneServer`.
    pub fn new(
        signing_engine: PolicyEngine,
        root_sk: Vec<u8>,
        root_pk: Vec<u8>,
        issuer_kid: impl Into<String>,
    ) -> Self {
        Self {
            state: RwLock::new(InnerState {
                signing_engine,
                root_material: RootSigningMaterial::Pinned {
                    root_sk: Zeroizing::new(root_sk),
                    root_pk,
                    issuer_kid: issuer_kid.into(),
                },
                next_sequence: 1,
                latest_bundle: None,
                fleet_nodes: BTreeMap::new(),
            }),
            admin_token_sha3: None,
            ingest_token_sha3: None,
            persistence_path: None,
            root_cssk_persistence: None,
            active_connections: AtomicUsize::new(0),
        }
    }

    /// @notice Initializes a Control Plane backed by a rotatable multi-key `SigningKeySet`.
    /// @dev Enables zero-downtime root signing key rotation (`rotate_root_signing_key`) and
    ///      JWKS-style public verification key distribution (`GET /api/v1/trust-bundle`).
    pub fn new_with_signing_keyset(
        signing_engine: PolicyEngine,
        signing_keyset: SigningKeySet,
    ) -> Self {
        Self {
            state: RwLock::new(InnerState {
                signing_engine,
                root_material: RootSigningMaterial::KeySet(signing_keyset),
                next_sequence: 1,
                latest_bundle: None,
                fleet_nodes: BTreeMap::new(),
            }),
            admin_token_sha3: None,
            ingest_token_sha3: None,
            persistence_path: None,
            root_cssk_persistence: None,
            active_connections: AtomicUsize::new(0),
        }
    }

    /// @notice Configures automatic `0600` encrypted `"CSSK"` disk persistence whenever the Control Plane's
    ///         root `SigningKeySet` is rotated (`rotate_root_signing_key`) or revoked (`revoke_root_signing_key`).
    pub fn with_root_cssk_persistence(
        mut self,
        path: impl Into<PathBuf>,
        kek: SecretBytes<32>,
    ) -> Self {
        self.root_cssk_persistence = Some((path.into(), kek));
        self
    }

    /// @notice Enables length-hiding constant-time RBAC Bearer token authentication on mutating endpoints.
    /// @dev Stores only `SHA3-256` digests wrapped in `Zeroizing<[u8; 32]>` and wipes raw token strings immediately.
    ///      `POST /api/v1/policies/publish` and `POST /api/v1/keys/rotate` require `admin_token`;
    ///      `POST /api/v1/cbom/ingest` accepts either `ingest_token` or `admin_token`.
    /// @param admin_token Privileged Bearer token permitted to publish signed policy bundles and rotate keys.
    /// @param ingest_token Least-privilege Bearer token permitted only to ingest node CBOM telemetry.
    /// @return Updated `ControlPlaneServer`.
    pub fn with_api_tokens(
        mut self,
        admin_token: impl Into<String>,
        ingest_token: impl Into<String>,
    ) -> Self {
        let adm_raw = Zeroizing::new(admin_token.into());
        let ing_raw = Zeroizing::new(ingest_token.into());
        let mut adm_hash = Zeroizing::new([0u8; 32]);
        adm_hash.copy_from_slice(&Sha3_256::digest(adm_raw.as_bytes()));
        let mut ing_hash = Zeroizing::new([0u8; 32]);
        ing_hash.copy_from_slice(&Sha3_256::digest(ing_raw.as_bytes()));
        self.admin_token_sha3 = Some(adm_hash);
        self.ingest_token_sha3 = Some(ing_hash);
        self
    }

    /// @notice Configures atomic disk state persistence (`<path>.tmp` + rename) and loads existing state if present.
    /// @dev Preserves `next_sequence`, `latest_bundle`, and `fleet_nodes` across Control Plane restarts so
    ///      fleet `PolicyEngine::reload_signed_bundle` anti-rollback checks continue monotonically.
    /// @param path File path for persisted JSON state.
    /// @return Updated `ControlPlaneServer` or `Err(ControlPlaneError)` on I/O or schema corruption.
    pub fn with_persistence_path(
        mut self,
        path: impl Into<PathBuf>,
    ) -> Result<Self, ControlPlaneError> {
        let path = path.into();
        if path.exists() {
            let bytes = fs::read(&path)?;
            let persisted: PersistedControlPlaneState = serde_json::from_slice(&bytes)?;
            if persisted.next_sequence == 0 {
                return Err(ControlPlaneError::InvalidRequest(
                    "persisted next_sequence must be >= 1".into(),
                ));
            }
            if let Some(ref bundle) = persisted.latest_bundle {
                if persisted.next_sequence <= bundle.sequence {
                    return Err(ControlPlaneError::InvalidRequest(
                        "persisted next_sequence must exceed latest_bundle.sequence".into(),
                    ));
                }
            }
            let mut guard = self
                .state
                .write()
                .map_err(|_| ControlPlaneError::LockPoisoned)?;
            guard.next_sequence = persisted.next_sequence;
            guard.latest_bundle = persisted.latest_bundle;
            guard.fleet_nodes = persisted.fleet_nodes;
        }
        self.persistence_path = Some(path);
        Ok(self)
    }

    fn rbac_enabled(&self) -> bool {
        self.admin_token_sha3.is_some() || self.ingest_token_sha3.is_some()
    }

    fn authorize(
        &self,
        auth_header: Option<&str>,
        allow_ingest_role: bool,
    ) -> Result<(), (u16, &'static str)> {
        if !self.rbac_enabled() {
            return Ok(());
        }
        let Some(presented) = extract_bearer_token(auth_header) else {
            return Err((401, "missing or malformed Authorization Bearer token"));
        };
        let d_pres = Sha3_256::digest(presented.as_bytes());
        let mut pres_arr = [0u8; 32];
        pres_arr.copy_from_slice(&d_pres);

        let is_admin_choice = match self.admin_token_sha3.as_ref() {
            Some(expected) => pres_arr.ct_eq(&**expected),
            None => Choice::from(0u8),
        };
        let is_ingest_choice = match self.ingest_token_sha3.as_ref() {
            Some(expected) => pres_arr.ct_eq(&**expected),
            None => Choice::from(0u8),
        };
        zeroize::Zeroize::zeroize(&mut pres_arr);

        let is_admin = bool::from(is_admin_choice);
        let is_ingest = bool::from(is_ingest_choice);

        if is_admin || (allow_ingest_role && is_ingest) {
            Ok(())
        } else if is_ingest {
            Err((403, "insufficient RBAC permissions for admin endpoint"))
        } else {
            Err((401, "invalid Authorization Bearer token"))
        }
    }

    fn persist_snapshot(
        &self,
        next_sequence: u64,
        latest_bundle: Option<&SignedPolicyBundle>,
        fleet_nodes: &BTreeMap<String, FleetNodeReport>,
    ) -> Result<(), ControlPlaneError> {
        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let snapshot = PersistedStateRef {
            next_sequence,
            latest_bundle,
            fleet_nodes,
        };
        let bytes = serde_json::to_vec_pretty(&snapshot)?;
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);
        {
            let mut file = File::create(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// @notice Returns the Control Plane's active primary public verification key bytes.
    pub fn root_public_key(&self) -> Result<Vec<u8>, ControlPlaneError> {
        let guard = self
            .state
            .read()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        match &guard.root_material {
            RootSigningMaterial::Pinned { root_pk, .. } => Ok(root_pk.clone()),
            RootSigningMaterial::KeySet(ks) => {
                let pid = ks.primary_key_id().ok_or(PolicyError::NoPrimaryKey)?;
                let bundle = ks.export_public_trust_bundle();
                let hex = pid.to_hex();
                let item = bundle
                    .keys
                    .iter()
                    .find(|k| k.key_id == hex)
                    .ok_or(PolicyError::NoPrimaryKey)?;
                Ok(crypshift_policy::decode_base64(&item.public_key_b64)?)
            }
        }
    }

    /// @notice Exports the Control Plane's public-only `PublicTrustBundle` for fleet verifier distribution.
    pub fn public_trust_bundle(&self) -> Result<PublicTrustBundle, ControlPlaneError> {
        let guard = self
            .state
            .read()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        match &guard.root_material {
            RootSigningMaterial::KeySet(ks) => Ok(ks.export_public_trust_bundle()),
            RootSigningMaterial::Pinned {
                root_pk,
                issuer_kid,
                ..
            } => {
                let (hdr, _) = WireHeader::decode(root_pk)?;
                let suite =
                    SigSuite::from_wire_id(hdr.suite_id).ok_or(PolicyError::InvalidWireHeader)?;
                Ok(PublicTrustBundle {
                    version: "1.0".to_owned(),
                    keys: vec![PublicTrustKey {
                        key_id: issuer_kid.clone(),
                        suite: suite.as_str().to_owned(),
                        status: SigningKeyStatus::Primary,
                        public_key_b64: encode_base64(root_pk),
                    }],
                })
            }
        }
    }

    /// @notice Rotates the Control Plane's root signing key (generating a new `Primary` key and demoting the
    ///         previous key to `VerifyOnly`) when backed by a `SigningKeySet`, atomically persisting `root.cssk`
    ///         when `with_root_cssk_persistence` is configured.
    pub fn rotate_root_signing_key(&self) -> Result<KeyId, ControlPlaneError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        let InnerState {
            ref signing_engine,
            ref mut root_material,
            ..
        } = *guard;
        match root_material {
            RootSigningMaterial::KeySet(ref mut ks) => {
                let backup = match self.root_cssk_persistence.as_ref() {
                    Some((_, kek)) => Some(ks.to_sealed_bytes_auto(kek.as_slice())?),
                    None => None,
                };
                let new_kid = ks.generate_and_set_primary(signing_engine)?;
                if let Some((ref path, ref kek)) = self.root_cssk_persistence {
                    if let Err(e) = ks.save_sealed_auto(path, kek.as_slice()) {
                        if let Some(ref b) = backup {
                            if let Ok(restored) =
                                SigningKeySet::from_sealed_bytes_auto(b, kek.as_slice())
                            {
                                *ks = restored;
                            }
                        }
                        return Err(ControlPlaneError::Policy(e));
                    }
                }
                Ok(new_kid)
            }
            RootSigningMaterial::Pinned { .. } => Err(ControlPlaneError::InvalidRequest(
                "root key rotation requires ControlPlaneServer::new_with_signing_keyset".into(),
            )),
        }
    }

    /// @notice Permanently revokes a retired or compromised root signing key in `SigningKeySet` mode,
    ///         atomically persisting `root.cssk` when `with_root_cssk_persistence` is configured.
    pub fn revoke_root_signing_key(&self, key_id: KeyId) -> Result<(), ControlPlaneError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        match guard.root_material {
            RootSigningMaterial::KeySet(ref mut ks) => {
                let backup = match self.root_cssk_persistence.as_ref() {
                    Some((_, kek)) => Some(ks.to_sealed_bytes_auto(kek.as_slice())?),
                    None => None,
                };
                ks.revoke(key_id)?;
                if let Some((ref path, ref kek)) = self.root_cssk_persistence {
                    if let Err(e) = ks.save_sealed_auto(path, kek.as_slice()) {
                        if let Some(ref b) = backup {
                            if let Ok(restored) =
                                SigningKeySet::from_sealed_bytes_auto(b, kek.as_slice())
                            {
                                *ks = restored;
                            }
                        }
                        return Err(ControlPlaneError::Policy(e));
                    }
                }
                Ok(())
            }
            RootSigningMaterial::Pinned { .. } => Err(ControlPlaneError::InvalidRequest(
                "root key revocation requires ControlPlaneServer::new_with_signing_keyset".into(),
            )),
        }
    }

    /// @notice Saves the Control Plane's root `SigningKeySet` as an encrypted `0600` `"CSSK"` file.
    pub fn save_root_signing_keyset_sealed(
        &self,
        path: impl AsRef<std::path::Path>,
        kek_bytes: &[u8],
    ) -> Result<(), ControlPlaneError> {
        let guard = self
            .state
            .read()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        match &guard.root_material {
            RootSigningMaterial::KeySet(ks) => Ok(ks.save_sealed_auto(path, kek_bytes)?),
            RootSigningMaterial::Pinned { .. } => Err(ControlPlaneError::InvalidRequest(
                "CSSK export requires ControlPlaneServer::new_with_signing_keyset".into(),
            )),
        }
    }

    /// @notice Signs and activates a new `SignedPolicyBundle` with monotonic sequence increment.
    /// @dev Enforces fleet anti-lockout validation: rejects any candidate `policy` whose
    ///      `signature.allowed_verification_suites` excludes the Control Plane's own active root suite,
    ///      preventing an operator from pushing a policy that would brick future bundle updates.
    /// @param policy Shift-Left validated `ValidatedPolicy`.
    /// @param ttl_secs Bundle validity duration in seconds.
    /// @return Newly signed `SignedPolicyBundle`.
    pub fn publish_policy(
        &self,
        policy: &ValidatedPolicy,
        ttl_secs: u64,
    ) -> Result<SignedPolicyBundle, ControlPlaneError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        let now = unix_now();
        let ttl = if ttl_secs == 0 { 86_400 } else { ttl_secs };
        let seq = guard.next_sequence;

        let bundle = match &guard.root_material {
            RootSigningMaterial::Pinned {
                root_sk,
                root_pk,
                issuer_kid,
            } => {
                let (pk_hdr, _) = WireHeader::decode(root_pk)?;
                let cp_suite = SigSuite::from_wire_id(pk_hdr.suite_id)
                    .ok_or(PolicyError::InvalidWireHeader)?;
                if !policy.allows_sig(cp_suite) {
                    return Err(ControlPlaneError::InvalidRequest(format!(
                        "fleet lockout prevention: candidate policy '{}' disallows Control Plane root signing suite '{}'",
                        policy.as_policy().policy_id,
                        cp_suite.as_str()
                    )));
                }
                SignedPolicyBundle::sign(
                    &guard.signing_engine,
                    root_sk,
                    seq,
                    now,
                    now.saturating_add(ttl),
                    issuer_kid,
                    policy,
                )?
            }
            RootSigningMaterial::KeySet(ks) => {
                let pid = ks.primary_key_id().ok_or(PolicyError::NoPrimaryKey)?;
                let cp_suite = ks
                    .list_keys()
                    .into_iter()
                    .find(|m| m.key_id == pid)
                    .map(|m| m.suite)
                    .ok_or(PolicyError::NoPrimaryKey)?;
                if !policy.allows_sig(cp_suite) {
                    return Err(ControlPlaneError::InvalidRequest(format!(
                        "fleet lockout prevention: candidate policy '{}' disallows Control Plane root signing suite '{}'",
                        policy.as_policy().policy_id,
                        cp_suite.as_str()
                    )));
                }
                SignedPolicyBundle::sign_with_signing_keyset(
                    &guard.signing_engine,
                    ks,
                    seq,
                    now,
                    now.saturating_add(ttl),
                    policy,
                )?
            }
        };
        let new_next_seq = seq.saturating_add(1);
        self.persist_snapshot(new_next_seq, Some(&bundle), &guard.fleet_nodes)?;
        guard.next_sequence = new_next_seq;
        guard.latest_bundle = Some(bundle.clone());
        Ok(bundle)
    }

    /// @notice Returns the latest published `SignedPolicyBundle`, if any.
    pub fn latest_bundle(&self) -> Result<Option<SignedPolicyBundle>, ControlPlaneError> {
        let guard = self
            .state
            .read()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        Ok(guard.latest_bundle.clone())
    }

    /// @notice Ingests a node's CycloneDX 1.6 CBOM report and classifies NIST L3/L5 compliance.
    /// @param req Node telemetry and CycloneDX 1.6 CBOM JSON payload.
    /// @return Evaluated `FleetNodeReport`.
    pub fn ingest_cbom(
        &self,
        req: CbomIngestRequest,
    ) -> Result<FleetNodeReport, ControlPlaneError> {
        let node_trimmed = req.node_id.trim();
        let svc_trimmed = req.service_name.trim();
        if node_trimmed.is_empty()
            || svc_trimmed.is_empty()
            || req.node_id.len() > MAX_IDENTIFIER_BYTES
            || req.service_name.len() > MAX_IDENTIFIER_BYTES
            || req.node_id.chars().any(char::is_control)
            || req.service_name.chars().any(char::is_control)
        {
            return Err(ControlPlaneError::InvalidRequest(
                "node_id and service_name must be non-empty, <= 256 bytes, and free of control characters".into(),
            ));
        }
        let bom_format = req
            .cbom
            .get("bomFormat")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if bom_format != "CycloneDX" {
            return Err(ControlPlaneError::InvalidRequest(
                "cbom.bomFormat must equal CycloneDX".into(),
            ));
        }

        let level = evaluate_cbom_nist_level(&req.cbom, &req.kem_suite, &req.sig_suite);
        let report = FleetNodeReport {
            node_id: req.node_id.clone(),
            service_name: req.service_name,
            reported_at_unix: unix_now(),
            active_sequence: req.active_sequence,
            kem_suite: req.kem_suite,
            sig_suite: req.sig_suite,
            nist_quantum_level: level,
            pqc_compliant: level >= 3,
            cbom: req.cbom,
        };

        let mut guard = self
            .state
            .write()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        if !guard.fleet_nodes.contains_key(&req.node_id)
            && guard.fleet_nodes.len() >= MAX_FLEET_NODES
        {
            return Err(ControlPlaneError::InvalidRequest(
                "fleet node registry capacity reached".into(),
            ));
        }
        let prev = guard.fleet_nodes.insert(req.node_id.clone(), report.clone());
        if let Err(e) = self.persist_snapshot(
            guard.next_sequence,
            guard.latest_bundle.as_ref(),
            &guard.fleet_nodes,
        ) {
            if let Some(old) = prev {
                guard.fleet_nodes.insert(req.node_id, old);
            } else {
                guard.fleet_nodes.remove(&req.node_id);
            }
            return Err(e);
        }
        Ok(report)
    }

    /// @notice Computes the current fleet-wide PQC migration compliance summary.
    pub fn fleet_summary(&self) -> Result<FleetSummary, ControlPlaneError> {
        let guard = self
            .state
            .read()
            .map_err(|_| ControlPlaneError::LockPoisoned)?;
        let nodes: Vec<FleetNodeReport> = guard.fleet_nodes.values().cloned().collect();
        let total_nodes = nodes.len();
        let compliant_l3_l5_nodes = nodes.iter().filter(|n| n.pqc_compliant).count();
        let legacy_or_non_compliant_nodes = total_nodes.saturating_sub(compliant_l3_l5_nodes);
        let compliance_percent = if total_nodes == 0 {
            0.0
        } else {
            ((compliant_l3_l5_nodes as f64) / (total_nodes as f64)) * 100.0
        };
        Ok(FleetSummary {
            total_nodes,
            compliant_l3_l5_nodes,
            legacy_or_non_compliant_nodes,
            compliance_percent,
            latest_policy_sequence: guard.latest_bundle.as_ref().map(|b| b.sequence),
            nodes,
        })
    }

    /// @notice Renders a 100% 7-bit ASCII HTML5 CISO Fleet Compliance Dashboard.
    pub fn render_dashboard_html(&self) -> Result<String, ControlPlaneError> {
        let summary = self.fleet_summary()?;
        let seq_str = summary
            .latest_policy_sequence
            .map(|s| format!("#{s}"))
            .unwrap_or_else(|| "None".to_string());

        let mut rows = String::new();
        for node in &summary.nodes {
            let status_badge = if node.pqc_compliant {
                "<span class=\"badge ok\">COMPLIANT (L3/L5)</span>"
            } else {
                "<span class=\"badge warn\">NON-COMPLIANT</span>"
            };
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>L{}</td><td>seq {}</td><td>{}</td></tr>",
                html_escape(&node.node_id),
                html_escape(&node.service_name),
                html_escape(&node.kem_suite),
                html_escape(&node.sig_suite),
                node.nist_quantum_level,
                node.active_sequence,
                status_badge
            ));
        }
        if rows.is_empty() {
            rows.push_str("<tr><td colspan=\"7\">No fleet CBOM telemetry ingested yet.</td></tr>");
        }

        Ok(format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
            <title>CrypShift PQC Fleet Compliance Dashboard</title>\
            <style>\
            body{{font-family:monospace;background:#0d1117;color:#e6edf3;margin:32px;}}\
            a{{color:#58a6ff;text-decoration:none;}}a:hover{{text-decoration:underline;}}\
            .nav{{margin-bottom:24px;color:#8b949e;font-size:13px;}}\
            .grid{{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap;}}\
            .card{{background:#161b22;border:1px solid #30363d;padding:16px 20px;border-radius:6px;min-width:180px;}}\
            .kpi{{font-size:28px;font-weight:bold;color:#58a6ff;}}\
            table{{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;}}\
            th,td{{padding:10px 12px;border-bottom:1px solid #30363d;text-align:left;}}\
            .badge{{padding:3px 8px;border-radius:4px;font-size:12px;font-weight:bold;}}\
            .ok{{background:#1f6feb;color:#ffffff;}}\
            .warn{{background:#da3633;color:#ffffff;}}\
            </style></head><body>\
            <h1>CrypShift PQC Control Plane &amp; CISO Fleet Dashboard</h1>\
            <div class=\"nav\">Endpoints: \
              <a href=\"/metrics\">/metrics (Prometheus)</a> | \
              <a href=\"/api/v1/fleet/summary\">/api/v1/fleet/summary</a> | \
              <a href=\"/api/v1/policies/latest\">/api/v1/policies/latest</a> | \
              <a href=\"/api/v1/trust-bundle\">/api/v1/trust-bundle</a> | \
              <a href=\"/healthz\">/healthz</a>\
            </div>\
            <div class=\"grid\">\
              <div class=\"card\"><div>Active Policy Bundle</div><div class=\"kpi\">{seq_str}</div></div>\
              <div class=\"card\"><div>Total Fleet Nodes</div><div class=\"kpi\">{}</div></div>\
              <div class=\"card\"><div>L3/L5 Compliant</div><div class=\"kpi\">{}</div></div>\
              <div class=\"card\"><div>Non-Compliant</div><div class=\"kpi\">{}</div></div>\
              <div class=\"card\"><div>PQC Migration</div><div class=\"kpi\">{:.1}%</div></div>\
            </div>\
            <h2>CycloneDX 1.6 CBOM Fleet Inventory</h2>\
            <table><thead><tr><th>Node ID</th><th>Service</th><th>KEM Suite</th><th>Sig Suite</th><th>NIST Level</th><th>Policy Seq</th><th>Status</th></tr></thead><tbody>{}</tbody></table>\
            </body></html>",
            summary.total_nodes,
            summary.compliant_l3_l5_nodes,
            summary.legacy_or_non_compliant_nodes,
            summary.compliance_percent,
            rows
        ))
    }

    /// @notice Renders fleet compliance, policy sequence, root key custody counts, and per-node PQC posture
    ///         in Prometheus / OpenMetrics text exposition format (`0.0.4`, 7-bit ASCII).
    /// @dev Escapes all label values (`\`, `"`, `\n`, `\r`) to prevent Prometheus metric line injection.
    pub fn render_prometheus_metrics(&self) -> Result<String, ControlPlaneError> {
        let summary = self.fleet_summary()?;
        let trust_bundle = self.public_trust_bundle()?;
        let active_conns = self.active_connections.load(Ordering::Relaxed);
        let active_seq = summary.latest_policy_sequence.unwrap_or(0);
        let ratio = if summary.total_nodes == 0 {
            0.0
        } else {
            (summary.compliant_l3_l5_nodes as f64) / (summary.total_nodes as f64)
        };

        let mut primary_keys = 0usize;
        let mut verify_only_keys = 0usize;
        let mut revoked_keys = 0usize;
        for k in &trust_bundle.keys {
            match k.status {
                SigningKeyStatus::Primary => primary_keys += 1,
                SigningKeyStatus::VerifyOnly => verify_only_keys += 1,
                SigningKeyStatus::Revoked => revoked_keys += 1,
            }
        }

        let mut out = String::with_capacity(2048);
        out.push_str("# HELP crypshift_fleet_nodes_total Total fleet nodes reporting CycloneDX 1.6 CBOM telemetry.\n");
        out.push_str("# TYPE crypshift_fleet_nodes_total gauge\n");
        out.push_str(&format!("crypshift_fleet_nodes_total {}\n", summary.total_nodes));

        out.push_str("# HELP crypshift_fleet_compliant_nodes Fleet nodes compliant with NIST PQC Level 3 or Level 5.\n");
        out.push_str("# TYPE crypshift_fleet_compliant_nodes gauge\n");
        out.push_str(&format!(
            "crypshift_fleet_compliant_nodes {}\n",
            summary.compliant_l3_l5_nodes
        ));

        out.push_str("# HELP crypshift_fleet_non_compliant_nodes Fleet nodes running legacy or non-compliant cryptography.\n");
        out.push_str("# TYPE crypshift_fleet_non_compliant_nodes gauge\n");
        out.push_str(&format!(
            "crypshift_fleet_non_compliant_nodes {}\n",
            summary.legacy_or_non_compliant_nodes
        ));

        out.push_str("# HELP crypshift_fleet_compliance_ratio Ratio (0.0 to 1.0) of PQC-compliant fleet nodes.\n");
        out.push_str("# TYPE crypshift_fleet_compliance_ratio gauge\n");
        out.push_str(&format!("crypshift_fleet_compliance_ratio {ratio:.6}\n"));

        out.push_str("# HELP crypshift_fleet_compliance_percent Percentage (0.0 to 100.0) of PQC-compliant fleet nodes.\n");
        out.push_str("# TYPE crypshift_fleet_compliance_percent gauge\n");
        out.push_str(&format!(
            "crypshift_fleet_compliance_percent {:.2}\n",
            summary.compliance_percent
        ));

        out.push_str("# HELP crypshift_control_plane_policy_sequence Active signed policy bundle sequence number (0 if none).\n");
        out.push_str("# TYPE crypshift_control_plane_policy_sequence gauge\n");
        out.push_str(&format!("crypshift_control_plane_policy_sequence {active_seq}\n"));

        out.push_str("# HELP crypshift_control_plane_active_connections Current active TCP HTTP connections.\n");
        out.push_str("# TYPE crypshift_control_plane_active_connections gauge\n");
        out.push_str(&format!(
            "crypshift_control_plane_active_connections {active_conns}\n"
        ));

        out.push_str("# HELP crypshift_control_plane_trust_keys_total Root signing keys in the Control Plane trust bundle by lifecycle status.\n");
        out.push_str("# TYPE crypshift_control_plane_trust_keys_total gauge\n");
        out.push_str(&format!(
            "crypshift_control_plane_trust_keys_total{{status=\"primary\"}} {primary_keys}\n"
        ));
        out.push_str(&format!(
            "crypshift_control_plane_trust_keys_total{{status=\"verify_only\"}} {verify_only_keys}\n"
        ));
        out.push_str(&format!(
            "crypshift_control_plane_trust_keys_total{{status=\"revoked\"}} {revoked_keys}\n"
        ));

        out.push_str("# HELP crypshift_fleet_node_nist_level Reported minimum NIST Post-Quantum Security Level (0, 3, 5) per fleet node.\n");
        out.push_str("# TYPE crypshift_fleet_node_nist_level gauge\n");
        for node in &summary.nodes {
            let compliant_str = if node.pqc_compliant { "true" } else { "false" };
            out.push_str(&format!(
                "crypshift_fleet_node_nist_level{{node_id=\"{}\",service=\"{}\",kem_suite=\"{}\",sig_suite=\"{}\",compliant=\"{compliant_str}\"}} {}\n",
                prom_label_escape(&node.node_id),
                prom_label_escape(&node.service_name),
                prom_label_escape(&node.kem_suite),
                prom_label_escape(&node.sig_suite),
                node.nist_quantum_level
            ));
        }

        out.push_str("# HELP crypshift_fleet_node_policy_sequence Active policy sequence reported by each fleet node.\n");
        out.push_str("# TYPE crypshift_fleet_node_policy_sequence gauge\n");
        for node in &summary.nodes {
            out.push_str(&format!(
                "crypshift_fleet_node_policy_sequence{{node_id=\"{}\",service=\"{}\"}} {}\n",
                prom_label_escape(&node.node_id),
                prom_label_escape(&node.service_name),
                node.active_sequence
            ));
        }

        Ok(out)
    }

    /// @notice Routes an unauthenticated HTTP/1.1 request (delegates with `auth_header = None`).
    pub fn handle_http_request(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> (u16, &'static str, Vec<u8>) {
        self.handle_authenticated_http_request(method, path, None, body)
    }

    /// @notice Routes an HTTP/1.1 request with optional `Authorization` header enforcement and returns `(status_code, content_type, body)`.
    pub fn handle_authenticated_http_request(
        &self,
        method: &str,
        path: &str,
        auth_header: Option<&str>,
        body: &[u8],
    ) -> (u16, &'static str, Vec<u8>) {
        match (method, path) {
            ("GET", "/") => match self.render_dashboard_html() {
                Ok(html) => (200, "text/html; charset=utf-8", html.into_bytes()),
                Err(e) => (500, "application/json", json_err(&e.to_string())),
            },
            ("GET", "/healthz") => (200, "application/json", b"{\"status\":\"ok\"}".to_vec()),
            ("GET", "/metrics") => match self.render_prometheus_metrics() {
                Ok(text) => (
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    text.into_bytes(),
                ),
                Err(e) => (500, "application/json", json_err(&e.to_string())),
            },
            ("GET", "/api/v1/policies/latest") => match self.latest_bundle() {
                Ok(Some(bundle)) => match serde_json::to_vec(&bundle) {
                    Ok(bytes) => (200, "application/json", bytes),
                    Err(e) => (500, "application/json", json_err(&e.to_string())),
                },
                Ok(None) => (
                    404,
                    "application/json",
                    json_err("no policy bundle published yet"),
                ),
                Err(e) => (500, "application/json", json_err(&e.to_string())),
            },
            ("POST", "/api/v1/policies/publish") => {
                if let Err((code, msg)) = self.authorize(auth_header, false) {
                    return (code, "application/json", json_err(msg));
                }
                let req: PublishPolicyRequest = match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => return (400, "application/json", json_err(&e.to_string())),
                };
                let validated = match ValidatedPolicy::from_json_str(&req.policy_json) {
                    Ok(v) => v,
                    Err(e) => return (400, "application/json", json_err(&e.to_string())),
                };
                match self.publish_policy(&validated, req.ttl_secs) {
                    Ok(bundle) => match serde_json::to_vec(&bundle) {
                        Ok(bytes) => (200, "application/json", bytes),
                        Err(e) => (500, "application/json", json_err(&e.to_string())),
                    },
                    Err(e) => (400, "application/json", json_err(&e.to_string())),
                }
            }
            ("POST", "/api/v1/cbom/ingest") => {
                if let Err((code, msg)) = self.authorize(auth_header, true) {
                    return (code, "application/json", json_err(msg));
                }
                let req: CbomIngestRequest = match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => return (400, "application/json", json_err(&e.to_string())),
                };
                match self.ingest_cbom(req) {
                    Ok(report) => match serde_json::to_vec(&report) {
                        Ok(bytes) => (200, "application/json", bytes),
                        Err(e) => (500, "application/json", json_err(&e.to_string())),
                    },
                    Err(e) => (400, "application/json", json_err(&e.to_string())),
                }
            }
            ("GET", "/api/v1/fleet/summary") => match self.fleet_summary() {
                Ok(summary) => match serde_json::to_vec(&summary) {
                    Ok(bytes) => (200, "application/json", bytes),
                    Err(e) => (500, "application/json", json_err(&e.to_string())),
                },
                Err(e) => (500, "application/json", json_err(&e.to_string())),
            },
            ("GET", "/api/v1/trust-bundle") => match self.public_trust_bundle() {
                Ok(bundle) => match bundle.to_json_string() {
                    Ok(json) => (200, "application/json", json.into_bytes()),
                    Err(e) => (500, "application/json", json_err(&e.to_string())),
                },
                Err(e) => (500, "application/json", json_err(&e.to_string())),
            },
            ("POST", "/api/v1/keys/rotate") => {
                if let Err((code, msg)) = self.authorize(auth_header, false) {
                    return (code, "application/json", json_err(msg));
                }
                match self.rotate_root_signing_key() {
                    Ok(new_kid) => (
                        200,
                        "application/json",
                        serde_json::json!({ "new_primary_key_id": new_kid.to_hex() })
                            .to_string()
                            .into_bytes(),
                    ),
                    Err(e) => (400, "application/json", json_err(&e.to_string())),
                }
            }
            ("POST", "/api/v1/keys/revoke") => {
                if let Err((code, msg)) = self.authorize(auth_header, false) {
                    return (code, "application/json", json_err(msg));
                }
                let req: RevokeRootKeyRequest = match serde_json::from_slice(body) {
                    Ok(r) => r,
                    Err(e) => return (400, "application/json", json_err(&e.to_string())),
                };
                let kid = match KeyId::from_hex(&req.key_id) {
                    Ok(k) => k,
                    Err(e) => return (400, "application/json", json_err(&e.to_string())),
                };
                match self.revoke_root_signing_key(kid) {
                    Ok(()) => (
                        200,
                        "application/json",
                        serde_json::json!({ "revoked_key_id": kid.to_hex() })
                            .to_string()
                            .into_bytes(),
                    ),
                    Err(e) => (400, "application/json", json_err(&e.to_string())),
                }
            }
            _ => (404, "application/json", json_err("route not found")),
        }
    }

    /// @notice Binds a TCP HTTP/1.1 listener and spawns a background server thread bounded by `MAX_CONCURRENT_CONNECTIONS`.
    /// @param bind_addr Bind address such as `127.0.0.1:0` or `0.0.0.0:8080`.
    /// @param shutdown Shared atomic flag; set to `true` to stop accepting new connections.
    /// @return Bound `SocketAddr` and server `JoinHandle`.
    pub fn spawn(
        self: Arc<Self>,
        bind_addr: &str,
        shutdown: Arc<AtomicBool>,
    ) -> Result<(SocketAddr, JoinHandle<()>), std::io::Error> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let handle = thread::spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut curr = self.active_connections.load(Ordering::Relaxed);
                        let acquired = loop {
                            if curr >= MAX_CONCURRENT_CONNECTIONS {
                                break false;
                            }
                            match self.active_connections.compare_exchange_weak(
                                curr,
                                curr + 1,
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break true,
                                Err(next) => curr = next,
                            }
                        };
                        if !acquired {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            let _ = stream.flush();
                            continue;
                        }
                        let srv = Arc::clone(&self);
                        thread::spawn(move || {
                            let _guard = ConnectionGuard(&srv.active_connections);
                            let _ = serve_connection(&srv, stream);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok((addr, handle))
    }
}

fn extract_bearer_token(auth_header: Option<&str>) -> Option<&str> {
    let raw = auth_header?.trim();
    let (scheme, rest) = raw.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let tok = rest.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok)
    }
}

fn serve_connection(server: &ControlPlaneServer, mut stream: TcpStream) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > MAX_HTTP_REQ_BYTES {
            let resp = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp)?;
            return Ok(());
        }
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                header_end = Some(end);
                let hdr = String::from_utf8_lossy(&raw[..pos]);
                for line in hdr.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            let Ok(parsed_len) = v.trim().parse::<usize>() else {
                                stream.write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )?;
                                return Ok(());
                            };
                            if parsed_len > MAX_HTTP_REQ_BYTES
                                || end
                                    .checked_add(parsed_len)
                                    .is_none_or(|total| total > MAX_HTTP_REQ_BYTES)
                            {
                                stream.write_all(
                                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )?;
                                return Ok(());
                            }
                            content_length = parsed_len;
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if raw.len() >= end.saturating_add(content_length) {
                break;
            }
        }
    }

    let Some(end) = header_end else {
        return Ok(());
    };
    let head = String::from_utf8_lossy(&raw[..end - 4]);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut auth_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
                break;
            }
        }
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let body_end = end.saturating_add(content_length).min(raw.len());
    let body = &raw[end..body_end];

    let (status, content_type, resp_body) =
        server.handle_authenticated_http_request(method, path, auth_header.as_deref(), body);
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'\r\n\
         Connection: close\r\n\r\n",
        resp_body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&resp_body)?;
    stream.flush()
}

fn evaluate_cbom_nist_level(cbom: &serde_json::Value, kem_suite: &str, sig_suite: &str) -> u8 {
    let mut min_component_level = u8::MAX;
    if let Some(components) = cbom.get("components").and_then(|c| c.as_array()) {
        for comp in components {
            if let Some(level) = comp
                .pointer("/cryptoProperties/algorithmProperties/nistQuantumSecurityLevel")
                .and_then(|v| v.as_u64())
            {
                let lvl = level.min(255) as u8;
                if lvl < min_component_level {
                    min_component_level = lvl;
                }
            }
        }
    }
    if min_component_level != u8::MAX {
        return min_component_level;
    }

    // Fallback classification from reported suite identifiers.
    let k = kem_suite.to_ascii_lowercase();
    let s = sig_suite.to_ascii_lowercase();
    if (k.contains("mlkem1024") || k.contains("ml-kem-1024"))
        && (s.contains("mldsa87") || s.contains("ml-dsa-87"))
    {
        5
    } else if (k.contains("mlkem768") || k.contains("ml-kem-768"))
        && (s.contains("mldsa65") || s.contains("ml-dsa-65"))
    {
        3
    } else {
        0
    }
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn prom_label_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn json_err(msg: &str) -> Vec<u8> {
    serde_json::json!({ "error": msg }).to_string().into_bytes()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_policy::CryptoPolicy;
    use proptest::prelude::*;

    fn new_test_server() -> (ControlPlaneServer, Vec<u8>, Vec<u8>) {
        let eng = PolicyEngine::default_hybrid().expect("engine");
        let (pk, sk) = eng.generate_signing_keypair().expect("keygen");
        let sk_bytes = sk.as_slice().to_vec();
        let srv = ControlPlaneServer::new(eng, sk_bytes.clone(), pk.clone(), "cp-unit-root");
        (srv, sk_bytes, pk)
    }

    #[test]
    fn unit_extract_bearer_token_and_rbac_matrix() {
        assert_eq!(extract_bearer_token(Some("Bearer abc-123")), Some("abc-123"));
        assert_eq!(extract_bearer_token(Some("  bEaReR\txyz  ")), Some("xyz"));
        assert_eq!(extract_bearer_token(Some("Bearer   ")), None);
        assert_eq!(extract_bearer_token(Some("Basic dXNlcjpwYXNz")), None);
        assert_eq!(extract_bearer_token(None), None);

        let (srv, _, _) = new_test_server();
        let srv = srv.with_api_tokens("admin-secret", "ingest-secret");
        assert!(format!("{srv:?}").contains("[REDACTED]"));
        assert!(!format!("{srv:?}").contains("admin-secret"));

        let pub_body = serde_json::to_vec(&PublishPolicyRequest {
            policy_json: serde_json::to_string(&CryptoPolicy::default_hybrid_l3()).unwrap(),
            ttl_secs: 600,
        })
        .unwrap();

        assert_eq!(
            srv.handle_authenticated_http_request("POST", "/api/v1/policies/publish", None, &pub_body).0,
            401
        );
        assert_eq!(
            srv.handle_authenticated_http_request(
                "POST",
                "/api/v1/policies/publish",
                Some("Bearer wrong"),
                &pub_body
            )
            .0,
            401
        );
        assert_eq!(
            srv.handle_authenticated_http_request(
                "POST",
                "/api/v1/policies/publish",
                Some("Bearer ingest-secret"),
                &pub_body
            )
            .0,
            403
        );
        assert_eq!(
            srv.handle_authenticated_http_request(
                "POST",
                "/api/v1/policies/publish",
                Some("Bearer admin-secret"),
                &pub_body
            )
            .0,
            200
        );
        assert_eq!(srv.handle_http_request("GET", "/healthz", &[]).0, 200);
        assert_eq!(srv.handle_http_request("GET", "/unknown", &[]).0, 404);
    }

    #[test]
    fn unit_dashboard_xss_escaping_cbom_validation_and_persistence_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "crypshift_cp_unit_{}",
            unix_now() ^ 0xA5A5
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");

        // Corrupt persisted state (`next_sequence: 0`) must be rejected on startup.
        std::fs::write(
            &state_path,
            br#"{"next_sequence":0,"latest_bundle":null,"fleet_nodes":{}}"#,
        )
        .unwrap();
        let (srv_bad, _, _) = new_test_server();
        assert!(srv_bad.with_persistence_path(&state_path).is_err());
        let _ = std::fs::remove_file(&state_path);

        let (srv, _, _) = new_test_server();
        let srv = srv.with_persistence_path(&state_path).unwrap();

        // Control characters in node_id must be rejected.
        assert!(
            srv.ingest_cbom(CbomIngestRequest {
                node_id: "bad\nnode".into(),
                service_name: "svc".into(),
                active_sequence: 1,
                kem_suite: "x25519-mlkem768".into(),
                sig_suite: "ed25519-mldsa65".into(),
                cbom: serde_json::json!({ "bomFormat": "CycloneDX" }),
            })
            .is_err()
        );

        // XSS payload in node_id & service_name must be escaped in HTML dashboard.
        srv.ingest_cbom(CbomIngestRequest {
            node_id: "<script>alert('xss')</script>".into(),
            service_name: "\"onload=evil()".into(),
            active_sequence: 1,
            kem_suite: "x25519-mlkem1024".into(),
            sig_suite: "ed25519-mldsa87".into(),
            cbom: serde_json::json!({ "bomFormat": "CycloneDX" }),
        })
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let html = srv.render_dashboard_html().unwrap();
        assert!(html.is_ascii());
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
        assert!(html.contains("&quot;onload=evil()"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit_tcp_content_length_usize_max_overflow_rejected_without_panic() {
        let (srv, _, _) = new_test_server();
        let srv = Arc::new(srv);
        let shutdown = Arc::new(AtomicBool::new(false));
        let (addr, handle) = Arc::clone(&srv)
            .spawn("127.0.0.1:0", Arc::clone(&shutdown))
            .unwrap();

        // Send Content-Length: usize::MAX (18446744073709551615) -> must return 413 without panicking!
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                b"POST /api/v1/cbom/ingest HTTP/1.1\r\nHost: localhost\r\nContent-Length: 18446744073709551615\r\n\r\n{}",
            )
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"));

        // Send non-numeric Content-Length -> must return 400 Bad Request!
        let mut client2 = TcpStream::connect(addr).unwrap();
        client2
            .write_all(
                b"POST /api/v1/cbom/ingest HTTP/1.1\r\nHost: localhost\r\nContent-Length: notanumber\r\n\r\n{}",
            )
            .unwrap();
        let mut resp2 = String::new();
        client2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 400 Bad Request"));

        shutdown.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }

    #[test]
    fn unit_publish_policy_prevents_fleet_self_lockout() {
        // Control Plane booted with an L3 root key must refuse to publish a strict L5-only verification policy
        // that would prevent fleet nodes from verifying subsequent bundles signed by that L3 root key.
        let (srv_l3, _, _) = new_test_server();
        let strict_l5 = CryptoPolicy::high_security_l5().validate().unwrap();
        let err = srv_l3.publish_policy(&strict_l5, 3600).unwrap_err();
        assert!(err.to_string().contains("fleet lockout prevention"));
    }

    #[derive(Debug, Clone)]
    enum CpAction {
        PublishValid(bool),
        AttemptToxicPublish,
        AttemptUnauthorizedPublish,
        AttemptForbiddenIngestPublish,
        IngestNode { idx: u8, compliant: bool },
        RestartFromDisk,
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// @notice Stateful Invariant Fuzzing: Monotonic anti-rollback sequence numbers, RBAC isolation,
        ///         and fleet compliance math hold across arbitrary action sequences and disk restarts.
        #[test]
        fn prop_stateful_control_plane_rbac_and_restart_invariants(
            actions in prop::collection::vec(
                prop_oneof![
                    3 => any::<bool>().prop_map(CpAction::PublishValid),
                    2 => Just(CpAction::AttemptToxicPublish),
                    2 => Just(CpAction::AttemptUnauthorizedPublish),
                    2 => Just(CpAction::AttemptForbiddenIngestPublish),
                    3 => (0u8..6u8, any::<bool>()).prop_map(|(idx, compliant)| CpAction::IngestNode { idx, compliant }),
                    2 => Just(CpAction::RestartFromDisk),
                ],
                1..=25
            )
        ) {
            let l5_cp_policy = CryptoPolicy::high_security_l5().validate().unwrap();
            let cp_eng = PolicyEngine::new(l5_cp_policy.clone()).unwrap();
            let (root_pk, root_sk) = cp_eng.generate_signing_keypair().unwrap();
            let root_sk_vec = root_sk.as_slice().to_vec();

            let dir = std::env::temp_dir().join(format!(
                "crypshift_cp_prop_{}_{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
            ));
            let state_path = dir.join("cp_state.json");

            let build_srv = || {
                ControlPlaneServer::new(
                    PolicyEngine::new(l5_cp_policy.clone()).unwrap(),
                    root_sk_vec.clone(),
                    root_pk.clone(),
                    "cp-prop-root",
                )
                .with_api_tokens("adm-tok", "ing-tok")
                .with_persistence_path(&state_path)
                .unwrap()
            };

            let mut srv = build_srv();
            let fleet_engine = PolicyEngine::default_hybrid().unwrap();
            let mut expected_seq = 0u64;
            let mut expected_nodes: BTreeMap<String, bool> = BTreeMap::new();

            let l3_json = serde_json::to_string(&CryptoPolicy::default_hybrid_l3()).unwrap();
            let l5_json = serde_json::to_string(&CryptoPolicy::high_security_l5()).unwrap();

            for act in actions {
                match act {
                    CpAction::PublishValid(use_l5) => {
                        let body = serde_json::to_vec(&PublishPolicyRequest {
                            policy_json: if use_l5 { l5_json.clone() } else { l3_json.clone() },
                            ttl_secs: 3600,
                        })
                        .unwrap();
                        let (st, _, resp) = srv.handle_authenticated_http_request(
                            "POST",
                            "/api/v1/policies/publish",
                            Some("Bearer adm-tok"),
                            &body,
                        );
                        prop_assert_eq!(st, 200);
                        let bundle: SignedPolicyBundle = serde_json::from_slice(&resp).unwrap();
                        expected_seq += 1;
                        prop_assert_eq!(bundle.sequence, expected_seq);

                        let now = unix_now();
                        let applied = fleet_engine.reload_signed_bundle(&bundle, &root_pk, now).unwrap();
                        prop_assert_eq!(applied, expected_seq);
                    }
                    CpAction::AttemptToxicPublish => {
                        let toxic = br#"{"policy_json":"{\"version\":\"1.0\",\"policy_id\":\"bad\",\"minimum_nist_level\":3,\"require_hybrid\":true,\"kem\":{\"active_suite\":\"classical-x25519\",\"allowed_decapsulation_suites\":[\"classical-x25519\"]},\"signature\":{\"active_suite\":\"ed25519-mldsa65\",\"allowed_verification_suites\":[\"ed25519-mldsa65\"]},\"aead\":{\"active_cipher\":\"aes-256-gcm\"}}"}"#;
                        let (st, _, _) = srv.handle_authenticated_http_request(
                            "POST",
                            "/api/v1/policies/publish",
                            Some("Bearer adm-tok"),
                            toxic,
                        );
                        prop_assert_eq!(st, 400);
                    }
                    CpAction::AttemptUnauthorizedPublish => {
                        let body = serde_json::to_vec(&PublishPolicyRequest {
                            policy_json: l3_json.clone(),
                            ttl_secs: 3600,
                        })
                        .unwrap();
                        let (st, _, _) = srv.handle_authenticated_http_request(
                            "POST",
                            "/api/v1/policies/publish",
                            None,
                            &body,
                        );
                        prop_assert_eq!(st, 401);
                    }
                    CpAction::AttemptForbiddenIngestPublish => {
                        let body = serde_json::to_vec(&PublishPolicyRequest {
                            policy_json: l3_json.clone(),
                            ttl_secs: 3600,
                        })
                        .unwrap();
                        let (st, _, _) = srv.handle_authenticated_http_request(
                            "POST",
                            "/api/v1/policies/publish",
                            Some("Bearer ing-tok"),
                            &body,
                        );
                        prop_assert_eq!(st, 403);
                    }
                    CpAction::IngestNode { idx, compliant } => {
                        let node_id = format!("node-{idx}");
                        let lvl = if compliant { 5 } else { 0 };
                        let body = serde_json::to_vec(&CbomIngestRequest {
                            node_id: node_id.clone(),
                            service_name: "payments".into(),
                            active_sequence: expected_seq,
                            kem_suite: "x25519-mlkem768".into(),
                            sig_suite: "ed25519-mldsa65".into(),
                            cbom: serde_json::json!({
                                "bomFormat": "CycloneDX",
                                "components": [{
                                    "cryptoProperties": {
                                        "algorithmProperties": { "nistQuantumSecurityLevel": lvl }
                                    }
                                }]
                            }),
                        })
                        .unwrap();
                        let (st, _, _) = srv.handle_authenticated_http_request(
                            "POST",
                            "/api/v1/cbom/ingest",
                            Some("Bearer ing-tok"),
                            &body,
                        );
                        prop_assert_eq!(st, 200);
                        expected_nodes.insert(node_id, compliant);
                    }
                    CpAction::RestartFromDisk => {
                        srv = build_srv();
                    }
                }

                // Check global invariants after EVERY step!
                let summary = srv.fleet_summary().unwrap();
                let exp_seq_opt = if expected_seq == 0 { None } else { Some(expected_seq) };
                prop_assert_eq!(summary.latest_policy_sequence, exp_seq_opt);
                prop_assert_eq!(summary.total_nodes, expected_nodes.len());
                let exp_comp = expected_nodes.values().filter(|&&c| c).count();
                prop_assert_eq!(summary.compliant_l3_l5_nodes, exp_comp);
                prop_assert_eq!(
                    summary.compliant_l3_l5_nodes + summary.legacy_or_non_compliant_nodes,
                    summary.total_nodes
                );
            }

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn unit_prometheus_metrics_exposition_and_label_injection_prevention() {
        let eng = PolicyEngine::new(CryptoPolicy::high_security_l5().validate().unwrap()).unwrap();
        let mut ks = SigningKeySet::new();
        let kid1 = ks.generate_and_set_primary(&eng).unwrap();
        let _kid2 = ks.generate_and_set_primary(&eng).unwrap();
        let srv = ControlPlaneServer::new_with_signing_keyset(eng, ks);
        srv.revoke_root_signing_key(kid1).unwrap();

        srv.publish_policy(&CryptoPolicy::default_hybrid_l3().validate().unwrap(), 3600)
            .unwrap();

        // Attempt Prometheus label breakout via quotes, backslashes, and newline in kem_suite/service_name.
        srv.ingest_cbom(CbomIngestRequest {
            node_id: "pod-\"quote\"\\slash".into(),
            service_name: "payments-\"svc\"".into(),
            active_sequence: 1,
            kem_suite: "mlkem1024\"}\ncrypshift_fleet_compliance_percent 100.0 #".into(),
            sig_suite: "mldsa87".into(),
            cbom: serde_json::json!({
                "bomFormat": "CycloneDX",
                "components": [{
                    "cryptoProperties": { "algorithmProperties": { "nistQuantumSecurityLevel": 5 } }
                }]
            }),
        })
        .unwrap();

        let (status, ctype, body) = srv.handle_http_request("GET", "/metrics", &[]);
        assert_eq!(status, 200);
        assert_eq!(ctype, "text/plain; version=0.0.4; charset=utf-8");
        let text = String::from_utf8(body).unwrap();
        assert!(text.is_ascii());
        assert!(text.contains("crypshift_fleet_nodes_total 1\n"));
        assert!(text.contains("crypshift_fleet_compliant_nodes 1\n"));
        assert!(text.contains("crypshift_control_plane_policy_sequence 1\n"));
        assert!(text.contains("crypshift_control_plane_trust_keys_total{status=\"primary\"} 1\n"));
        assert!(text.contains("crypshift_control_plane_trust_keys_total{status=\"revoked\"} 1\n"));
        // Verify injected newline was escaped as literal `\n` inside the label rather than forging a metric line!
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("crypshift_fleet_compliance_percent "))
                .count(),
            1,
            "Prometheus label injection must never forge standalone metric lines"
        );
    }
}

