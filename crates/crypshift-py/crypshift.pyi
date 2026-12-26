"""Type stubs for the native CrypShift Post-Quantum Crypto-Agility Python extension."""

from typing import List, Optional, Tuple


class SecretKey:
    """Zeroizing secret key handle retained in Rust memory until explicit .zeroize() or drop."""

    def zeroize(self) -> None:
        """Immediately overwrites the underlying secret key memory with zeros."""
        ...

    @property
    def is_active(self) -> bool:
        """Returns True if the secret key has not yet been zeroized."""
        ...

    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...


class PolicyEngine:
    """Thread-safe Post-Quantum Crypto-Agility engine governed by Shift-Left YAML/JSON policies."""

    def __init__(self) -> None:
        """Initializes a PolicyEngine using the default NIST Category 3 Hybrid policy."""
        ...

    @staticmethod
    def from_yaml(yaml: str) -> "PolicyEngine":
        """Parses, Shift-Left validates, and constructs a PolicyEngine from a YAML policy string."""
        ...

    @staticmethod
    def from_json(json: str) -> "PolicyEngine":
        """Parses, Shift-Left validates, and constructs a PolicyEngine from a JSON policy string."""
        ...

    def reload_yaml(self, yaml: str) -> None:
        """Atomically hot-reloads a replacement YAML policy without restarting the process."""
        ...

    def sign_policy_bundle_json(
        self,
        signing_keyset: "SigningKeySet",
        sequence: int,
        issued_at_unix: int,
        expires_at_unix: int,
        target_policy_yaml: str,
    ) -> str:
        """Signs a validated YAML policy into a JSON SignedPolicyBundle using signing_keyset's Primary key."""
        ...

    def reload_signed_bundle(
        self, bundle_json: str, trust_bundle_json: str, now_unix: int
    ) -> int:
        """Verifies a SignedPolicyBundle JSON against trust_bundle_json (anti-rollback + TTL) and hot-reloads it."""
        ...

    def metrics_json(self) -> str:
        """Returns a JSON snapshot of live PQC vs legacy runtime migration telemetry counters."""
        ...

    @property
    def policy_id(self) -> str:
        """Returns the active policy identifier."""
        ...

    @property
    def backend_name(self) -> str:
        """Returns the active cryptographic backend identifier ('aws-lc-rs' or 'rustcrypto')."""
        ...

    def generate_kem_keypair(self) -> Tuple[bytes, SecretKey]:
        """Generates a WireHeader-tagged hybrid KEM keypair (public_key_bytes, SecretKey)."""
        ...

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """Encapsulates a shared secret to public_key, returning (ciphertext_bytes, shared_secret_bytes)."""
        ...

    def decapsulate(self, secret_key: SecretKey, ciphertext: bytes) -> bytes:
        """Decapsulates ciphertext using secret_key, returning the 32-byte shared secret."""
        ...

    def generate_signing_keypair(self) -> Tuple[bytes, SecretKey]:
        """Generates a WireHeader-tagged hybrid signature keypair (public_key_bytes, SecretKey)."""
        ...

    def sign(self, secret_key: SecretKey, message: bytes) -> bytes:
        """Signs message using secret_key under the active hybrid signature policy."""
        ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> str:
        """Verifies signature over message against public_key, returning the authenticated suite name."""
        ...

    def seal_envelope(self, public_key: bytes, aad: bytes, plaintext: bytes) -> bytes:
        """Seals plaintext inside a Hybrid Post-Quantum AEAD Envelope (KEM + HKDF-SHA384 + AEAD)."""
        ...

    def open_envelope(self, secret_key: SecretKey, aad: bytes, envelope: bytes) -> bytes:
        """Opens and authenticates a Hybrid Post-Quantum AEAD Envelope."""
        ...

    @staticmethod
    def inspect_envelope(envelope: bytes) -> "EnvelopeMetadata":
        """Inspects a Version 1 or Version 2 envelope header without decrypting or accessing secret keys."""
        ...

    def needs_migration(
        self, envelope: bytes, keyset: Optional["KemKeySet"] = None
    ) -> bool:
        """Returns True if envelope is Version 1, uses a non-active suite, or targets a non-primary KeyId."""
        ...

    def seal_envelope_with_keyset(
        self, keyset: "KemKeySet", aad: bytes, plaintext: bytes
    ) -> bytes:
        """Seals plaintext into a Version 2 envelope tagged with keyset's active primary KeyId."""
        ...

    def open_envelope_with_keyset(
        self, keyset: "KemKeySet", aad: bytes, envelope: bytes
    ) -> bytes:
        """Opens a Version 1 or Version 2 envelope by automatically resolving its key from keyset."""
        ...

    def re_seal_envelope(
        self, keyset: "KemKeySet", aad: bytes, envelope: bytes
    ) -> Tuple[bytes, bool]:
        """Idempotently migrates an envelope to the active policy suite and primary key, returning (envelope, was_migrated)."""
        ...

    def sign_with_keyset(self, keyset: "SigningKeySet", message: bytes) -> bytes:
        """Signs message using keyset's active Primary key, emitting a Version 2 KeyId-tagged signature."""
        ...

    def verify_with_trust_bundle(
        self, trust_bundle_json: str, message: bytes, signature: bytes
    ) -> Tuple[str, str]:
        """Verifies a Version 2 signature against a JSON PublicTrustBundle, returning (suite_name, key_id_hex)."""
        ...

    def issue_token_with_keyset(self, keyset: "SigningKeySet", payload: bytes) -> str:
        """Issues a URL-safe 3-part PQC compact token (CS-PQC+JWT) signed by keyset's active Primary key."""
        ...

    def verify_token_with_trust_bundle(
        self,
        trust_bundle_json: str,
        token: str,
        now_unix: Optional[int] = None,
        expected_issuer: Optional[str] = None,
        expected_audience: Optional[str] = None,
    ) -> Tuple[bytes, str, str]:
        """Verifies a PQC compact token against a JSON PublicTrustBundle and optional exp/nbf/iat/iss/aud claims."""
        ...

    def re_seal_from_legacy_rsa_oaep(
        self,
        algorithm: str,
        pkcs8_der_sk: bytes,
        legacy_ciphertext: bytes,
        target_keyset: "KemKeySet",
        target_aad: bytes,
        oaep_label: Optional[bytes] = None,
    ) -> bytes:
        """Unwraps a legacy RSA-OAEP ciphertext in zeroized RAM and re-seals directly into a Version 2 PQC envelope."""
        ...

    def verify_legacy_transition(
        self, algorithm: str, public_key: bytes, message: bytes, signature: bytes
    ) -> None:
        """Verifies a historical RSA/ECDSA signature when allow_legacy_transition_verify is enabled."""
        ...


class EnvelopeMetadata:
    """Non-sensitive metadata inspected from a CrypShift Version 1 or Version 2 envelope."""

    @property
    def version(self) -> int: ...

    @property
    def kem_suite(self) -> str: ...

    @property
    def aead_suite(self) -> str: ...

    @property
    def key_id(self) -> Optional[str]: ...

    def __repr__(self) -> str: ...


class KemKeySet:
    """Multi-key KEM lifecycle container managing Primary, DecryptOnly, and Revoked keys in zeroizing Rust memory."""

    def __init__(self) -> None: ...
    def generate_and_set_primary(self, engine: PolicyEngine) -> str: ...
    def promote_primary(self, key_id: str) -> None: ...
    def demote_to_decrypt_only(self, key_id: str) -> None: ...
    def revoke(self, key_id: str) -> None: ...

    @property
    def primary_key_id(self) -> Optional[str]: ...

    def status(self, key_id: str) -> Optional[str]: ...
    def public_key(self, key_id: str) -> bytes: ...
    def list_keys(self) -> List[Tuple[str, str, str]]: ...
    def to_sealed_bytes(self, kek: bytes) -> bytes: ...
    @staticmethod
    def from_sealed_bytes(sealed: bytes, kek: bytes) -> "KemKeySet": ...
    def save_sealed(self, path: str, kek: bytes) -> None: ...
    @staticmethod
    def load_sealed(path: str, kek: bytes) -> "KemKeySet": ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...


class SigningKeySet:
    """Multi-key digital signature container managing Primary, VerifyOnly, and Revoked keys in zeroizing Rust memory."""

    def __init__(self) -> None: ...
    def generate_and_set_primary(self, engine: PolicyEngine) -> str: ...
    def revoke(self, key_id: str) -> None: ...

    @property
    def primary_key_id(self) -> Optional[str]: ...

    def status(self, key_id: str) -> Optional[str]: ...
    def export_public_trust_bundle_json(self) -> str: ...
    def to_sealed_bytes(self, kek: bytes) -> bytes: ...
    @staticmethod
    def from_sealed_bytes(sealed: bytes, kek: bytes) -> "SigningKeySet": ...
    def save_sealed(self, path: str, kek: bytes) -> None: ...
    @staticmethod
    def load_sealed(path: str, kek: bytes) -> "SigningKeySet": ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...

