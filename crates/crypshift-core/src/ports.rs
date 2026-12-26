//! @title CrypShift Hexagonal Cryptographic Ports
//! @author CrypShift Contributors
//! @notice Defines outbound hexagonal port traits isolating the domain from concrete cryptographic backends and key-custody providers.
//! @dev Separates zero-allocation stack `*_into` operations from ergonomic heap-returning convenience methods.

use crate::error::CryptoError;
use crate::secret::{SecretBytes, SecretVec, SharedSecret};
use crate::suite::{AeadSuite, KemSuite, SigSuite};

/// @title KemPort
/// @notice Outbound hexagonal port for Hybrid and Classical Key Encapsulation Mechanisms.
/// @dev Implementors must validate exact buffer sizes and wipe intermediate stack secrets immediately after combiner execution.
pub trait KemPort: Send + Sync {
    /// @notice Returns the static identifier of the underlying cryptographic provider.
    /// @dev Used for audit logging, diagnostics, and differential verification harnesses.
    /// @return Static string slice such as `"aws-lc-rs"` or `"rustcrypto"`.
    fn backend_name(&self) -> &'static str;

    /// @notice Generates a KEM keypair directly into caller-allocated public and secret buffers.
    /// @dev `pk_out` must equal `suite.public_key_len()` and `sk_out` must equal `suite.secret_key_len()`.
    /// @param suite Target `KemSuite` governing key generation.
    /// @param pk_out Mutable destination slice receiving the raw public encapsulation key.
    /// @param sk_out Mutable destination slice receiving the raw secret decapsulation key.
    /// @return `Ok(())` on success, or `Err(CryptoError)` on length mismatch or CSPRNG failure.
    fn kem_keygen_into(
        &self,
        suite: KemSuite,
        pk_out: &mut [u8],
        sk_out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// @notice Encapsulates a fresh 32-byte `SharedSecret` against `public_key` into pre-allocated buffers.
    /// @dev Performs zero heap allocations inside the hybrid SHA3-256 cascade combiner.
    /// @param suite Target `KemSuite` governing encapsulation.
    /// @param public_key Recipient raw public encapsulation key slice.
    /// @param ct_out Mutable destination slice of length `suite.ciphertext_len()` receiving the ciphertext.
    /// @param ss_out Mutable destination `SharedSecret` receiving the derived 32-byte shared secret.
    /// @return `Ok(())` on success, or `Err(CryptoError)` if `public_key` is malformed or non-contributory.
    fn encapsulate_into(
        &self,
        suite: KemSuite,
        public_key: &[u8],
        ct_out: &mut [u8],
        ss_out: &mut SharedSecret,
    ) -> Result<(), CryptoError>;

    /// @notice Decapsulates `ciphertext` using `secret_key` directly into `ss_out`.
    /// @dev Rejects low-order X25519 points and delegates ML-KEM implicit rejection per FIPS 203.
    /// @param suite Target `KemSuite` governing decapsulation.
    /// @param secret_key Recipient raw secret decapsulation key slice.
    /// @param ciphertext Raw KEM ciphertext slice of length `suite.ciphertext_len()`.
    /// @param ss_out Mutable destination `SharedSecret` receiving the recovered 32-byte shared secret.
    /// @return `Ok(())` on success, or `Err(CryptoError)` on structural or decapsulation failure.
    fn decapsulate_into(
        &self,
        suite: KemSuite,
        secret_key: &[u8],
        ciphertext: &[u8],
        ss_out: &mut SharedSecret,
    ) -> Result<(), CryptoError>;

    /// @notice Ergonomic wrapper allocating `(public_key, SecretVec)` and delegating to `kem_keygen_into`.
    /// @dev Returned secret key is wrapped in `SecretVec` to guarantee zeroization on drop.
    /// @param suite Target `KemSuite` governing key generation.
    /// @return Tuple `(Vec<u8>, SecretVec)` containing the public key and zeroizing secret key.
    fn kem_keygen(&self, suite: KemSuite) -> Result<(Vec<u8>, SecretVec), CryptoError> {
        let mut pk = vec![0u8; suite.public_key_len()];
        let mut sk = SecretVec::zeroed(suite.secret_key_len());
        self.kem_keygen_into(suite, &mut pk, sk.as_mut_slice())?;
        Ok((pk, sk))
    }

    /// @notice Ergonomic wrapper allocating ciphertext and delegating to `encapsulate_into`.
    /// @dev Returned shared secret is wrapped in `SharedSecret` (`SecretBytes<32>`).
    /// @param suite Target `KemSuite` governing encapsulation.
    /// @param public_key Recipient raw public key slice.
    /// @return Tuple `(Vec<u8>, SharedSecret)` containing ciphertext bytes and zeroizing shared secret.
    fn encapsulate(
        &self,
        suite: KemSuite,
        public_key: &[u8],
    ) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
        let mut ct = vec![0u8; suite.ciphertext_len()];
        let mut ss = SharedSecret::zeroed();
        self.encapsulate_into(suite, public_key, &mut ct, &mut ss)?;
        Ok((ct, ss))
    }

    /// @notice Ergonomic wrapper returning a zeroizing `SharedSecret` via `decapsulate_into`.
    /// @dev Allocates no heap buffers for the output secret (`SharedSecret` is stack-resident).
    /// @param suite Target `KemSuite` governing decapsulation.
    /// @param secret_key Recipient raw secret key slice.
    /// @param ciphertext Raw KEM ciphertext slice.
    /// @return Recovered `SharedSecret` on success, or `Err(CryptoError)`.
    fn decapsulate(
        &self,
        suite: KemSuite,
        secret_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<SharedSecret, CryptoError> {
        let mut ss = SharedSecret::zeroed();
        self.decapsulate_into(suite, secret_key, ciphertext, &mut ss)?;
        Ok(ss)
    }
}

/// @title SignaturePort
/// @notice Outbound hexagonal port for Hybrid and Classical Digital Signature schemes.
/// @dev Enforces key-bound domain separation and dual `AND` verification across classical and PQC components.
pub trait SignaturePort: Send + Sync {
    /// @notice Generates a new signing keypair directly into pre-allocated public key and seed buffers.
    /// @dev `pk_out` must equal `suite.public_key_len()` and `sk_out` must equal `suite.secret_key_len()`.
    /// @param suite Target `SigSuite` governing key generation.
    /// @param pk_out Mutable destination slice receiving the concatenated public verification key.
    /// @param sk_out Mutable destination slice receiving the secret signing seed.
    /// @return `Ok(())` on success, or `Err(CryptoError)` on length mismatch or CSPRNG failure.
    fn sig_keygen_into(
        &self,
        suite: SigSuite,
        pk_out: &mut [u8],
        sk_out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// @notice Deterministically derives the public verification key from a caller-supplied secret seed.
    /// @dev Follows RFC 8032 (first 32 bytes) and FIPS 204 `ML-DSA.KeyGen_internal` (next 32 bytes) for reproducible cross-backend equivalence.
    /// @param suite Target `SigSuite` governing derivation.
    /// @param seed Input secret seed slice (`64` bytes for hybrid, `32` bytes for classical).
    /// @param pk_out Mutable destination slice receiving the derived public verification key.
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn sig_public_key_from_seed_into(
        &self,
        suite: SigSuite,
        seed: &[u8],
        pk_out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// @notice Signs `message` using `secret_key` directly into `sig_out` without heap allocation in representative pre-hashing.
    /// @dev Computes the 120-byte `compute_hybrid_sig_representative` on the stack and signs with all active components.
    /// @param suite Target `SigSuite` governing signature generation.
    /// @param secret_key Secret signing seed slice.
    /// @param message Arbitrary-length message payload to authenticate.
    /// @param sig_out Mutable destination slice of length `suite.signature_len()`.
    /// @return `Ok(())` on success, or `Err(CryptoError)`.
    fn sign_into(
        &self,
        suite: SigSuite,
        secret_key: &[u8],
        message: &[u8],
        sig_out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// @notice Verifies `signature` over `message` against `public_key`.
    /// @dev Evaluates both classical and PQC verifiers and requires logical `AND` (`valid_classical & valid_pqc`).
    /// @param suite Target `SigSuite` governing verification.
    /// @param public_key Raw concatenated public verification key slice.
    /// @param message Arbitrary-length message payload being authenticated.
    /// @param signature Raw concatenated signature slice.
    /// @return `Ok(())` iff every component signature is valid, otherwise `Err(CryptoError::VerificationFailed)`.
    /// @custom:security Non-short-circuiting boolean conjunction ensures neither component can be bypassed.
    fn verify(
        &self,
        suite: SigSuite,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;

    /// @notice Ergonomic wrapper returning `(public_key, SecretVec)` via `sig_keygen_into`.
    /// @dev Secret seed is wrapped in `SecretVec` for automatic zeroization on drop.
    /// @param suite Target `SigSuite` governing key generation.
    /// @return Tuple `(Vec<u8>, SecretVec)` on success, or `Err(CryptoError)`.
    fn sig_keygen(&self, suite: SigSuite) -> Result<(Vec<u8>, SecretVec), CryptoError> {
        let mut pk = vec![0u8; suite.public_key_len()];
        let mut sk = SecretVec::zeroed(suite.secret_key_len());
        self.sig_keygen_into(suite, &mut pk, sk.as_mut_slice())?;
        Ok((pk, sk))
    }

    /// @notice Ergonomic wrapper allocating the signature vector and delegating to `sign_into`.
    /// @dev Output signature bytes are public protocol artifacts.
    /// @param suite Target `SigSuite` governing signing.
    /// @param secret_key Secret signing seed slice.
    /// @param message Message payload to sign.
    /// @return Signature byte vector on success, or `Err(CryptoError)`.
    fn sign(
        &self,
        suite: SigSuite,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut sig = vec![0u8; suite.signature_len()];
        self.sign_into(suite, secret_key, message, &mut sig)?;
        Ok(sig)
    }

    /// @notice Signs raw message bytes directly under pure PKIX algorithms (`MlDsa65`, `MlDsa87`, `ClassicalEd25519`)
    ///         without CrypShift wire-representative pre-hashing, for RFC 5280 / RFC 8032 / RFC 9881 X.509 certificates.
    fn sign_raw_pkix(
        &self,
        suite: SigSuite,
        secret_key: &[u8],
        raw_message: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    /// @notice Verifies a raw un-prehashed signature (`MlDsa65`, `MlDsa87`, `ClassicalEd25519`) for RFC 5280 / RFC 9881
    ///         X.509 certificates and official NIST FIPS 204 / Wycheproof test vectors.
    fn verify_raw_pkix(
        &self,
        suite: SigSuite,
        public_key: &[u8],
        raw_message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;
}

/// @title AeadPort
/// @notice Outbound hexagonal port for Authenticated Encryption with Associated Data (AEAD).
/// @dev Standardizes 256-bit keys, 96-bit nonces, and 128-bit authentication tags across backends.
pub trait AeadPort: Send + Sync {
    /// @notice Encrypts and authenticates `plaintext` together with `aad`.
    /// @dev Appends the 16-byte authentication tag immediately after the encrypted ciphertext bytes.
    /// @param suite Target `AeadSuite` (`Aes256Gcm` or `ChaCha20Poly1305`).
    /// @param key Zeroizing 256-bit symmetric key.
    /// @param nonce Unique 96-bit (12-byte) nonce for this `(key, message)` pair.
    /// @param aad Associated data authenticated in clear text (e.g. wire headers and context metadata).
    /// @param plaintext Secret payload bytes to encrypt.
    /// @return `Vec<u8>` containing `ciphertext || tag`, or `Err(CryptoError)`.
    fn seal(
        &self,
        suite: AeadSuite,
        key: &SecretBytes<32>,
        nonce: &[u8; AeadSuite::NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    /// @notice Verifies authentication tag and decrypts `ciphertext_and_tag` into a zeroizing `SecretVec`.
    /// @dev Wipes intermediate decryption buffers if tag verification fails and returns `CryptoError::DecapsulationFailed`.
    /// @param suite Target `AeadSuite` (`Aes256Gcm` or `ChaCha20Poly1305`).
    /// @param key Zeroizing 256-bit symmetric key.
    /// @param nonce 96-bit (12-byte) nonce transmitted with the ciphertext.
    /// @param aad Associated data expected to match sealing context.
    /// @param ciphertext_and_tag Encrypted payload suffixed with its 16-byte authentication tag.
    /// @return Zeroizing `SecretVec` holding verified plaintext, or `Err(CryptoError::DecapsulationFailed)`.
    fn open(
        &self,
        suite: AeadSuite,
        key: &SecretBytes<32>,
        nonce: &[u8; AeadSuite::NONCE_LEN],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<SecretVec, CryptoError>;
}

/// @title CryptoBackend
/// @notice Composite outbound trait uniting `KemPort`, `SignaturePort`, and `AeadPort`.
/// @dev Blanket-implemented for every thread-safe adapter implementing all three cryptographic ports.
pub trait CryptoBackend: KemPort + SignaturePort + AeadPort + core::fmt::Debug {}

impl<T> CryptoBackend for T where T: KemPort + SignaturePort + AeadPort + core::fmt::Debug {}

/// @title KeyCustodyPort
/// @notice Hexagonal extension port abstracting secret key storage and scoped key usage.
/// @dev In-process implementations include `InMemoryKeyStore` and `PersistentSealedVault`; external HSM and Cloud KMS providers integrate via `KmsWrapPort`.
/// @custom:security Exposes secret material only inside scoped closures (`with_secret_key`) to prevent uncontrolled secret cloning.
pub trait KeyCustodyPort: Send + Sync {
    /// @notice Registers or rotates secret key material under `key_id`.
    /// @dev Overwriting an existing `key_id` must zeroize the previous secret immediately.
    /// @param key_id Logical non-empty key identifier.
    /// @param secret Zeroizing `SecretVec` key material.
    /// @return `Ok(())` on success, or `Err(CryptoError::InvalidKey)` if `key_id` is invalid.
    fn store_secret_key(&mut self, key_id: &str, secret: SecretVec) -> Result<(), CryptoError>;

    /// @notice Executes `op` with borrowed read-only access to the secret key identified by `key_id`.
    /// @dev Prevents raw secret ownership from escaping the custody boundary.
    /// @param key_id Logical identifier of the stored key.
    /// @param op Closure consuming `&[u8]` inside the custody scope.
    /// @return Result produced by `op`, or `Err(CryptoError::InvalidKey)` if `key_id` is absent.
    fn with_secret_key<R, F>(&self, key_id: &str, op: F) -> Result<R, CryptoError>
    where
        F: FnOnce(&[u8]) -> Result<R, CryptoError>;

    /// @notice Permanently deletes and zeroizes the secret key associated with `key_id`.
    /// @dev Triggers deterministic `ZeroizeOnDrop` on the removed entry.
    /// @param key_id Logical identifier of the key to destroy.
    /// @return `true` if a key was present and destroyed, `false` if not found.
    fn destroy_key(&mut self, key_id: &str) -> bool;
}

/// @title KmsWrapPort
/// @notice Outbound hexagonal port for wrapping and unwrapping 256-bit Key Encryption Keys (KEKs)
///         using external HSMs or Cloud KMS providers (AWS KMS, GCP Cloud HSM, Azure Key Vault, PKCS#11).
pub trait KmsWrapPort: Send + Sync {
    /// @notice Returns the provider identifier (e.g. `"aws-kms"`, `"pkcs11-hsm"`).
    fn provider_name(&self) -> &'static str;

    /// @notice Wraps a plaintext 256-bit data KEK using an external master key reference.
    fn wrap_kek(&self, kek: &SecretBytes<32>) -> Result<Vec<u8>, CryptoError>;

    /// @notice Unwraps an encrypted KEK blob back into a zeroizing `SecretBytes<32>`.
    fn unwrap_kek(&self, wrapped_kek: &[u8]) -> Result<SecretBytes<32>, CryptoError>;
}
