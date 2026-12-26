//! @title CrypShift Zeroizing Secret Memory Containers
//! @author CrypShift Contributors
//! @notice Provides stack-allocated and heap-allocated secret byte containers with mandatory zeroization on drop.
//! @dev Wraps raw secret buffers to enforce constant-time equality (`subtle::ConstantTimeEq`) and redacted `Debug` formatting.
//! @custom:security Prohibits implicit `Copy`, `Serialize`, and unredacted logging of key material.

use core::fmt;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// @title SecretBytes
/// @notice Fixed-size stack-allocated secret byte array of `N` bytes.
/// @dev Automatically wipes its stack memory with zeros when dropped via `ZeroizeOnDrop`.
/// @custom:security Constant-time comparison and redacted `Debug` output (`SecretBytes<N>([REDACTED])`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// @notice Initializes a zero-filled `SecretBytes<N>` buffer on the stack.
    /// @dev Usable in `const` contexts and hot-path stack pre-allocation without heap traffic.
    /// @return Zero-initialized `SecretBytes<N>` instance.
    #[inline]
    #[must_use]
    pub const fn zeroed() -> Self {
        Self([0u8; N])
    }

    /// @notice Wraps an owned `[u8; N]` array inside a zeroizing container.
    /// @dev Transfers ownership of the fixed-size array into managed zeroize-on-drop storage.
    /// @param bytes Owned fixed-size array of `N` secret bytes.
    /// @return `SecretBytes<N>` containing `bytes`.
    #[inline]
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// @notice Copies secret material from a byte slice after verifying its exact length equals `N`.
    /// @dev Returns `CryptoError::InvalidLength` without allocating if `slice.len() != N`.
    /// @param slice Source byte slice containing secret material.
    /// @param context Static label identifying the caller buffer in error diagnostics.
    /// @return `Ok(SecretBytes<N>)` on exact length match, or `Err(CryptoError::InvalidLength)`.
    pub fn try_from_slice(slice: &[u8], context: &'static str) -> Result<Self, crate::CryptoError> {
        if slice.len() != N {
            return Err(crate::CryptoError::InvalidLength {
                context,
                expected: N,
                actual: slice.len(),
            });
        }
        let mut out = Self::zeroed();
        out.0.copy_from_slice(slice);
        Ok(out)
    }

    /// @notice Borrows the underlying fixed-size byte array.
    /// @dev Read-only access; caller must not copy secret bytes into non-zeroizing storage.
    /// @return Shared reference `&[u8; N]`.
    #[inline]
    #[must_use]
    pub const fn as_array(&self) -> &[u8; N] {
        &self.0
    }

    /// @notice Borrows the underlying secret bytes as a slice.
    /// @dev Read-only slice view of length `N`.
    /// @return Shared slice `&[u8]`.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// @notice Mutably borrows the underlying secret slice for zero-allocation hot-path writes.
    /// @dev Allows cryptographic primitives to write directly into zeroized stack storage.
    /// @return Mutable slice `&mut [u8]`.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// @notice Mutably borrows the underlying fixed-size byte array.
    /// @dev Useful when interfacing with Rust APIs requiring `&mut [u8; N]`.
    /// @return Mutable array reference `&mut [u8; N]`.
    #[inline]
    pub fn as_mut_array(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> ConstantTimeEq for SecretBytes<N> {
    /// @notice Compares two `SecretBytes<N>` instances in constant time.
    /// @dev Delegates to `subtle::ConstantTimeEq` over `[u8; N]`.
    /// @param other Right-hand secret buffer to compare against.
    /// @return `subtle::Choice` equal to `1` iff all `N` bytes match.
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    /// @notice Constant-time equality predicate for `SecretBytes<N>`.
    /// @dev Converts `ConstantTimeEq::ct_eq` into `bool` without early-exit branching.
    /// @param other Right-hand secret buffer to compare against.
    /// @return `true` if buffers are identical, `false` otherwise.
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    /// @notice Formats `SecretBytes<N>` with mandatory secret redaction.
    /// @dev Never writes secret byte values to the formatter stream.
    /// @param f Destination formatter.
    /// @return Formatting result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

/// @title SecretVec
/// @notice Variable-length heap-allocated secret buffer with mandatory zeroization on drop.
/// @dev Used at dynamic policy, key-custody, and FFI boundaries where algorithm suite sizes are runtime-selected.
/// @custom:security Wipes owned vector contents on drop and compares in constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    /// @notice Takes ownership of a `Vec<u8>` and guarantees zeroization upon drop.
    /// @dev Avoids reallocating `bytes`.
    /// @param bytes Heap vector containing secret material.
    /// @return `SecretVec` wrapping `bytes`.
    #[inline]
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// @notice Allocates a zero-initialized `SecretVec` of `len` bytes.
    /// @dev Pre-sizes exact buffer length for `*_into` key generation and AEAD decryption outputs.
    /// @param len Desired buffer size in bytes.
    /// @return Zero-filled `SecretVec` of length `len`.
    #[inline]
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        Self(vec![0u8; len])
    }

    /// @notice Borrows the secret contents as a read-only byte slice.
    /// @dev Caller must avoid persisting copies outside zeroized containers.
    /// @return Shared slice `&[u8]`.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// @notice Mutably borrows the secret contents as a byte slice.
    /// @dev Enables in-place population by cryptographic ports.
    /// @return Mutable slice `&mut [u8]`.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// @notice Returns the byte length of the secret buffer.
    /// @dev Constant-time metadata read.
    /// @return Length in bytes.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// @notice Checks whether the secret buffer has zero length.
    /// @dev Constant-time metadata check.
    /// @return `true` if `len() == 0`, `false` otherwise.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl ConstantTimeEq for SecretVec {
    /// @notice Compares two `SecretVec` buffers in constant time when lengths match.
    /// @dev Delegates to `subtle::ConstantTimeEq` for `[u8]`.
    /// @param other Right-hand `SecretVec` to compare against.
    /// @return `subtle::Choice` indicating equality.
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

impl PartialEq for SecretVec {
    /// @notice Constant-time equality predicate for `SecretVec`.
    /// @dev Evaluates `self.ct_eq(other)`.
    /// @param other Right-hand `SecretVec` to compare against.
    /// @return `true` if equal in length and contents, `false` otherwise.
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SecretVec {}

impl fmt::Debug for SecretVec {
    /// @notice Formats `SecretVec` displaying only byte length while redacting contents.
    /// @dev Prevents secret leakage in panic messages, traces, or debug logs.
    /// @param f Destination formatter.
    /// @return Formatting result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec(len={}, [REDACTED])", self.0.len())
    }
}

/// @title SharedSecret
/// @notice Canonical 32-byte (256-bit) hybrid or post-quantum KEM shared secret.
/// @dev Type alias over `SecretBytes<32>` enforcing zeroization on drop and constant-time comparison.
pub type SharedSecret = SecretBytes<32>;
