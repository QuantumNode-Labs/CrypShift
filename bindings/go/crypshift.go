// Package crypshift provides idiomatic Go bindings for the CrypShift
// Shift-Left Post-Quantum Crypto-Agility SDK via C-ABI (cgo).
//
// All C-allocated buffers are automatically copied into Go slices and scrubbed
// in-place via crypshift_buffer_free_zeroize using defer.
package crypshift

/*
#cgo CFLAGS: -I${SRCDIR}/../../crates/crypshift-ffi/include
#cgo LDFLAGS: -L${SRCDIR}/../../target/debug -L${SRCDIR}/../../target/release -lcrypshift_ffi
#include <stdlib.h>
#include "crypshift.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"unsafe"
)

var (
	ErrNullPointer     = errors.New("crypshift: null pointer")
	ErrInvalidPolicy   = errors.New("crypshift: invalid policy syntax or schema")
	ErrPolicyViolation = errors.New("crypshift: shift-left policy violation or disallowed suite")
	ErrCryptoFailure   = errors.New("crypshift: cryptographic verification or decapsulation failed")
	ErrInvalidUTF8     = errors.New("crypshift: invalid UTF-8 string")
	ErrInternalPanic   = errors.New("crypshift: internal FFI panic intercepted")
)

func statusToError(st C.CrypShiftStatus) error {
	switch st {
	case C.CRYPSHIFT_OK:
		return nil
	case C.CRYPSHIFT_ERR_NULL_PTR:
		return ErrNullPointer
	case C.CRYPSHIFT_ERR_INVALID_POLICY:
		return ErrInvalidPolicy
	case C.CRYPSHIFT_ERR_POLICY_VIOLATION:
		return ErrPolicyViolation
	case C.CRYPSHIFT_ERR_CRYPTO_FAILURE:
		return ErrCryptoFailure
	case C.CRYPSHIFT_ERR_INVALID_UTF8:
		return ErrInvalidUTF8
	case C.CRYPSHIFT_ERR_INTERNAL_PANIC:
		return ErrInternalPanic
	default:
		return fmt.Errorf("crypshift: unknown status code %d", int(st))
	}
}

func takeAndZeroizeBuffer(buf *C.CrypShiftBuffer) []byte {
	defer C.crypshift_buffer_free_zeroize(buf)
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func slicePtrAndLen(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

// ZeroizeBytes overwrites a Go byte slice in place with zeros.
func ZeroizeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Engine wraps a thread-safe CrypShift PolicyEngine handle.
// Callers must call Close() when the engine is no longer needed.
type Engine struct {
	ptr *C.CrypShiftEngine
}

// NewDefaultEngine initializes an Engine using the default NIST Category 3 Hybrid policy.
func NewDefaultEngine() (*Engine, error) {
	var ptr *C.CrypShiftEngine
	if err := statusToError(C.crypshift_engine_new_default(&ptr)); err != nil {
		return nil, err
	}
	return &Engine{ptr: ptr}, nil
}

// NewEngineFromYAML parses, Shift-Left validates, and constructs an Engine from YAML.
func NewEngineFromYAML(yamlPolicy string) (*Engine, error) {
	cStr := C.CString(yamlPolicy)
	defer C.free(unsafe.Pointer(cStr))
	var ptr *C.CrypShiftEngine
	if err := statusToError(C.crypshift_engine_from_yaml(cStr, &ptr)); err != nil {
		return nil, err
	}
	return &Engine{ptr: ptr}, nil
}

// NewEngineFromJSON parses, Shift-Left validates, and constructs an Engine from JSON.
func NewEngineFromJSON(jsonPolicy string) (*Engine, error) {
	cStr := C.CString(jsonPolicy)
	defer C.free(unsafe.Pointer(cStr))
	var ptr *C.CrypShiftEngine
	if err := statusToError(C.crypshift_engine_from_json(cStr, &ptr)); err != nil {
		return nil, err
	}
	return &Engine{ptr: ptr}, nil
}

// ReloadYAML atomically hot-reloads a replacement YAML policy without downtime.
func (e *Engine) ReloadYAML(yamlPolicy string) error {
	if e == nil || e.ptr == nil {
		return ErrNullPointer
	}
	cStr := C.CString(yamlPolicy)
	defer C.free(unsafe.Pointer(cStr))
	return statusToError(C.crypshift_engine_reload_yaml(e.ptr, cStr))
}

// Close releases the underlying native CrypShiftEngine handle.
func (e *Engine) Close() {
	if e != nil && e.ptr != nil {
		C.crypshift_engine_free(e.ptr)
		e.ptr = nil
	}
}

// GenerateKemKeypair generates a WireHeader-tagged hybrid KEM (publicKey, secretKey) pair.
func (e *Engine) GenerateKemKeypair() ([]byte, []byte, error) {
	if e == nil || e.ptr == nil {
		return nil, nil, ErrNullPointer
	}
	var pkBuf, skBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_kem_keygen(e.ptr, &pkBuf, &skBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&pkBuf)
		C.crypshift_buffer_free_zeroize(&skBuf)
		return nil, nil, err
	}
	return takeAndZeroizeBuffer(&pkBuf), takeAndZeroizeBuffer(&skBuf), nil
}

// Encapsulate encapsulates a 32-byte shared secret to recipientPK, returning (ciphertext, sharedSecret).
func (e *Engine) Encapsulate(recipientPK []byte) ([]byte, []byte, error) {
	if e == nil || e.ptr == nil {
		return nil, nil, ErrNullPointer
	}
	pkPtr, pkLen := slicePtrAndLen(recipientPK)
	var ctBuf, ssBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_kem_encapsulate(e.ptr, pkPtr, pkLen, &ctBuf, &ssBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&ctBuf)
		C.crypshift_buffer_free_zeroize(&ssBuf)
		return nil, nil, err
	}
	return takeAndZeroizeBuffer(&ctBuf), takeAndZeroizeBuffer(&ssBuf), nil
}

// Decapsulate recovers the 32-byte shared secret from ciphertext using secretKey.
func (e *Engine) Decapsulate(secretKey, ciphertext []byte) ([]byte, error) {
	if e == nil || e.ptr == nil {
		return nil, ErrNullPointer
	}
	skPtr, skLen := slicePtrAndLen(secretKey)
	ctPtr, ctLen := slicePtrAndLen(ciphertext)
	var ssBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_kem_decapsulate(e.ptr, skPtr, skLen, ctPtr, ctLen, &ssBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&ssBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&ssBuf), nil
}

// GenerateSigningKeypair generates a WireHeader-tagged hybrid signature (publicKey, secretKey) pair.
func (e *Engine) GenerateSigningKeypair() ([]byte, []byte, error) {
	if e == nil || e.ptr == nil {
		return nil, nil, ErrNullPointer
	}
	var pkBuf, skBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_sig_keygen(e.ptr, &pkBuf, &skBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&pkBuf)
		C.crypshift_buffer_free_zeroize(&skBuf)
		return nil, nil, err
	}
	return takeAndZeroizeBuffer(&pkBuf), takeAndZeroizeBuffer(&skBuf), nil
}

// Sign signs message using a WireHeader-tagged secretKey.
func (e *Engine) Sign(secretKey, message []byte) ([]byte, error) {
	if e == nil || e.ptr == nil {
		return nil, ErrNullPointer
	}
	skPtr, skLen := slicePtrAndLen(secretKey)
	msgPtr, msgLen := slicePtrAndLen(message)
	var sigBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_sign(e.ptr, skPtr, skLen, msgPtr, msgLen, &sigBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&sigBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&sigBuf), nil
}

// Verify verifies signature over message against publicKey under the active policy.
func (e *Engine) Verify(publicKey, message, signature []byte) error {
	if e == nil || e.ptr == nil {
		return ErrNullPointer
	}
	pkPtr, pkLen := slicePtrAndLen(publicKey)
	msgPtr, msgLen := slicePtrAndLen(message)
	sigPtr, sigLen := slicePtrAndLen(signature)
	return statusToError(C.crypshift_verify(e.ptr, pkPtr, pkLen, msgPtr, msgLen, sigPtr, sigLen))
}

// SealEnvelope encrypts and authenticates plaintext inside a Hybrid PQC AEAD Envelope.
func (e *Engine) SealEnvelope(recipientPK, aad, plaintext []byte) ([]byte, error) {
	if e == nil || e.ptr == nil {
		return nil, ErrNullPointer
	}
	pkPtr, pkLen := slicePtrAndLen(recipientPK)
	aadPtr, aadLen := slicePtrAndLen(aad)
	ptPtr, ptLen := slicePtrAndLen(plaintext)
	var envBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_seal_envelope(e.ptr, pkPtr, pkLen, aadPtr, aadLen, ptPtr, ptLen, &envBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&envBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&envBuf), nil
}

// OpenEnvelope opens and authenticates a Hybrid PQC AEAD Envelope.
func (e *Engine) OpenEnvelope(secretKey, aad, envelope []byte) ([]byte, error) {
	if e == nil || e.ptr == nil {
		return nil, ErrNullPointer
	}
	skPtr, skLen := slicePtrAndLen(secretKey)
	aadPtr, aadLen := slicePtrAndLen(aad)
	envPtr, envLen := slicePtrAndLen(envelope)
	var ptBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_open_envelope(e.ptr, skPtr, skLen, aadPtr, aadLen, envPtr, envLen, &ptBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&ptBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&ptBuf), nil
}

// KemKeySet wraps a native CrypShift multi-key KEM container for zero-downtime key rotation and migration.
// Callers must call Close() when the keyset is no longer needed.
type KemKeySet struct {
	ptr *C.CrypShiftKemKeySet
}

// NewKemKeySet allocates an empty KemKeySet handle.
func NewKemKeySet() (*KemKeySet, error) {
	var ptr *C.CrypShiftKemKeySet
	if err := statusToError(C.crypshift_kem_keyset_new(&ptr)); err != nil {
		return nil, err
	}
	return &KemKeySet{ptr: ptr}, nil
}

// Close releases the underlying native KemKeySet handle and zeroizes all secret keys in RAM.
func (ks *KemKeySet) Close() {
	if ks != nil && ks.ptr != nil {
		C.crypshift_kem_keyset_free(ks.ptr)
		ks.ptr = nil
	}
}

// GenerateAndSetPrimary generates a new KEM keypair under eng's active policy, promotes it to Primary,
// demotes any previous Primary key to DecryptOnly, and returns its 16-character hex KeyId.
func (ks *KemKeySet) GenerateAndSetPrimary(eng *Engine) (string, error) {
	if ks == nil || ks.ptr == nil || eng == nil || eng.ptr == nil {
		return "", ErrNullPointer
	}
	var kidBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_kem_keyset_generate_primary(ks.ptr, eng.ptr, &kidBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&kidBuf)
		return "", err
	}
	return string(takeAndZeroizeBuffer(&kidBuf)), nil
}

// Revoke permanently revokes keyIDHex inside ks and immediately zeroizes its secret key bytes.
func (ks *KemKeySet) Revoke(keyIDHex string) error {
	if ks == nil || ks.ptr == nil {
		return ErrNullPointer
	}
	cStr := C.CString(keyIDHex)
	defer C.free(unsafe.Pointer(cStr))
	return statusToError(C.crypshift_kem_keyset_revoke(ks.ptr, cStr))
}

// NeedsMigration reports whether envelope should be migrated under e's active policy and optional keyset.
func (e *Engine) NeedsMigration(ks *KemKeySet, envelope []byte) (bool, error) {
	if e == nil || e.ptr == nil {
		return false, ErrNullPointer
	}
	var ksPtr *C.CrypShiftKemKeySet
	if ks != nil {
		ksPtr = ks.ptr
	}
	envPtr, envLen := slicePtrAndLen(envelope)
	var flag C.uint8_t
	if err := statusToError(C.crypshift_needs_migration(e.ptr, ksPtr, envPtr, envLen, &flag)); err != nil {
		return false, err
	}
	return flag != 0, nil
}

// SealEnvelopeWithKeySet seals plaintext into a Version 2 KeyId-tagged envelope using ks's active Primary key.
func (e *Engine) SealEnvelopeWithKeySet(ks *KemKeySet, aad, plaintext []byte) ([]byte, error) {
	if e == nil || e.ptr == nil || ks == nil || ks.ptr == nil {
		return nil, ErrNullPointer
	}
	aadPtr, aadLen := slicePtrAndLen(aad)
	ptPtr, ptLen := slicePtrAndLen(plaintext)
	var envBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_seal_envelope_with_keyset(e.ptr, ks.ptr, aadPtr, aadLen, ptPtr, ptLen, &envBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&envBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&envBuf), nil
}

// OpenEnvelopeWithKeySet opens a Version 1 or Version 2 envelope by automatically resolving its key from ks.
func (e *Engine) OpenEnvelopeWithKeySet(ks *KemKeySet, aad, envelope []byte) ([]byte, error) {
	if e == nil || e.ptr == nil || ks == nil || ks.ptr == nil {
		return nil, ErrNullPointer
	}
	aadPtr, aadLen := slicePtrAndLen(aad)
	envPtr, envLen := slicePtrAndLen(envelope)
	var ptBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_open_envelope_with_keyset(e.ptr, ks.ptr, aadPtr, aadLen, envPtr, envLen, &ptBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&ptBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&ptBuf), nil
}

// ReSealEnvelope idempotently migrates envelope to e's active policy suite and ks's Primary key.
// Returns (resultingEnvelope, wasMigrated, err).
func (e *Engine) ReSealEnvelope(ks *KemKeySet, aad, envelope []byte) ([]byte, bool, error) {
	if e == nil || e.ptr == nil || ks == nil || ks.ptr == nil {
		return nil, false, ErrNullPointer
	}
	aadPtr, aadLen := slicePtrAndLen(aad)
	envPtr, envLen := slicePtrAndLen(envelope)
	var outBuf C.CrypShiftBuffer
	var migrated C.uint8_t
	if err := statusToError(C.crypshift_re_seal_envelope(e.ptr, ks.ptr, aadPtr, aadLen, envPtr, envLen, &outBuf, &migrated)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return nil, false, err
	}
	return takeAndZeroizeBuffer(&outBuf), migrated != 0, nil
}

// ToSealedBytes encrypts ks into CSKS AES-256-GCM bytes using a 32-byte KEK.
func (ks *KemKeySet) ToSealedBytes(kek []byte) ([]byte, error) {
	if ks == nil || ks.ptr == nil {
		return nil, ErrNullPointer
	}
	kekPtr, kekLen := slicePtrAndLen(kek)
	var outBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_kem_keyset_to_sealed_bytes(ks.ptr, kekPtr, kekLen, &outBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&outBuf), nil
}

// KemKeySetFromSealedBytes decrypts and restores a KemKeySet from CSKS AES-256-GCM bytes using a 32-byte KEK.
func KemKeySetFromSealedBytes(sealed, kek []byte) (*KemKeySet, error) {
	sealedPtr, sealedLen := slicePtrAndLen(sealed)
	kekPtr, kekLen := slicePtrAndLen(kek)
	var ptr *C.CrypShiftKemKeySet
	if err := statusToError(C.crypshift_kem_keyset_from_sealed_bytes(sealedPtr, sealedLen, kekPtr, kekLen, &ptr)); err != nil {
		return nil, err
	}
	return &KemKeySet{ptr: ptr}, nil
}

// SigningKeySet wraps a native CrypShift multi-key SigningKeySet for zero-downtime signature rotation.
type SigningKeySet struct {
	ptr *C.CrypShiftSigningKeySet
}

// NewSigningKeySet allocates an empty SigningKeySet handle.
func NewSigningKeySet() (*SigningKeySet, error) {
	var ptr *C.CrypShiftSigningKeySet
	if err := statusToError(C.crypshift_signing_keyset_new(&ptr)); err != nil {
		return nil, err
	}
	return &SigningKeySet{ptr: ptr}, nil
}

// Close releases the underlying native SigningKeySet handle and zeroizes all secret seeds in RAM.
func (sks *SigningKeySet) Close() {
	if sks != nil && sks.ptr != nil {
		C.crypshift_signing_keyset_free(sks.ptr)
		sks.ptr = nil
	}
}

// GenerateAndSetPrimary generates a new signing keypair under eng's active policy and promotes it to Primary.
func (sks *SigningKeySet) GenerateAndSetPrimary(eng *Engine) (string, error) {
	if sks == nil || sks.ptr == nil || eng == nil || eng.ptr == nil {
		return "", ErrNullPointer
	}
	var kidBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_signing_keyset_generate_primary(sks.ptr, eng.ptr, &kidBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&kidBuf)
		return "", err
	}
	return string(takeAndZeroizeBuffer(&kidBuf)), nil
}

// Revoke permanently revokes keyIDHex inside sks and immediately zeroizes its secret seed.
func (sks *SigningKeySet) Revoke(keyIDHex string) error {
	if sks == nil || sks.ptr == nil {
		return ErrNullPointer
	}
	cStr := C.CString(keyIDHex)
	defer C.free(unsafe.Pointer(cStr))
	return statusToError(C.crypshift_signing_keyset_revoke(sks.ptr, cStr))
}

// ExportPublicTrustBundleJSON exports a public-only JSON PublicTrustBundle safe for verifier distribution.
func (sks *SigningKeySet) ExportPublicTrustBundleJSON() (string, error) {
	if sks == nil || sks.ptr == nil {
		return "", ErrNullPointer
	}
	var jsonBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_signing_keyset_export_trust_bundle_json(sks.ptr, &jsonBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&jsonBuf)
		return "", err
	}
	return string(takeAndZeroizeBuffer(&jsonBuf)), nil
}

// ToSealedBytes encrypts sks into CSSK AES-256-GCM bytes using a 32-byte KEK.
func (sks *SigningKeySet) ToSealedBytes(kek []byte) ([]byte, error) {
	if sks == nil || sks.ptr == nil {
		return nil, ErrNullPointer
	}
	kekPtr, kekLen := slicePtrAndLen(kek)
	var outBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_signing_keyset_to_sealed_bytes(sks.ptr, kekPtr, kekLen, &outBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&outBuf), nil
}

// SigningKeySetFromSealedBytes decrypts and restores a SigningKeySet from CSSK AES-256-GCM bytes using a 32-byte KEK.
func SigningKeySetFromSealedBytes(sealed, kek []byte) (*SigningKeySet, error) {
	sealedPtr, sealedLen := slicePtrAndLen(sealed)
	kekPtr, kekLen := slicePtrAndLen(kek)
	var ptr *C.CrypShiftSigningKeySet
	if err := statusToError(C.crypshift_signing_keyset_from_sealed_bytes(sealedPtr, sealedLen, kekPtr, kekLen, &ptr)); err != nil {
		return nil, err
	}
	return &SigningKeySet{ptr: ptr}, nil
}

// SignWithKeySet signs message using sks's active Primary key, returning a Version 2 KeyId-tagged signature.
func (e *Engine) SignWithKeySet(sks *SigningKeySet, message []byte) ([]byte, error) {
	if e == nil || e.ptr == nil || sks == nil || sks.ptr == nil {
		return nil, ErrNullPointer
	}
	msgPtr, msgLen := slicePtrAndLen(message)
	var sigBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_sign_with_keyset(e.ptr, sks.ptr, msgPtr, msgLen, &sigBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&sigBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&sigBuf), nil
}

// VerifyWithTrustBundle verifies a Version 2 signature against a JSON PublicTrustBundle.
func (e *Engine) VerifyWithTrustBundle(trustBundleJSON string, message, signature []byte) error {
	if e == nil || e.ptr == nil {
		return ErrNullPointer
	}
	cBundle := C.CString(trustBundleJSON)
	defer C.free(unsafe.Pointer(cBundle))
	msgPtr, msgLen := slicePtrAndLen(message)
	sigPtr, sigLen := slicePtrAndLen(signature)
	return statusToError(C.crypshift_verify_with_trust_bundle(e.ptr, cBundle, msgPtr, msgLen, sigPtr, sigLen))
}

// ReSealFromLegacyRSAOAEP unwraps a legacy RSA-OAEP ("rsa-oaep-sha256" or "rsa-oaep-sha1") ciphertext
// in zeroizing Rust memory and immediately re-seals it into a Version 2 PQC envelope under targetKS.
func (e *Engine) ReSealFromLegacyRSAOAEP(
	algorithm string,
	pkcs8DerSK, oaepLabel, legacyCiphertext []byte,
	targetKS *KemKeySet,
	targetAAD []byte,
) ([]byte, error) {
	if e == nil || e.ptr == nil || targetKS == nil || targetKS.ptr == nil {
		return nil, ErrNullPointer
	}
	cAlg := C.CString(algorithm)
	defer C.free(unsafe.Pointer(cAlg))
	skPtr, skLen := slicePtrAndLen(pkcs8DerSK)
	var lblPtr *C.uint8_t
	var lblLen C.size_t
	if oaepLabel != nil {
		lblPtr, lblLen = slicePtrAndLen(oaepLabel)
	}
	ctPtr, ctLen := slicePtrAndLen(legacyCiphertext)
	aadPtr, aadLen := slicePtrAndLen(targetAAD)
	var outBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_re_seal_from_legacy_rsa_oaep(
		e.ptr, cAlg, skPtr, skLen, lblPtr, lblLen, ctPtr, ctLen, targetKS.ptr, aadPtr, aadLen, &outBuf,
	)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return nil, err
	}
	return takeAndZeroizeBuffer(&outBuf), nil
}

// TokenValidationOptions specifies optional temporal (exp/nbf/iat), clock skew, and identity (iss/aud) claim requirements.
type TokenValidationOptions struct {
	NowUnix          *uint64
	ExpectedIssuer   string
	ExpectedAudience string
	ClockSkewSecs    uint64
}

// VerifiedToken holds the authenticated payload, signature suite identifier, and 16-hex signer KeyID of a verified compact PQC token.
type VerifiedToken struct {
	Payload []byte
	Suite   string
	KeyID   string
}

// IssueTokenWithKeySet signs payload into a 3-part URL-safe compact PQC token (CS-PQC+JWT).
func (e *Engine) IssueTokenWithKeySet(ks *SigningKeySet, payload []byte) (string, error) {
	if e == nil || e.ptr == nil || ks == nil || ks.ptr == nil {
		return "", ErrNullPointer
	}
	pPtr, pLen := slicePtrAndLen(payload)
	var outBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_issue_token_with_keyset(e.ptr, ks.ptr, pPtr, pLen, &outBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return "", err
	}
	return string(takeAndZeroizeBuffer(&outBuf)), nil
}

// VerifyTokenWithTrustBundleDetailed verifies a compact PQC token against trustBundleJSON and optional claims
// (including ClockSkewSecs) and returns the authenticated Payload, verified Suite, and 16-hex KeyID.
func (e *Engine) VerifyTokenWithTrustBundleDetailed(trustBundleJSON string, token string, opts *TokenValidationOptions) (*VerifiedToken, error) {
	if e == nil || e.ptr == nil {
		return nil, ErrNullPointer
	}
	cTB := C.CString(trustBundleJSON)
	defer C.free(unsafe.Pointer(cTB))
	cTok := C.CString(token)
	defer C.free(unsafe.Pointer(cTok))

	var hasNow C.uint8_t
	var nowVal C.uint64_t
	var skewVal C.uint64_t
	var cIss *C.char
	var cAud *C.char

	if opts != nil {
		if opts.NowUnix != nil {
			hasNow = 1
			nowVal = C.uint64_t(*opts.NowUnix)
		}
		skewVal = C.uint64_t(opts.ClockSkewSecs)
		if opts.ExpectedIssuer != "" {
			cIss = C.CString(opts.ExpectedIssuer)
			defer C.free(unsafe.Pointer(cIss))
		}
		if opts.ExpectedAudience != "" {
			cAud = C.CString(opts.ExpectedAudience)
			defer C.free(unsafe.Pointer(cAud))
		}
	}

	var outPayload C.CrypShiftBuffer
	var outSuite C.CrypShiftBuffer
	var outKid C.CrypShiftBuffer
	if err := statusToError(C.crypshift_verify_token_with_trust_bundle_ex(
		e.ptr, cTB, cTok, hasNow, nowVal, skewVal, cIss, cAud, &outPayload, &outSuite, &outKid,
	)); err != nil {
		C.crypshift_buffer_free_zeroize(&outPayload)
		C.crypshift_buffer_free_zeroize(&outSuite)
		C.crypshift_buffer_free_zeroize(&outKid)
		return nil, err
	}
	return &VerifiedToken{
		Payload: takeAndZeroizeBuffer(&outPayload),
		Suite:   string(takeAndZeroizeBuffer(&outSuite)),
		KeyID:   string(takeAndZeroizeBuffer(&outKid)),
	}, nil
}

// VerifyTokenWithTrustBundle verifies a compact PQC token against trustBundleJSON and optional claims
// (preserving v0.2.0 return signature compatibility while honoring opts.ClockSkewSecs).
func (e *Engine) VerifyTokenWithTrustBundle(trustBundleJSON string, token string, opts *TokenValidationOptions) ([]byte, error) {
	res, err := e.VerifyTokenWithTrustBundleDetailed(trustBundleJSON, token, opts)
	if err != nil {
		return nil, err
	}
	return res.Payload, nil
}

// EnvelopeMetadata contains non-sensitive header fields inspected from a Version 1 or Version 2 CrypShift envelope.
type EnvelopeMetadata struct {
	Version   uint8  `json:"version"`
	KemSuite  string `json:"kem_suite"`
	AeadSuite string `json:"aead_suite"`
	KeyID     string `json:"key_id"`
}

// InspectEnvelope inspects a Version 1 or Version 2 envelope without decrypting or accessing secret keys.
func InspectEnvelope(envelope []byte) (*EnvelopeMetadata, error) {
	envPtr, envLen := slicePtrAndLen(envelope)
	var outBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_inspect_envelope(envPtr, envLen, &outBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return nil, err
	}
	rawJSON := takeAndZeroizeBuffer(&outBuf)
	var meta EnvelopeMetadata
	if err := json.Unmarshal(rawJSON, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// MetricsJSON returns a JSON snapshot of live PQC vs legacy runtime migration telemetry counters.
func (e *Engine) MetricsJSON() (string, error) {
	if e == nil || e.ptr == nil {
		return "", ErrNullPointer
	}
	var outBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_engine_metrics_json(e.ptr, &outBuf)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return "", err
	}
	return string(takeAndZeroizeBuffer(&outBuf)), nil
}

// VerifyLegacyTransition verifies a historical RSA/ECDSA signature strictly when allow_legacy_transition_verify is enabled.
func (e *Engine) VerifyLegacyTransition(algorithm string, publicKey, message, signature []byte) error {
	if e == nil || e.ptr == nil {
		return ErrNullPointer
	}
	cAlg := C.CString(algorithm)
	defer C.free(unsafe.Pointer(cAlg))
	pkPtr, pkLen := slicePtrAndLen(publicKey)
	msgPtr, msgLen := slicePtrAndLen(message)
	sigPtr, sigLen := slicePtrAndLen(signature)
	return statusToError(C.crypshift_verify_legacy_transition(e.ptr, cAlg, pkPtr, pkLen, msgPtr, msgLen, sigPtr, sigLen))
}

// SignPolicyBundleJSON signs a validated YAML policy into a canonical JSON SignedPolicyBundle using sks.
func (e *Engine) SignPolicyBundleJSON(
	sks *SigningKeySet,
	sequence, issuedAtUnix, expiresAtUnix uint64,
	targetPolicyYAML string,
) (string, error) {
	if e == nil || e.ptr == nil || sks == nil || sks.ptr == nil {
		return "", ErrNullPointer
	}
	cYAML := C.CString(targetPolicyYAML)
	defer C.free(unsafe.Pointer(cYAML))
	var outBuf C.CrypShiftBuffer
	if err := statusToError(C.crypshift_sign_policy_bundle_json(
		e.ptr,
		sks.ptr,
		C.uint64_t(sequence),
		C.uint64_t(issuedAtUnix),
		C.uint64_t(expiresAtUnix),
		cYAML,
		&outBuf,
	)); err != nil {
		C.crypshift_buffer_free_zeroize(&outBuf)
		return "", err
	}
	return string(takeAndZeroizeBuffer(&outBuf)), nil
}

// ReloadSignedBundle verifies a Control Plane SignedPolicyBundle JSON against trustBundleJSON
// (enforcing PQC signature, monotonic anti-rollback sequence, TTL window, and revocation tombstones)
// and atomically hot-reloads the validated policy, returning the newly activated sequence number.
func (e *Engine) ReloadSignedBundle(bundleJSON, trustBundleJSON string, nowUnix uint64) (uint64, error) {
	if e == nil || e.ptr == nil {
		return 0, ErrNullPointer
	}
	cBundle := C.CString(bundleJSON)
	defer C.free(unsafe.Pointer(cBundle))
	cTB := C.CString(trustBundleJSON)
	defer C.free(unsafe.Pointer(cTB))
	var applied C.uint64_t
	if err := statusToError(C.crypshift_engine_reload_signed_bundle(
		e.ptr,
		cBundle,
		cTB,
		C.uint64_t(nowUnix),
		&applied,
	)); err != nil {
		return 0, err
	}
	return uint64(applied), nil
}

