package crypshift

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestHybridKemEnvelopeAndSignatures(t *testing.T) {
	eng, err := NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine failed: %v", err)
	}
	defer eng.Close()

	pk, sk, err := eng.GenerateKemKeypair()
	if err != nil {
		t.Fatalf("GenerateKemKeypair failed: %v", err)
	}
	defer ZeroizeBytes(sk)

	aad := []byte("go-cgo-context")
	msg := []byte("post-quantum go integration")
	env, err := eng.SealEnvelope(pk, aad, msg)
	if err != nil {
		t.Fatalf("SealEnvelope failed: %v", err)
	}
	pt, err := eng.OpenEnvelope(sk, aad, env)
	if err != nil {
		t.Fatalf("OpenEnvelope failed: %v", err)
	}
	defer ZeroizeBytes(pt)
	if !bytes.Equal(pt, msg) {
		t.Fatalf("plaintext mismatch: got %q, want %q", pt, msg)
	}

	spk, ssk, err := eng.GenerateSigningKeypair()
	if err != nil {
		t.Fatalf("GenerateSigningKeypair failed: %v", err)
	}
	defer ZeroizeBytes(ssk)

	sig, err := eng.Sign(ssk, msg)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if err := eng.Verify(spk, msg, sig); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	sig[len(sig)-1] ^= 0x01
	if err := eng.Verify(spk, msg, sig); !errors.Is(err, ErrCryptoFailure) {
		t.Fatalf("expected ErrCryptoFailure on tampered sig, got %v", err)
	}
}

func TestShiftLeftPolicyRejection(t *testing.T) {
	badYAML := `
version: "1.0"
policy_id: "insecure-go"
require_hybrid: true
kem:
  active_suite: "classical-x25519"
  allowed_decapsulation_suites: ["classical-x25519"]
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65"]
aead:
  active_cipher: "aes-256-gcm"
`
	if _, err := NewEngineFromYAML(badYAML); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation, got %v", err)
	}
	if _, err := NewEngineFromJSON(`{"version":"9.9"}`); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy, got %v", err)
	}
}

func TestAdversarialNilAndUseAfterCloseSafety(t *testing.T) {
	var nilEng *Engine
	if _, _, err := nilEng.GenerateKemKeypair(); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("nil engine keygen: got %v, want ErrNullPointer", err)
	}
	if err := nilEng.ReloadYAML("invalid"); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("nil engine reload: got %v, want ErrNullPointer", err)
	}
	nilEng.Close()

	eng, err := NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}
	eng.Close()
	// Double close must be a safe no-op
	eng.Close()

	if _, _, err := eng.GenerateKemKeypair(); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine kem keygen: got %v, want ErrNullPointer", err)
	}
	if _, _, err := eng.Encapsulate([]byte{1, 2, 3}); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine encap: got %v, want ErrNullPointer", err)
	}
	if _, err := eng.Decapsulate([]byte{1}, []byte{2}); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine decap: got %v, want ErrNullPointer", err)
	}
	if _, _, err := eng.GenerateSigningKeypair(); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine sig keygen: got %v, want ErrNullPointer", err)
	}
	if _, err := eng.Sign([]byte{1}, []byte{2}); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine sign: got %v, want ErrNullPointer", err)
	}
	if err := eng.Verify([]byte{1}, []byte{2}, []byte{3}); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine verify: got %v, want ErrNullPointer", err)
	}
	if _, err := eng.SealEnvelope([]byte{1}, nil, nil); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine seal: got %v, want ErrNullPointer", err)
	}
	if _, err := eng.OpenEnvelope([]byte{1}, nil, []byte{2}); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("closed engine open: got %v, want ErrNullPointer", err)
	}
}

func TestAdversarialEmptyCorruptedAndDowngradeAttacks(t *testing.T) {
	eng, err := NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}
	defer eng.Close()

	// Empty and nil slice inputs must return clean errors, never panic
	if _, _, err := eng.Encapsulate(nil); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("nil pk encapsulate: got %v, want ErrNullPointer", err)
	}
	if _, err := eng.Decapsulate([]byte{}, []byte{}); !errors.Is(err, ErrNullPointer) {
		t.Fatalf("empty decapsulate: got %v, want ErrNullPointer", err)
	}
	if _, err := eng.OpenEnvelope([]byte{0x43, 0x53, 0x01, 0x01}, nil, bytes.Repeat([]byte{0xFF}, 200)); !errors.Is(err, ErrCryptoFailure) {
		t.Fatalf("garbage envelope: got %v, want ErrCryptoFailure", err)
	}

	// ZeroizeBytes scrubs secret slice completely
	secret := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	ZeroizeBytes(secret)
	if !bytes.Equal(secret, []byte{0, 0, 0, 0}) {
		t.Fatalf("ZeroizeBytes did not zeroize slice: %v", secret)
	}

	// Rollover L3 -> L5 + invalid reload isolation + L3 decommission rejection
	pkL3, skL3, err := eng.GenerateKemKeypair()
	if err != nil {
		t.Fatalf("keygen L3: %v", err)
	}
	defer ZeroizeBytes(skL3)

	envL3, err := eng.SealEnvelope(pkL3, []byte("ctx"), []byte("payload-l3"))
	if err != nil {
		t.Fatalf("seal L3: %v", err)
	}

	// Failed reload must not disrupt L3 policy
	if err := eng.ReloadYAML("version: \"2.0\""); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy on bad reload, got %v", err)
	}
	if _, err := eng.OpenEnvelope(skL3, []byte("ctx"), envL3); err != nil {
		t.Fatalf("L3 open after failed reload should succeed: %v", err)
	}

	// Strict L5 reload must reject L3 envelope with ErrPolicyViolation
	strictL5 := `
version: "1.0"
policy_id: "go-strict-l5"
minimum_nist_level: 5
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem1024"]
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites: ["ed25519-mldsa87"]
aead:
  active_cipher: "aes-256-gcm"
`
	if err := eng.ReloadYAML(strictL5); err != nil {
		t.Fatalf("reload strict L5: %v", err)
	}
	if _, err := eng.OpenEnvelope(skL3, []byte("ctx"), envL3); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation for L3 envelope under L5, got %v", err)
	}
}

func TestConcurrentGoroutinesUnderHotReload(t *testing.T) {
	eng, err := NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}
	defer eng.Close()

	rolloverYAML := `
version: "1.0"
policy_id: "go-rollover"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem768", "x25519-mlkem1024"]
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites: ["ed25519-mldsa65", "ed25519-mldsa87"]
aead:
  active_cipher: "aes-256-gcm"
`
	l3YAML := `
version: "1.0"
policy_id: "go-l3"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem768"
  allowed_decapsulation_suites: ["x25519-mlkem768", "x25519-mlkem1024"]
signature:
  active_suite: "ed25519-mldsa65"
  allowed_verification_suites: ["ed25519-mldsa65", "ed25519-mldsa87"]
aead:
  active_cipher: "aes-256-gcm"
`

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				pk, sk, err := eng.GenerateKemKeypair()
				if err != nil {
					t.Errorf("worker %d keygen: %v", id, err)
					return
				}
				env, err := eng.SealEnvelope(pk, []byte("race"), []byte("go-race-msg"))
				if err != nil {
					ZeroizeBytes(sk)
					t.Errorf("worker %d seal: %v", id, err)
					return
				}
				pt, err := eng.OpenEnvelope(sk, []byte("race"), env)
				ZeroizeBytes(sk)
				if err != nil {
					t.Errorf("worker %d open: %v", id, err)
					return
				}
				if !bytes.Equal(pt, []byte("go-race-msg")) {
					t.Errorf("worker %d plaintext mismatch", id)
					return
				}
			}
		}(g)
	}

	for r := 0; r < 12; r++ {
		if r%2 == 0 {
			if err := eng.ReloadYAML(rolloverYAML); err != nil {
				t.Fatalf("reload rollover: %v", err)
			}
		} else {
			if err := eng.ReloadYAML(l3YAML); err != nil {
				t.Fatalf("reload l3: %v", err)
			}
		}
	}

	wg.Wait()
}

func TestKemKeySetZeroDowntimeMigration(t *testing.T) {
	eng, err := NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine: %v", err)
	}
	defer eng.Close()

	ks, err := NewKemKeySet()
	if err != nil {
		t.Fatalf("NewKemKeySet: %v", err)
	}
	defer ks.Close()

	kidL3, err := ks.GenerateAndSetPrimary(eng)
	if err != nil {
		t.Fatalf("GenerateAndSetPrimary L3: %v", err)
	}
	if len(kidL3) != 16 {
		t.Fatalf("expected 16-char hex KeyId, got %q", kidL3)
	}

	aad := []byte("tenant:go|row:7")
	msg := []byte("go-zero-downtime-secret")
	envL3, err := eng.SealEnvelopeWithKeySet(ks, aad, msg)
	if err != nil {
		t.Fatalf("SealEnvelopeWithKeySet L3: %v", err)
	}

	needs, err := eng.NeedsMigration(ks, envL3)
	if err != nil || needs {
		t.Fatalf("fresh L3 envelope should not need migration: needs=%v err=%v", needs, err)
	}

	rolloverYAML := `
version: "1.0"
policy_id: "go-rollover-l3-to-l5"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem768"
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa65"
    - "ed25519-mldsa87"
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers:
    - "aes-256-gcm"
    - "chacha20-poly1305"
`
	if err := eng.ReloadYAML(rolloverYAML); err != nil {
		t.Fatalf("ReloadYAML rollover: %v", err)
	}
	if _, err := ks.GenerateAndSetPrimary(eng); err != nil {
		t.Fatalf("GenerateAndSetPrimary L5: %v", err)
	}

	needs, err = eng.NeedsMigration(ks, envL3)
	if err != nil || !needs {
		t.Fatalf("L3 envelope should need migration after rollover: needs=%v err=%v", needs, err)
	}

	envL5, migrated, err := eng.ReSealEnvelope(ks, aad, envL3)
	if err != nil || !migrated {
		t.Fatalf("ReSealEnvelope failed: migrated=%v err=%v", migrated, err)
	}
	_, migratedAgain, err := eng.ReSealEnvelope(ks, aad, envL5)
	if err != nil || migratedAgain {
		t.Fatalf("second ReSealEnvelope should be idempotent: migrated=%v err=%v", migratedAgain, err)
	}

	if err := ks.Revoke(kidL3); err != nil {
		t.Fatalf("Revoke L3: %v", err)
	}
	if _, err := eng.OpenEnvelopeWithKeySet(ks, aad, envL3); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation opening revoked key envelope, got %v", err)
	}

	pt, err := eng.OpenEnvelopeWithKeySet(ks, aad, envL5)
	if err != nil {
		t.Fatalf("OpenEnvelopeWithKeySet L5: %v", err)
	}
	defer ZeroizeBytes(pt)
	if !bytes.Equal(pt, msg) {
		t.Fatalf("plaintext mismatch after migration: got %q, want %q", pt, msg)
	}

	// Verify CSKS sealed persistence across restart in Go
	kek := bytes.Repeat([]byte{0x77}, 32)
	sealedCSKS, err := ks.ToSealedBytes(kek)
	if err != nil {
		t.Fatalf("ToSealedBytes: %v", err)
	}
	restoredKS, err := KemKeySetFromSealedBytes(sealedCSKS, kek)
	if err != nil {
		t.Fatalf("KemKeySetFromSealedBytes: %v", err)
	}
	defer restoredKS.Close()

	pt2, err := eng.OpenEnvelopeWithKeySet(restoredKS, aad, envL5)
	if err != nil || !bytes.Equal(pt2, msg) {
		t.Fatalf("OpenEnvelopeWithKeySet on restored CSKS failed: %v", err)
	}

	// Verify SigningKeySet + CSSK persistence + PublicTrustBundle in Go
	sks, err := NewSigningKeySet()
	if err != nil {
		t.Fatalf("NewSigningKeySet: %v", err)
	}
	defer sks.Close()
	sigKid, err := sks.GenerateAndSetPrimary(eng)
	if err != nil {
		t.Fatalf("SigningKeySet GenerateAndSetPrimary: %v", err)
	}
	sigV2, err := eng.SignWithKeySet(sks, []byte("go-signed-event"))
	if err != nil {
		t.Fatalf("SignWithKeySet: %v", err)
	}
	cssk, err := sks.ToSealedBytes(kek)
	if err != nil {
		t.Fatalf("SigningKeySet ToSealedBytes: %v", err)
	}
	restoredSKS, err := SigningKeySetFromSealedBytes(cssk, kek)
	if err != nil {
		t.Fatalf("SigningKeySetFromSealedBytes: %v", err)
	}
	defer restoredSKS.Close()
	bundleJSON, err := restoredSKS.ExportPublicTrustBundleJSON()
	if err != nil {
		t.Fatalf("ExportPublicTrustBundleJSON: %v", err)
	}
	if err := eng.VerifyWithTrustBundle(bundleJSON, []byte("go-signed-event"), sigV2); err != nil {
		t.Fatalf("VerifyWithTrustBundle failed: %v", err)
	}

	// Verify PQC Compact Token (CS-PQC+JWT) + claims validation in Go
	claims := []byte(`{"sub":"go-svc","iss":"https://auth.example","aud":"ledger","exp":1900003600}`)
	tok, err := eng.IssueTokenWithKeySet(restoredSKS, claims)
	if err != nil {
		t.Fatalf("IssueTokenWithKeySet: %v", err)
	}
	nowOK := uint64(1900000000)
	gotClaims, err := eng.VerifyTokenWithTrustBundle(bundleJSON, tok, &TokenValidationOptions{
		NowUnix:          &nowOK,
		ExpectedIssuer:   "https://auth.example",
		ExpectedAudience: "ledger",
	})
	if err != nil || !bytes.Equal(gotClaims, claims) {
		t.Fatalf("VerifyTokenWithTrustBundle failed: err=%v got=%s", err, string(gotClaims))
	}
	nowExpired := uint64(1900003601)
	if _, err := eng.VerifyTokenWithTrustBundle(bundleJSON, tok, &TokenValidationOptions{NowUnix: &nowExpired}); err == nil {
		t.Fatalf("expected expired PQC token rejection")
	}
	// Verify ClockSkewSecs tolerance + VerifyTokenWithTrustBundleDetailed (Suite + KeyID parity)
	nowDrifted := uint64(1900003604)
	detailedTok, err := eng.VerifyTokenWithTrustBundleDetailed(bundleJSON, tok, &TokenValidationOptions{
		NowUnix:          &nowDrifted,
		ExpectedIssuer:   "https://auth.example",
		ExpectedAudience: "ledger",
		ClockSkewSecs:    5,
	})
	if err != nil {
		t.Fatalf("VerifyTokenWithTrustBundleDetailed with ClockSkewSecs=5 failed: %v", err)
	}
	if !bytes.Equal(detailedTok.Payload, claims) || detailedTok.Suite != "ed25519-mldsa87" || detailedTok.KeyID != sigKid {
		t.Fatalf("unexpected Detailed VerifiedToken: suite=%q kid=%q wantKid=%q", detailedTok.Suite, detailedTok.KeyID, sigKid)
	}
	nowBeyondSkew := uint64(1900003605)
	if _, err := eng.VerifyTokenWithTrustBundleDetailed(bundleJSON, tok, &TokenValidationOptions{
		NowUnix:       &nowBeyondSkew,
		ClockSkewSecs: 5,
	}); err == nil {
		t.Fatalf("expected PQC token rejection at exp + ClockSkewSecs boundary")
	}

	if err := restoredSKS.Revoke(sigKid); err != nil {
		t.Fatalf("SigningKeySet Revoke: %v", err)
	}
	revokedBundleJSON, _ := restoredSKS.ExportPublicTrustBundleJSON()
	if err := eng.VerifyWithTrustBundle(revokedBundleJSON, []byte("go-signed-event"), sigV2); err == nil {
		t.Fatalf("expected error verifying revoked SigningKeySet signature")
	}
	if _, err := eng.VerifyTokenWithTrustBundle(revokedBundleJSON, tok, &TokenValidationOptions{NowUnix: &nowOK}); err == nil {
		t.Fatalf("expected error verifying token signed by revoked key")
	}

	// Verify InspectEnvelope, MetricsJSON, VerifyLegacyTransition policy gate, and ReloadSignedBundle in Go
	meta, err := InspectEnvelope(envL5)
	if err != nil {
		t.Fatalf("InspectEnvelope: %v", err)
	}
	if meta.Version != 2 || meta.KemSuite != "x25519-mlkem1024" || meta.AeadSuite != "chacha20-poly1305" || len(meta.KeyID) != 16 {
		t.Fatalf("unexpected InspectEnvelope metadata: %+v", meta)
	}

	metricsStr, err := eng.MetricsJSON()
	if err != nil || len(metricsStr) == 0 {
		t.Fatalf("MetricsJSON failed: err=%v json=%q", err, metricsStr)
	}

	if err := eng.VerifyLegacyTransition("ecdsa-p256-sha256", []byte{0x04}, []byte("m"), []byte{0x30}); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation when legacy transition verify disabled, got %v", err)
	}

	cpSKS, err := NewSigningKeySet()
	if err != nil {
		t.Fatalf("NewSigningKeySet CP: %v", err)
	}
	defer cpSKS.Close()
	if _, err := cpSKS.GenerateAndSetPrimary(eng); err != nil {
		t.Fatalf("cpSKS GenerateAndSetPrimary: %v", err)
	}
	cpTrust, err := cpSKS.ExportPublicTrustBundleJSON()
	if err != nil {
		t.Fatalf("cpSKS ExportPublicTrustBundleJSON: %v", err)
	}
	signedPolicyJSON, err := eng.SignPolicyBundleJSON(cpSKS, 1, 1900000000, 1900003600, rolloverYAML)
	if err != nil {
		t.Fatalf("SignPolicyBundleJSON: %v", err)
	}
	fleetGo, err := NewEngineFromYAML(rolloverYAML)
	if err != nil {
		t.Fatalf("NewEngineFromYAML fleet: %v", err)
	}
	defer fleetGo.Close()
	appliedSeq, err := fleetGo.ReloadSignedBundle(signedPolicyJSON, cpTrust, 1900000100)
	if err != nil || appliedSeq != 1 {
		t.Fatalf("ReloadSignedBundle failed: seq=%d err=%v", appliedSeq, err)
	}
	if _, err := fleetGo.ReloadSignedBundle(signedPolicyJSON, cpTrust, 1900000100); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("expected ErrPolicyViolation on anti-rollback replay, got %v", err)
	}
}
