package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/domain"
)

func setupMethodService(t *testing.T) *MethodService {
	t.Helper()
	pinCfg := PINConfig{Iterations: 1, KeyLen: 16, SaltLen: 8}
	rateCfg := RateLimitConfig{MaxAttempts: 3, LockoutDuration: 5 * time.Minute}
	sessionCfg := NewSessionConfig()
	sessionCfg.TTL = 5 * time.Minute

	svc := NewMethodService(pinCfg, rateCfg, sessionCfg, "troth.example.com", "https://troth.example.com")
	return svc
}

func TestMethodService_SetupAndVerifyPIN(t *testing.T) {
	svc := setupMethodService(t)

	if err := svc.SetupPIN(context.Background(), "user-1", "1234"); err != nil {
		t.Fatal(err)
	}
	if !svc.HasMethod("user-1", domain.AuthMethodPIN) {
		t.Error("expected PIN method configured")
	}

	token, err := svc.VerifyPIN(context.Background(), "user-1", "1234")
	if err != nil {
		t.Fatal(err)
	}
	if token.Token == "" {
		t.Error("expected non-empty token")
	}

	claims, err := svc.VerifySession(token.Token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", claims.UserID)
	}
}

func TestMethodService_VerifyPIN_WrongPIN(t *testing.T) {
	svc := setupMethodService(t)
	svc.SetupPIN(context.Background(), "user-1", "1234")

	_, err := svc.VerifyPIN(context.Background(), "user-1", "wrong")
	if err == nil {
		t.Fatal("expected error for wrong PIN")
	}
}

func TestMethodService_VerifyPIN_NotFound(t *testing.T) {
	svc := setupMethodService(t)

	_, err := svc.VerifyPIN(context.Background(), "nonexistent", "1234")
	if err == nil {
		t.Fatal("expected error for unconfigured user")
	}
}

func TestMethodService_VerifyPIN_LockoutTrigger(t *testing.T) {
	svc := setupMethodService(t)
	svc.SetupPIN(context.Background(), "user-1", "1234")

	svc.VerifyPIN(context.Background(), "user-1", "wrong")
	svc.VerifyPIN(context.Background(), "user-1", "wrong")
	svc.VerifyPIN(context.Background(), "user-1", "wrong")

	_, err := svc.VerifyPIN(context.Background(), "user-1", "wrong")
	if err != ErrAccountLocked {
		t.Fatalf("expected ErrAccountLocked, got %v", err)
	}
}

func TestMethodService_VerifyPIN_LockoutResetAfterCooldown(t *testing.T) {
	frozenTime := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc := setupMethodService(t)
	svc.now = func() time.Time { return frozenTime }
	svc.rateLimit.now = func() time.Time { return frozenTime }

	svc.SetupPIN(context.Background(), "user-1", "1234")

	svc.VerifyPIN(context.Background(), "user-1", "wrong")
	svc.VerifyPIN(context.Background(), "user-1", "wrong")
	svc.VerifyPIN(context.Background(), "user-1", "wrong")

	if !svc.IsLocked("user-1") {
		t.Fatal("expected locked")
	}

	svc.now = func() time.Time { return frozenTime.Add(10 * time.Minute) }
	svc.rateLimit.now = func() time.Time { return frozenTime.Add(10 * time.Minute) }

	token, err := svc.VerifyPIN(context.Background(), "user-1", "1234")
	if err != nil {
		t.Fatalf("expected success after cooldown, got %v", err)
	}
	if token.Token == "" {
		t.Error("expected non-empty token")
	}
}

func TestMethodService_VerifyPIN_RemainingAttempts(t *testing.T) {
	svc := setupMethodService(t)
	svc.SetupPIN(context.Background(), "user-1", "1234")

	if svc.RemainingPINAttempts("user-1") != 3 {
		t.Errorf("expected 3 remaining, got %d", svc.RemainingPINAttempts("user-1"))
	}

	svc.VerifyPIN(context.Background(), "user-1", "wrong")
	if svc.RemainingPINAttempts("user-1") != 2 {
		t.Errorf("expected 2 remaining, got %d", svc.RemainingPINAttempts("user-1"))
	}
}

func TestMethodService_SetupPIN_TooShort(t *testing.T) {
	svc := setupMethodService(t)

	err := svc.SetupPIN(context.Background(), "user-1", "12")
	if err == nil {
		t.Fatal("expected error for too-short PIN")
	}
}

func TestMethodService_SetupPIN_TooLong(t *testing.T) {
	svc := setupMethodService(t)

	longPIN := make([]byte, 200)
	for i := range longPIN {
		longPIN[i] = '0'
	}

	err := svc.SetupPIN(context.Background(), "user-1", string(longPIN))
	if err == nil {
		t.Fatal("expected error for too-long PIN")
	}
}

func TestMethodService_ExpiredSession(t *testing.T) {
	svc := setupMethodService(t)

	expiredCfg := svc.sessionCfg
	expiredCfg.TTL = -10 * time.Minute
	token, err := CreateSession(expiredCfg, "user-1")
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.VerifySession(token.Token)
	if err == nil {
		t.Fatal("expected error for expired session")
	}
}

func TestMethodService_ResetRateLimit(t *testing.T) {
	svc := setupMethodService(t)
	svc.SetupPIN(context.Background(), "user-1", "1234")

	svc.VerifyPIN(context.Background(), "user-1", "wrong")
	svc.VerifyPIN(context.Background(), "user-1", "wrong")
	svc.VerifyPIN(context.Background(), "user-1", "wrong")

	if !svc.IsLocked("user-1") {
		t.Fatal("expected locked")
	}

	svc.ResetRateLimit("user-1")

	if svc.IsLocked("user-1") {
		t.Error("expected unlocked after reset")
	}

	token, err := svc.VerifyPIN(context.Background(), "user-1", "1234")
	if err != nil {
		t.Fatalf("expected success after reset, got %v", err)
	}
	if token.Token == "" {
		t.Error("expected non-empty token")
	}
}

func TestMethodService_PasskeySetupAndVerify(t *testing.T) {
	svc := setupMethodService(t)

	opts, challengeID, err := svc.BeginPasskeySetup(context.Background(), "user-1", "User One")
	if err != nil {
		t.Fatal(err)
	}
	if opts.RelyingParty != "troth.example.com" {
		t.Errorf("expected troth.example.com, got %s", opts.RelyingParty)
	}

	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubBytes := marshalPublicKey(&privKey.PublicKey)
	credID := []byte("passkey-cred-1")

	challengeB64 := base64.RawURLEncoding.EncodeToString(opts.Challenge)
	clientData := map[string]string{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    "https://troth.example.com",
	}
	clientDataJSON, _ := json.Marshal(clientData)

	authData := make([]byte, 53)
	authData = append(authData, byte(len(credID)>>8), byte(len(credID)))
	authData = append(authData, credID...)
	authData = append(authData, pubBytes...)

	attestationJSON, _ := json.Marshal(map[string]interface{}{
		"fmt":      "none",
		"authData": authData,
		"attStmt":  map[string]interface{}{},
	})

	regReq := &RegistrationRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString(credID),
		AttestationObject: base64.RawURLEncoding.EncodeToString(attestationJSON),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	}

	if err := svc.FinishPasskeySetup(context.Background(), challengeID, regReq); err != nil {
		t.Fatal(err)
	}

	if !svc.HasMethod("user-1", domain.AuthMethodPasskey) {
		t.Error("expected passkey method configured")
	}

	assOpts, assChallengeID, err := svc.BeginPasskeyVerify(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}

	assClientData := map[string]string{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(assOpts.Challenge),
		"origin":    "https://troth.example.com",
	}
	assClientDataJSON, _ := json.Marshal(assClientData)

	authData2 := make([]byte, 37)
	rand.Read(authData2)

	clientDataHash := sha256.Sum256(assClientDataJSON)
	verifyData := append(authData2, clientDataHash[:]...)
	hash := sha256.Sum256(verifyData)
	sig, _ := ecdsa.SignASN1(rand.Reader, privKey, hash[:])

	assReq := &AssertionRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString(credID),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData2),
		Signature:         base64.RawURLEncoding.EncodeToString(sig),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(assClientDataJSON),
		UserHandle:        "user-1",
	}

	token, err := svc.FinishPasskeyVerify(context.Background(), assChallengeID, assReq)
	if err != nil {
		t.Fatal(err)
	}
	if token.Token == "" {
		t.Error("expected non-empty session token")
	}
}

func TestMethodService_PasskeyVerify_NotFound(t *testing.T) {
	svc := setupMethodService(t)

	_, _, err := svc.BeginPasskeyVerify(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for unconfigured user")
	}
}

func TestMethodService_FinishPasskeyVerify_Replayed(t *testing.T) {
	svc := setupMethodService(t)

	opts, challengeID, err := svc.BeginPasskeySetup(context.Background(), "user-1", "User One")
	if err != nil {
		t.Fatal(err)
	}

	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubBytes := marshalPublicKey(&privKey.PublicKey)
	credID := []byte("passkey-cred-2")

	clientData := map[string]string{
		"type":      "webauthn.create",
		"challenge": base64.RawURLEncoding.EncodeToString(opts.Challenge),
		"origin":    "https://troth.example.com",
	}
	clientDataJSON, _ := json.Marshal(clientData)

	authData := make([]byte, 53)
	authData = append(authData, byte(len(credID)>>8), byte(len(credID)))
	authData = append(authData, credID...)
	authData = append(authData, pubBytes...)

	attestationJSON, _ := json.Marshal(map[string]interface{}{
		"fmt":      "none",
		"authData": authData,
		"attStmt":  map[string]interface{}{},
	})

	svc.FinishPasskeySetup(context.Background(), challengeID, &RegistrationRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString(credID),
		AttestationObject: base64.RawURLEncoding.EncodeToString(attestationJSON),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	})

	assOpts, assChallengeID, err := svc.BeginPasskeyVerify(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}

	assClientData := map[string]string{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(assOpts.Challenge),
		"origin":    "https://troth.example.com",
	}
	assClientDataJSON, _ := json.Marshal(assClientData)

	authData2 := make([]byte, 37)
	rand.Read(authData2)
	clientDataHash := sha256.Sum256(assClientDataJSON)
	verifyData := append(authData2, clientDataHash[:]...)
	hash := sha256.Sum256(verifyData)
	sig, _ := ecdsa.SignASN1(rand.Reader, privKey, hash[:])

	assReq := &AssertionRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString(credID),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData2),
		Signature:         base64.RawURLEncoding.EncodeToString(sig),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(assClientDataJSON),
		UserHandle:        "user-1",
	}

	_, err = svc.FinishPasskeyVerify(context.Background(), assChallengeID, assReq)
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.FinishPasskeyVerify(context.Background(), assChallengeID, assReq)
	if err == nil {
		t.Fatal("expected error for replayed assertion")
	}
}

func TestMethodService_HasMethod(t *testing.T) {
	svc := setupMethodService(t)

	if svc.HasMethod("user-1", domain.AuthMethodPIN) {
		t.Error("expected false before setup")
	}

	svc.SetupPIN(context.Background(), "user-1", "1234")

	if !svc.HasMethod("user-1", domain.AuthMethodPIN) {
		t.Error("expected true after setup")
	}
	if svc.HasMethod("user-1", domain.AuthMethodPasskey) {
		t.Error("expected false for passkey")
	}
}
