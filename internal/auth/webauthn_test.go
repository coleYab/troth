package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestWebAuthnStore_CreateAndConsumeChallenge(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)

	challenge, challengeID, err := store.CreateChallenge("user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(challenge) != 32 {
		t.Errorf("expected 32 byte challenge, got %d", len(challenge))
	}
	if challengeID == "" {
		t.Error("expected non-empty challenge ID")
	}

	consumed, ok := store.GetAndConsumeChallenge(challengeID)
	if !ok {
		t.Fatal("expected to consume challenge")
	}
	if consumed.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", consumed.UserID)
	}

	_, ok = store.GetAndConsumeChallenge(challengeID)
	if ok {
		t.Fatal("expected challenge to be consumed once")
	}
}

func TestWebAuthnStore_ExpiredChallenge(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := NewWebAuthnStore(5 * time.Minute)
	store.now = func() time.Time { return now }

	_, challengeID, err := store.CreateChallenge("user-1")
	if err != nil {
		t.Fatal(err)
	}

	store.now = func() time.Time { return now.Add(10 * time.Minute) }

	_, ok := store.GetAndConsumeChallenge(challengeID)
	if ok {
		t.Fatal("expected expired challenge to fail")
	}
}

func TestWebAuthnStore_Cleanup(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	store := NewWebAuthnStore(5 * time.Minute)
	store.now = func() time.Time { return now }

	store.CreateChallenge("user-1")
	store.CreateChallenge("user-2")

	store.now = func() time.Time { return now.Add(10 * time.Minute) }

	store.Cleanup()

	if len(store.challenges) != 0 {
		t.Errorf("expected 0 challenges after cleanup, got %d", len(store.challenges))
	}
}

func TestWebAuthn_RegistrationOptions(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	opts, challengeID, err := manager.BeginRegistration("user-1", "User One")
	if err != nil {
		t.Fatal(err)
	}
	if opts.RelyingParty != "troth.example.com" {
		t.Errorf("expected troth.example.com, got %s", opts.RelyingParty)
	}
	if opts.UserDisplayName != "User One" {
		t.Errorf("expected 'User One', got '%s'", opts.UserDisplayName)
	}
	if challengeID == "" {
		t.Error("expected non-empty challenge ID")
	}
}

func TestWebAuthn_FinishRegistration(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	opts, challengeID, err := manager.BeginRegistration("user-1", "User One")
	if err != nil {
		t.Fatal(err)
	}

	challengeB64 := base64.RawURLEncoding.EncodeToString(opts.Challenge)
	clientData := map[string]string{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    "https://troth.example.com",
	}
	clientDataJSON, _ := json.Marshal(clientData)

	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubBytes := marshalPublicKey(&privKey.PublicKey)

	credID := make([]byte, 16)
	rand.Read(credID)

	var authData []byte
	authData = append(authData, make([]byte, 55)...)
	authData = append(authData, byte(len(credID)>>8), byte(len(credID)))
	authData = append(authData, credID...)
	authData = append(authData, pubBytes...)

	attestationBytes, _ := json.Marshal(map[string]interface{}{
		"fmt":     "none",
		"authData": authData,
		"attStmt": map[string]interface{}{},
	})

	req := &RegistrationRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString(credID),
		AttestationObject: base64.RawURLEncoding.EncodeToString(attestationBytes),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	}

	cred, err := manager.FinishRegistration(challengeID, req)
	if err != nil {
		t.Fatal(err)
	}
	if cred.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", cred.UserID)
	}
	if len(cred.PublicKey) == 0 {
		t.Error("expected public key")
	}
}

func TestWebAuthn_FinishRegistrationInvalidChallenge(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": "wrong-challenge",
		"origin":    "https://troth.example.com",
	})

	req := &RegistrationRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		AttestationObject: base64.RawURLEncoding.EncodeToString([]byte("{}")),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	}

	_, err := manager.FinishRegistration("nonexistent", req)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestWebAuthn_FinishRegistrationWrongOrigin(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	opts, challengeID, err := manager.BeginRegistration("user-1", "User One")
	if err != nil {
		t.Fatal(err)
	}

	challengeB64 := base64.RawURLEncoding.EncodeToString(opts.Challenge)
	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    "https://evil.com",
	})

	req := &RegistrationRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		AttestationObject: base64.RawURLEncoding.EncodeToString([]byte("{}")),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	}

	_, err = manager.FinishRegistration(challengeID, req)
	if err == nil {
		t.Fatal("expected error for wrong origin")
	}
}

func TestWebAuthn_AssertionValid(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubKey := marshalPublicKey(&privKey.PublicKey)

	cred := &WebAuthnCredential{
		CredentialID: []byte("cred-1"),
		PublicKey:    pubKey,
		UserID:       "user-1",
	}

	opts, challengeID, err := manager.BeginAssertion("user-1")
	if err != nil {
		t.Fatal(err)
	}

	challengeB64 := base64.RawURLEncoding.EncodeToString(opts.Challenge)
	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    "https://troth.example.com",
	})
	clientDataB64 := base64.RawURLEncoding.EncodeToString(clientDataJSON)

	authData := make([]byte, 37)
	rand.Read(authData)
	authDataB64 := base64.RawURLEncoding.EncodeToString(authData)

	clientDataHash := sha256.Sum256(clientDataJSON)
	verifyData := append(authData, clientDataHash[:]...)
	hash := sha256.Sum256(verifyData)

	sig, _ := ecdsa.SignASN1(rand.Reader, privKey, hash[:])
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	req := &AssertionRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		AuthenticatorData: authDataB64,
		Signature:         sigB64,
		ClientDataJSON:    clientDataB64,
		UserHandle:        "user-1",
	}

	matchedCred, err := manager.FinishAssertion(challengeID, req, []*WebAuthnCredential{cred})
	if err != nil {
		t.Fatal(err)
	}
	if matchedCred.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", matchedCred.UserID)
	}
}

func TestWebAuthn_AssertionReplayed(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubKey := marshalPublicKey(&privKey.PublicKey)

	cred := &WebAuthnCredential{
		CredentialID: []byte("cred-1"),
		PublicKey:    pubKey,
		UserID:       "user-1",
	}

	opts, challengeID, err := manager.BeginAssertion("user-1")
	if err != nil {
		t.Fatal(err)
	}

	challengeB64 := base64.RawURLEncoding.EncodeToString(opts.Challenge)
	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    "https://troth.example.com",
	})
	clientDataB64 := base64.RawURLEncoding.EncodeToString(clientDataJSON)

	authData := make([]byte, 37)
	rand.Read(authData)
	authDataB64 := base64.RawURLEncoding.EncodeToString(authData)

	clientDataHash := sha256.Sum256(clientDataJSON)
	verifyData := append(authData, clientDataHash[:]...)
	hash := sha256.Sum256(verifyData)
	sig, _ := ecdsa.SignASN1(rand.Reader, privKey, hash[:])
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	req := &AssertionRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		AuthenticatorData: authDataB64,
		Signature:         sigB64,
		ClientDataJSON:    clientDataB64,
		UserHandle:        "user-1",
	}

	// First use succeeds
	_, err = manager.FinishAssertion(challengeID, req, []*WebAuthnCredential{cred})
	if err != nil {
		t.Fatal(err)
	}

	// Second use with same challenge ID fails (challenge consumed)
	_, err = manager.FinishAssertion(challengeID, req, []*WebAuthnCredential{cred})
	if err == nil {
		t.Fatal("expected error for replayed assertion")
	}
}

func TestWebAuthn_AssertionCredentialNotFound(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	_, challengeID, err := manager.BeginAssertion("user-1")
	if err != nil {
		t.Fatal(err)
	}

	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString([]byte("challenge")),
		"origin":    "https://troth.example.com",
	})

	req := &AssertionRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("unknown-cred")),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString([]byte("authdata")),
		Signature:         base64.RawURLEncoding.EncodeToString([]byte("sig")),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
		UserHandle:        "user-1",
	}

	_, err = manager.FinishAssertion(challengeID, req, []*WebAuthnCredential{})
	if err == nil {
		t.Fatal("expected error for unknown credential")
	}
}

func TestWebAuthn_AssertionBadSignature(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubKey := marshalPublicKey(&privKey.PublicKey)

	cred := &WebAuthnCredential{
		CredentialID: []byte("cred-1"),
		PublicKey:    pubKey,
		UserID:       "user-1",
	}

	opts, challengeID, err := manager.BeginAssertion("user-1")
	if err != nil {
		t.Fatal(err)
	}

	challengeB64 := base64.RawURLEncoding.EncodeToString(opts.Challenge)
	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    "https://troth.example.com",
	})

	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hash := sha256.Sum256([]byte("wrong-data"))
	sig, _ := ecdsa.SignASN1(rand.Reader, wrongKey, hash[:])

	req := &AssertionRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString([]byte("authdata")),
		Signature:         base64.RawURLEncoding.EncodeToString(sig),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
		UserHandle:        "user-1",
	}

	_, err = manager.FinishAssertion(challengeID, req, []*WebAuthnCredential{cred})
	if err == nil {
		t.Fatal("expected error for bad signature")
	}
}

func TestMarshalUnmarshalPublicKey(t *testing.T) {
	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubKey := &privKey.PublicKey

	marshaled := marshalPublicKey(pubKey)
	if len(marshaled) != 65 {
		t.Errorf("expected 65 bytes, got %d", len(marshaled))
	}
	if marshaled[0] != 0x04 {
		t.Error("expected 0x04 prefix")
	}

	unmarshaled, err := unmarshalPublicKey(marshaled)
	if err != nil {
		t.Fatal(err)
	}
	if pubKey.X.Cmp(unmarshaled.X) != 0 {
		t.Error("X coordinate mismatch")
	}
	if pubKey.Y.Cmp(unmarshaled.Y) != 0 {
		t.Error("Y coordinate mismatch")
	}
}

func TestUnmarshalPublicKey_InvalidFormat(t *testing.T) {
	_, err := unmarshalPublicKey([]byte{0x05, 0x01, 0x02})
	if err == nil {
		t.Fatal("expected error for invalid format")
	}

	_, err = unmarshalPublicKey([]byte{0x04, 0x01})
	if err == nil {
		t.Fatal("expected error for invalid length")
	}
}

func TestWebAuthn_RegistrationInvalidClientDataType(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	_, challengeID, err := manager.BeginRegistration("user-1", "User One")
	if err != nil {
		t.Fatal(err)
	}

	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": "dGVzdA",
		"origin":    "https://troth.example.com",
	})

	req := &RegistrationRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		AttestationObject: base64.RawURLEncoding.EncodeToString([]byte("{}")),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	}

	_, err = manager.FinishRegistration(challengeID, req)
	if err == nil {
		t.Fatal("expected error for wrong type")
	}
}

func TestWebAuthn_AssertionInvalidClientDataType(t *testing.T) {
	store := NewWebAuthnStore(5 * time.Minute)
	manager := NewWebAuthnManager(store, "troth.example.com", "https://troth.example.com")

	_, challengeID, err := manager.BeginAssertion("user-1")
	if err != nil {
		t.Fatal(err)
	}

	clientDataJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": "dGVzdA",
		"origin":    "https://troth.example.com",
	})

	req := &AssertionRequest{
		CredentialID:      base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString([]byte("authdata")),
		Signature:         base64.RawURLEncoding.EncodeToString([]byte("sig")),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
		UserHandle:        "user-1",
	}

	_, err = manager.FinishAssertion(challengeID, req, []*WebAuthnCredential{})
	if err == nil {
		t.Fatal("expected error for wrong type")
	}
}

func TestEncodeDecodeCredentialID(t *testing.T) {
	credID := []byte("test-credential-id-12345")
	encoded := EncodeCredentialID(credID)
	decoded, err := ParseWebAuthnCredentialID(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != string(credID) {
		t.Errorf("expected %s, got %s", string(credID), string(decoded))
	}
}

func TestDerivePublicKeyFromAuthData_TooShort(t *testing.T) {
	result := derivePublicKeyFromAuthData([]byte{0x01, 0x02})
	if result != nil {
		t.Fatal("expected nil for too-short auth data")
	}
}

func TestDerivePublicKeyFromAuthData_NoPubKey(t *testing.T) {
	data := make([]byte, 55)
	result := derivePublicKeyFromAuthData(data)
	if result != nil {
		t.Fatal("expected nil when no pub key follows")
	}

	data = make([]byte, 60)
	result = derivePublicKeyFromAuthData(data)
	if result != nil {
		t.Fatal("expected nil for insufficient data after cred ID")
	}
}

func TestFinishRegistration_ChallengeExpired(t *testing.T) {
	store := NewWebAuthnStore(1 * time.Nanosecond)
	manager := NewWebAuthnManager(store, "rp", "origin")

	_, challengeID, err := manager.BeginRegistration("user-1", "u")
	if err != nil {
		t.Fatal(err)
	}

	clientDataJSON, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": "", "origin": "origin"})
	req := &RegistrationRequest{
		CredentialID:      "Y3JlZC0x",
		AttestationObject: base64.RawURLEncoding.EncodeToString([]byte("{}")),
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
	}

	_, err = manager.FinishRegistration(challengeID, req)
	if err == nil {
		t.Fatal("expected error for expired challenge")
	}
}
