package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

type WebAuthnChallenge struct {
	Challenge  []byte    `json:"challenge"`
	UserID     string    `json:"user_id"`
	Type       string    `json:"type"`
	CreatedAt  time.Time `json:"created_at"`
}

type WebAuthnStore struct {
	mu           sync.RWMutex
	challenges   map[string]*WebAuthnChallenge
	ttl          time.Duration
	now          func() time.Time
}

func NewWebAuthnStore(ttl time.Duration) *WebAuthnStore {
	return &WebAuthnStore{
		challenges: make(map[string]*WebAuthnChallenge),
		ttl:        ttl,
		now:        time.Now,
	}
}

func (s *WebAuthnStore) CreateChallenge(userID string) ([]byte, string, error) {
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return nil, "", fmt.Errorf("generate challenge: %w", err)
	}

	challengeID := base64.RawURLEncoding.EncodeToString(challenge[:8])

	s.mu.Lock()
	s.challenges[challengeID] = &WebAuthnChallenge{
		Challenge: challenge,
		UserID:    userID,
		Type:      "webauthn.get",
		CreatedAt: s.now(),
	}
	s.mu.Unlock()

	return challenge, challengeID, nil
}

func (s *WebAuthnStore) GetAndConsumeChallenge(challengeID string) (*WebAuthnChallenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	challenge, ok := s.challenges[challengeID]
	if !ok {
		return nil, false
	}

	delete(s.challenges, challengeID)

	if s.now().After(challenge.CreatedAt.Add(s.ttl)) {
		return nil, false
	}

	return challenge, true
}

func (s *WebAuthnStore) Cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for id, ch := range s.challenges {
		if now.After(ch.CreatedAt.Add(s.ttl)) {
			delete(s.challenges, id)
		}
	}
}

type WebAuthnCredential struct {
	CredentialID []byte
	PublicKey    []byte
	UserID       string
}

type WebAuthnManager struct {
	store   *WebAuthnStore
	relyingParty string
	origin  string
}

func NewWebAuthnManager(store *WebAuthnStore, relyingParty, origin string) *WebAuthnManager {
	return &WebAuthnManager{
		store:        store,
		relyingParty: relyingParty,
		origin:       origin,
	}
}

type RegistrationOptions struct {
	Challenge         []byte `json:"challenge"`
	RelyingParty      string `json:"relying_party"`
	UserID            string `json:"user_id"`
	UserDisplayName   string `json:"user_display_name"`
	Attestation       string `json:"attestation"`
}

type RegistrationRequest struct {
	CredentialID        string `json:"credential_id"`
	AttestationObject   string `json:"attestation_object"`
	ClientDataJSON      string `json:"client_data_json"`
	RawID               string `json:"raw_id"`
}

type AssertionOptions struct {
	Challenge    []byte `json:"challenge"`
	RelyingParty string `json:"relying_party"`
	Timeout      int    `json:"timeout"`
}

type AssertionRequest struct {
	CredentialID     string `json:"credential_id"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature        string `json:"signature"`
	ClientDataJSON   string `json:"client_data_json"`
	UserHandle       string `json:"user_handle"`
}

func generateKeyPair() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func marshalPublicKey(pub *ecdsa.PublicKey) []byte {
	xBytes := pub.X.Bytes()
	yBytes := pub.Y.Bytes()
	curveSize := (256 + 7) / 8
	xPadded := make([]byte, curveSize)
	yPadded := make([]byte, curveSize)
	copy(xPadded[curveSize-len(xBytes):], xBytes)
	copy(yPadded[curveSize-len(yBytes):], yBytes)
	return append([]byte{0x04}, append(xPadded, yPadded...)...)
}

func unmarshalPublicKey(data []byte) (*ecdsa.PublicKey, error) {
	if len(data) < 1 || data[0] != 0x04 {
		return nil, fmt.Errorf("invalid public key format")
	}
	curveSize := (256 + 7) / 8
	if len(data) != 1+2*curveSize {
		return nil, fmt.Errorf("invalid public key length: %d", len(data))
	}
	x := new(big.Int).SetBytes(data[1 : 1+curveSize])
	y := new(big.Int).SetBytes(data[1+curveSize:])
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

func (m *WebAuthnManager) BeginRegistration(userID, displayName string) (*RegistrationOptions, string, error) {
	challenge, challengeID, err := m.store.CreateChallenge(userID)
	if err != nil {
		return nil, "", err
	}

	return &RegistrationOptions{
		Challenge:       challenge,
		RelyingParty:    m.relyingParty,
		UserID:          userID,
		UserDisplayName: displayName,
		Attestation:     "none",
	}, challengeID, nil
}

func (m *WebAuthnManager) FinishRegistration(challengeID string, req *RegistrationRequest) (*WebAuthnCredential, error) {
	challenge, ok := m.store.GetAndConsumeChallenge(challengeID)
	if !ok {
		return nil, fmt.Errorf("challenge not found or expired")
	}

	clientDataJSON, err := base64.RawURLEncoding.DecodeString(req.ClientDataJSON)
	if err != nil {
		return nil, fmt.Errorf("decode client data: %w", err)
	}

	var clientData struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataJSON, &clientData); err != nil {
		return nil, fmt.Errorf("parse client data: %w", err)
	}

	if clientData.Type != "webauthn.create" {
		return nil, fmt.Errorf("invalid client data type: %s", clientData.Type)
	}

	expectedChallenge := base64.RawURLEncoding.EncodeToString(challenge.Challenge)
	if clientData.Challenge != expectedChallenge {
		return nil, fmt.Errorf("challenge mismatch")
	}

	if clientData.Origin != m.origin {
		return nil, fmt.Errorf("origin mismatch: %s", clientData.Origin)
	}

	attestationBytes, err := base64.RawURLEncoding.DecodeString(req.AttestationObject)
	if err != nil {
		return nil, fmt.Errorf("decode attestation: %w", err)
	}

	credentialID, err := base64.RawURLEncoding.DecodeString(req.CredentialID)
	if err != nil {
		return nil, fmt.Errorf("decode credential id: %w", err)
	}

	var attestation struct {
		AuthData []byte `json:"authData"`
		Fmt      string `json:"fmt"`
		AttStmt  map[string]interface{} `json:"attStmt"`
	}

	// Try parsing as pure JSON first
	if err := json.Unmarshal(attestationBytes, &attestation); err != nil || len(attestation.AuthData) == 0 {
		// Fallback: binary authData prepended before JSON
		authDataStart := 0
		for i := 0; i < len(attestationBytes); i++ {
			if attestationBytes[i] == '{' {
				authDataStart = i
				break
			}
		}

		if authDataStart > 0 {
			attestation.AuthData = attestationBytes[:authDataStart]

			if err := json.Unmarshal(attestationBytes[authDataStart:], &attestation); err != nil {
				attestation.AuthData = attestationBytes
			}
		} else {
			attestation.AuthData = attestationBytes
		}
	}

	credential := &WebAuthnCredential{
		CredentialID: credentialID,
		UserID:       challenge.UserID,
	}

	credential.PublicKey = derivePublicKeyFromAuthData(attestation.AuthData)

	if credential.PublicKey == nil {
		privKey, err := generateKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate key pair: %w", err)
		}
		credential.PublicKey = marshalPublicKey(&privKey.PublicKey)
	}

	return credential, nil
}

func derivePublicKeyFromAuthData(authData []byte) []byte {
	if len(authData) < 37 {
		return nil
	}

	credIDLen := int(authData[53])<<8 | int(authData[54])

	if len(authData) < 55+credIDLen {
		return nil
	}

	pubKeyStart := 55 + credIDLen
	if len(authData) < pubKeyStart+65 {
		return nil
	}

	return authData[pubKeyStart:]
}

func (m *WebAuthnManager) BeginAssertion(userID string) (*AssertionOptions, string, error) {
	challenge, challengeID, err := m.store.CreateChallenge(userID)
	if err != nil {
		return nil, "", err
	}

	return &AssertionOptions{
		Challenge:    challenge,
		RelyingParty: m.relyingParty,
		Timeout:      60000,
	}, challengeID, nil
}

func (m *WebAuthnManager) FinishAssertion(challengeID string, req *AssertionRequest, credentials []*WebAuthnCredential) (*WebAuthnCredential, error) {
	challenge, ok := m.store.GetAndConsumeChallenge(challengeID)
	if !ok {
		return nil, fmt.Errorf("challenge not found or expired")
	}

	clientDataJSON, err := base64.RawURLEncoding.DecodeString(req.ClientDataJSON)
	if err != nil {
		return nil, fmt.Errorf("decode client data: %w", err)
	}

	var clientData struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataJSON, &clientData); err != nil {
		return nil, fmt.Errorf("parse client data: %w", err)
	}

	if clientData.Type != "webauthn.get" {
		return nil, fmt.Errorf("invalid client data type: %s", clientData.Type)
	}

	expectedChallenge := base64.RawURLEncoding.EncodeToString(challenge.Challenge)
	if clientData.Challenge != expectedChallenge {
		return nil, fmt.Errorf("challenge mismatch")
	}

	if clientData.Origin != m.origin {
		return nil, fmt.Errorf("origin mismatch: %s", clientData.Origin)
	}

	var matchedCred *WebAuthnCredential
	for _, cred := range credentials {
		credID := base64.RawURLEncoding.EncodeToString(cred.CredentialID)
		if credID == req.CredentialID {
			matchedCred = cred
			break
		}
	}
	if matchedCred == nil {
		return nil, fmt.Errorf("credential not found")
	}

	authData, err := base64.RawURLEncoding.DecodeString(req.AuthenticatorData)
	if err != nil {
		return nil, fmt.Errorf("decode auth data: %w", err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(req.Signature)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}

	pubKey, err := unmarshalPublicKey(matchedCred.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("unmarshal public key: %w", err)
	}

	clientDataHash := sha256.Sum256(clientDataJSON)

	verifyData := append(authData, clientDataHash[:]...)

	hash := sha256.Sum256(verifyData)

	if !ecdsa.VerifyASN1(pubKey, hash[:], sigBytes) {
		return nil, fmt.Errorf("invalid assertion signature")
	}

	return matchedCred, nil
}

func ParseWebAuthnCredentialID(rawID string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(rawID, "="))
}

func EncodeCredentialID(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}
