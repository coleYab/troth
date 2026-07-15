package esignet

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"
)

type Profile string

const (
	ProfileAdult         Profile = "adult_verified"
	ProfileUnderage      Profile = "underage"
	ProfileClaimMissing  Profile = "claim_missing"
	ProfileExpiredAssertion Profile = "expired_assertion"
)

type MockServer struct {
	mu           sync.RWMutex
	privKey      *rsa.PrivateKey
	issuer       string
	profile      Profile
	authorized   map[string]string
	usedCodes    map[string]bool
	nonceTTL     time.Duration
}

func NewMockServer(issuer string, profile Profile) (*MockServer, error) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	return &MockServer{
		privKey:    privKey,
		issuer:     issuer,
		profile:    profile,
		authorized: make(map[string]string),
		usedCodes:  make(map[string]bool),
		nonceTTL:   5 * time.Minute,
	}, nil
}

func (s *MockServer) SetProfile(p Profile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profile = p
}

func (s *MockServer) Issuer() string {
	return s.issuer
}

func (s *MockServer) PublicJWK() JWK {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return rsakeyToJWK(&s.privKey.PublicKey, "mock-key-1")
}

type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func rsakeyToJWK(pub *rsa.PublicKey, kid string) JWK {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eBig := big.NewInt(int64(pub.E))
	e := base64.RawURLEncoding.EncodeToString(eBig.Bytes())
	return JWK{
		Kty: "RSA",
		Kid: kid,
		Use: "sig",
		Alg: "RS256",
		N:   n,
		E:   e,
	}
}

func (s *MockServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", s.handleJWKS)
	mux.HandleFunc("/authorize", s.handleAuthorize)
	mux.HandleFunc("/token", s.handleToken)
	return mux
}

func (s *MockServer) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string][]JWK{
		"keys": {s.PublicJWK()},
	})
}

func (s *MockServer) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	nonce := q.Get("nonce")
	redirectURI := q.Get("redirect_uri")

	if state == "" || nonce == "" {
		http.Error(w, "missing state or nonce", http.StatusBadRequest)
		return
	}

	code := randHex(16)
	s.mu.Lock()
	s.authorized[code] = nonce
	s.mu.Unlock()

	redirectURL, _ := url.Parse(redirectURI)
	params := redirectURL.Query()
	params.Set("code", code)
	params.Set("state", state)
	redirectURL.RawQuery = params.Encode()

	http.Redirect(w, r, redirectURL.String(), http.StatusFound)
}

func (s *MockServer) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	code := r.Form.Get("code")
	grantType := r.Form.Get("grant_type")

	if grantType != "authorization_code" {
		http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	nonce, authorized := s.authorized[code]
	if !authorized || s.usedCodes[code] {
		s.mu.Unlock()
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	s.usedCodes[code] = true
	delete(s.authorized, code)
	profile := s.profile
	s.mu.Unlock()

	idToken, err := s.signIDToken(nonce, profile)
	if err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}

	resp := map[string]interface{}{
		"access_token": "mock_access_token_" + randHex(8),
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     idToken,
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (s *MockServer) signIDToken(nonce string, profile Profile) (string, error) {
	now := time.Now().Unix()

	claims := map[string]interface{}{
		"iss": s.issuer,
		"sub": "mock-subject-" + randHex(8),
		"aud": "troth-client",
		"exp": now + 3600,
		"iat": now,
		"nonce": nonce,
	}

	switch profile {
	case ProfileAdult:
		is18 := true
		claims["is_18_plus"] = &is18
	case ProfileUnderage:
		is18 := false
		claims["is_18_plus"] = &is18
	case ProfileClaimMissing:
	case ProfileExpiredAssertion:
		claims["exp"] = now - 3600
		is18 := true
		claims["is_18_plus"] = &is18
	}

	return s.encodeAndSign(claims)
}

func (s *MockServer) encodeAndSign(claims map[string]interface{}) (string, error) {
	header := map[string]string{
		"alg": "RS256",
		"kid": "mock-key-1",
		"typ": "JWT",
	}

	hdrJSON, _ := json.Marshal(header)
	payloadJSON, _ := json.Marshal(claims)

	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	signingInput := hdrB64 + "." + payloadB64

	hash := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privKey, crypto.SHA256, hash[:])
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}

	sigB64 := base64.RawURLEncoding.EncodeToString(signature)
	return signingInput + "." + sigB64, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func ExportPublicKeyPEM(pub *rsa.PublicKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})
}
