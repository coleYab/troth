package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	esignet "github.com/coleYab/troth/internal/mock/esignet"
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signToken(t *testing.T, key *rsa.PrivateKey, header, payload map[string]interface{}) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(header)
	plJSON, _ := json.Marshal(payload)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	plB64 := base64.RawURLEncoding.EncodeToString(plJSON)
	signingInput := hdrB64 + "." + plB64
	hash := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return signingInput + "." + sigB64
}

func TestParseJWT(t *testing.T) {
	key := testKey(t)
	token := signToken(t, key, map[string]interface{}{"alg": "RS256", "kid": "k1"}, map[string]interface{}{"sub": "test"})

	header, payload, sig, err := ParseJWT(token)
	if err != nil {
		t.Fatal(err)
	}
	if header.Alg != "RS256" {
		t.Errorf("expected RS256, got %s", header.Alg)
	}
	if header.Kid != "k1" {
		t.Errorf("expected k1, got %s", header.Kid)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "test" {
		t.Errorf("expected test, got %v", claims["sub"])
	}
	if len(sig) == 0 {
		t.Error("expected non-empty signature")
	}
}

func TestParseJWT_InvalidParts(t *testing.T) {
	_, _, _, err := ParseJWT("two.parts")
	if err == nil {
		t.Fatal("expected error for 2-part token")
	}
}

func TestParseJWT_InvalidBase64(t *testing.T) {
	_, _, _, err := ParseJWT("!!!.!!!.!!!")
	if err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestVerifyRS256(t *testing.T) {
	key := testKey(t)
	msg := []byte("test-message")
	hash := sha256.Sum256(msg)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}

	if err := VerifyRS256(&key.PublicKey, msg, sig); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRS256_WrongKey(t *testing.T) {
	key1 := testKey(t)
	key2 := testKey(t)
	msg := []byte("test-message")
	hash := sha256.Sum256(msg)
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key1, crypto.SHA256, hash[:])

	if err := VerifyRS256(&key2.PublicKey, msg, sig); err == nil {
		t.Fatal("expected error with wrong key")
	}
}

func TestVerifyRS256_TamperedMessage(t *testing.T) {
	key := testKey(t)
	msg := []byte("test-message")
	hash := sha256.Sum256(msg)
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])

	if err := VerifyRS256(&key.PublicKey, []byte("tampered"), sig); err == nil {
		t.Fatal("expected error with tampered message")
	}
}

func TestJWKToPublicKey_RSA(t *testing.T) {
	key := testKey(t)
	jwk := JWK{
		Kty: "RSA",
		Kid: "k1",
		N:   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}

	pub, err := JWKToPublicKey(jwk)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected *rsa.PublicKey")
	}
	if rsaPub.N.Cmp(key.PublicKey.N) != 0 {
		t.Error("N mismatch")
	}
	if rsaPub.E != key.PublicKey.E {
		t.Error("E mismatch")
	}
}

func TestJWKToPublicKey_Unsupported(t *testing.T) {
	_, err := JWKToPublicKey(JWK{Kty: "OCT"})
	if err == nil {
		t.Fatal("expected error for OCT key type")
	}
}

func TestPEMToPublicKey(t *testing.T) {
	key := testKey(t)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	pub, err := PEMToPublicKey(pemData)
	if err != nil {
		t.Fatal(err)
	}
	if pub.N.Cmp(key.PublicKey.N) != 0 {
		t.Error("N mismatch")
	}
}

func TestPEMToPublicKey_Invalid(t *testing.T) {
	_, err := PEMToPublicKey([]byte("invalid"))
	if err == nil {
		t.Fatal("expected error for invalid PEM")
	}
}

func TestParseIDTokenClaims(t *testing.T) {
	now := time.Now().Unix()
	payload := map[string]interface{}{
		"iss":        "https://issuer.example.com",
		"sub":        "user-123",
		"aud":        "client-abc",
		"exp":        now + 3600,
		"iat":        now,
		"nonce":      "nonce-123",
		"is_18_plus": true,
		"dob":        "1990-01-01",
		"fin":        "FIN123456",
	}
	plJSON, _ := json.Marshal(payload)

	claims, err := ParseIDTokenClaims(plJSON)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != "https://issuer.example.com" {
		t.Errorf("expected issuer, got %s", claims.Issuer)
	}
	if claims.Subject != "user-123" {
		t.Errorf("expected user-123, got %s", claims.Subject)
	}
	if claims.Audience != "client-abc" {
		t.Errorf("expected client-abc, got %s", claims.Audience)
	}
	if claims.Nonce != "nonce-123" {
		t.Errorf("expected nonce-123, got %s", claims.Nonce)
	}
	if claims.Is18Plus == nil || *claims.Is18Plus != true {
		t.Error("expected is_18_plus true")
	}
	if claims.DOB != "1990-01-01" {
		t.Errorf("expected DOB, got %s", claims.DOB)
	}
	if claims.FIN != "FIN123456" {
		t.Errorf("expected FIN, got %s", claims.FIN)
	}
}

func TestParseIDTokenClaims_AgeClaimNested(t *testing.T) {
	payload := map[string]interface{}{
		"iss":       "https://issuer.example.com",
		"sub":       "user-123",
		"aud":       "client-abc",
		"exp":       time.Now().Unix() + 3600,
		"iat":       time.Now().Unix(),
		"nonce":     "nonce-123",
		"age_claim": map[string]interface{}{"is_18_plus": true},
	}
	plJSON, _ := json.Marshal(payload)

	claims, err := ParseIDTokenClaims(plJSON)
	if err != nil {
		t.Fatal(err)
	}
	if claims.AgeClaim == nil {
		t.Fatal("expected age_claim")
	}
	v, ok := claims.AgeClaim["is_18_plus"].(bool)
	if !ok || !v {
		t.Error("expected is_18_plus true in age_claim")
	}
}

func TestParseIDTokenClaims_ArrayAudience(t *testing.T) {
	payload := map[string]interface{}{
		"iss": "https://issuer.example.com",
		"sub": "user-123",
		"aud": []interface{}{"client-abc", "client-xyz"},
		"exp": time.Now().Unix() + 3600,
		"iat": time.Now().Unix(),
	}
	plJSON, _ := json.Marshal(payload)

	claims, err := ParseIDTokenClaims(plJSON)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Audience != "client-abc" {
		t.Errorf("expected first audience client-abc, got %s", claims.Audience)
	}
}

func TestValidateIDToken(t *testing.T) {
	now := time.Now().Unix()
	claims := &IDTokenClaims{
		Issuer:   "https://issuer.com",
		Subject:  "user-123",
		Audience: "client-abc",
		Expiry:   now + 3600,
		IssuedAt: now,
		Nonce:    "nonce-123",
	}

	err := ValidateIDToken(claims, "https://issuer.com", "client-abc", "nonce-123", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidateIDToken_WrongIssuer(t *testing.T) {
	claims := &IDTokenClaims{Issuer: "wrong", Subject: "u", Audience: "c", Expiry: time.Now().Unix() + 3600}
	err := ValidateIDToken(claims, "expected", "c", "", 30*time.Second)
	if err == nil {
		t.Fatal("expected error for wrong issuer")
	}
}

func TestValidateIDToken_WrongAudience(t *testing.T) {
	claims := &IDTokenClaims{Issuer: "i", Subject: "u", Audience: "wrong", Expiry: time.Now().Unix() + 3600}
	err := ValidateIDToken(claims, "i", "expected", "", 30*time.Second)
	if err == nil {
		t.Fatal("expected error for wrong audience")
	}
}

func TestValidateIDToken_Expired(t *testing.T) {
	claims := &IDTokenClaims{
		Issuer:   "i",
		Subject:  "u",
		Audience: "c",
		Expiry:   time.Now().Unix() - 3600,
	}
	err := ValidateIDToken(claims, "i", "c", "", 0)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestValidateIDToken_WrongNonce(t *testing.T) {
	claims := &IDTokenClaims{
		Issuer:   "i",
		Subject:  "u",
		Audience: "c",
		Expiry:   time.Now().Unix() + 3600,
		Nonce:    "expected-nonce",
	}
	err := ValidateIDToken(claims, "i", "c", "wrong-nonce", 30*time.Second)
	if err == nil {
		t.Fatal("expected error for wrong nonce")
	}
}

func TestValidateIDToken_EmptyNonce(t *testing.T) {
	claims := &IDTokenClaims{
		Issuer:   "i",
		Subject:  "u",
		Audience: "c",
		Expiry:   time.Now().Unix() + 3600,
		Nonce:    "some-nonce",
	}
	err := ValidateIDToken(claims, "i", "c", "", 30*time.Second)
	if err != nil {
		t.Fatal("expected no error when nonce not expected")
	}
}

func TestValidateIDToken_MissingSub(t *testing.T) {
	claims := &IDTokenClaims{
		Issuer:   "i",
		Audience: "c",
		Expiry:   time.Now().Unix() + 3600,
	}
	err := ValidateIDToken(claims, "i", "c", "", 30*time.Second)
	if err == nil {
		t.Fatal("expected error for missing sub")
	}
}

func TestValidateIDToken_MissingExp(t *testing.T) {
	claims := &IDTokenClaims{
		Issuer:  "i",
		Subject: "u",
		Audience: "c",
	}
	err := ValidateIDToken(claims, "i", "c", "", 30*time.Second)
	if err == nil {
		t.Fatal("expected error for missing exp")
	}
}

func TestExtractAgeFromToken_DirectClaim(t *testing.T) {
	trueVal := true
	falseVal := false

	t.Run("is_18_plus true", func(t *testing.T) {
		is18, dob, fin := ExtractAgeFromToken(&IDTokenClaims{Is18Plus: &trueVal})
		if is18 == nil || !*is18 {
			t.Error("expected true")
		}
		if dob || fin {
			t.Error("expected no discarded claims")
		}
	})

	t.Run("is_18_plus false", func(t *testing.T) {
		is18, _, _ := ExtractAgeFromToken(&IDTokenClaims{Is18Plus: &falseVal})
		if is18 == nil || *is18 {
			t.Error("expected false")
		}
	})
}

func TestExtractAgeFromToken_NestedAgeClaim(t *testing.T) {
	is18, _, _ := ExtractAgeFromToken(&IDTokenClaims{
		AgeClaim: map[string]interface{}{"is_18_plus": true},
	})
	if is18 == nil || !*is18 {
		t.Error("expected true from nested age_claim")
	}

	not18, _, _ := ExtractAgeFromToken(&IDTokenClaims{
		AgeClaim: map[string]interface{}{"is_18_plus": false},
	})
	if not18 == nil || *not18 {
		t.Error("expected false from nested age_claim")
	}
}

func TestExtractAgeFromToken_AgeValue(t *testing.T) {
	adult, _, _ := ExtractAgeFromToken(&IDTokenClaims{
		AgeClaim: map[string]interface{}{"age": float64(25)},
	})
	if adult == nil || !*adult {
		t.Error("expected true for age 25")
	}

	minor, _, _ := ExtractAgeFromToken(&IDTokenClaims{
		AgeClaim: map[string]interface{}{"age": float64(16)},
	})
	if minor == nil || *minor {
		t.Error("expected false for age 16")
	}
}

func TestExtractAgeFromToken_MissingClaim(t *testing.T) {
	is18, dob, fin := ExtractAgeFromToken(&IDTokenClaims{})
	if is18 != nil {
		t.Error("expected nil for missing age claim")
	}
	if dob || fin {
		t.Error("expected no discarded claims")
	}
}

func TestExtractAgeFromToken_DiscardPII(t *testing.T) {
	is18, dob, fin := ExtractAgeFromToken(&IDTokenClaims{
		DOB: "1990-01-01",
		FIN: "FIN123456",
	})
	if is18 != nil {
		t.Error("expected nil age claim")
	}
	if !dob {
		t.Error("expected discarded DOB")
	}
	if !fin {
		t.Error("expected discarded FIN")
	}
}

func TestExtractAgeFromToken_AgeClaimWithPII(t *testing.T) {
	trueVal := true
	is18, dob, fin := ExtractAgeFromToken(&IDTokenClaims{
		Is18Plus: &trueVal,
		DOB:      "1990-01-01",
		FIN:      "FIN123456",
	})
	if is18 == nil || !*is18 {
		t.Error("expected true")
	}
	if !dob {
		t.Error("expected discarded DOB")
	}
	if !fin {
		t.Error("expected discarded FIN")
	}
}

func TestOIDCClient_AuthorizeURL(t *testing.T) {
	client := NewOIDCClient(OIDCConfig{
		Issuer:      "https://esignet.example.com",
		ClientID:    "test-client",
		RedirectURI: "https://troth.example.com/callback",
		Scopes:      []string{"openid", "age"},
	})

	url := client.AuthorizeURL("state-123", "nonce-456")
	if !containsStr(url, "state=state-123") {
		t.Error("expected state param")
	}
	if !containsStr(url, "nonce=nonce-456") {
		t.Error("expected nonce param")
	}
	if !containsStr(url, "client_id=test-client") {
		t.Error("expected client_id")
	}
	if !containsStr(url, "scope=openid") || !containsStr(url, "+age") {
		t.Error("expected scope params, got:", url)
	}
}

func TestStore_GenerateAndConsumeState(t *testing.T) {
	s := NewStore(5 * time.Minute)
	state, nonce := s.GenerateState()
	if state == "" || nonce == "" {
		t.Fatal("expected non-empty state/nonce")
	}

	gotNonce, ok := s.ConsumeState(state)
	if !ok {
		t.Fatal("expected state to be consumed")
	}
	if gotNonce != nonce {
		t.Errorf("expected nonce %q, got %q", nonce, gotNonce)
	}

	_, ok = s.ConsumeState(state)
	if ok {
		t.Fatal("expected state to be consumed only once")
	}
}

func TestStore_ExpiredState(t *testing.T) {
	s := NewStore(0)
	state, _ := s.GenerateState()
	_, ok := s.ConsumeState(state)
	if ok {
		t.Fatal("expected state to be expired")
	}
}

func TestStore_ConsumeNonexistentState(t *testing.T) {
	s := NewStore(5 * time.Minute)
	_, ok := s.ConsumeState("nonexistent")
	if ok {
		t.Fatal("expected false for nonexistent state")
	}
}

func TestStore_ConsumeAndRejectNonce(t *testing.T) {
	s := NewStore(5 * time.Minute)
	_, nonce := s.GenerateState()

	if !s.ConsumeNonce(nonce) {
		t.Fatal("expected nonce to be valid")
	}
	if s.ConsumeNonce(nonce) {
		t.Fatal("expected nonce to be consumed only once")
	}
	if s.ConsumeNonce("nonexistent") {
		t.Fatal("expected false for nonexistent nonce")
	}
}

func stringsContains(s, substr string) bool {
	return len(s) >= len(substr) && containsStr(s, substr)
}

func containsStr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestJWKToPublicKey_EC(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xBytes := privateKey.PublicKey.X.Bytes()
	yBytes := privateKey.PublicKey.Y.Bytes()

	jwk := JWK{
		Kty: "EC",
		Kid: "ec-key-1",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}

	pub, err := JWKToPublicKey(jwk)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("expected *ecdsa.PublicKey")
	}
	if ecPub.X.Cmp(privateKey.PublicKey.X) != 0 {
		t.Error("X mismatch")
	}
}

func TestJWKToPublicKey_EC_UnsupportedCurve(t *testing.T) {
	_, err := JWKToPublicKey(JWK{
		Kty: "EC",
		Crv: "P-999",
	})
	if err == nil {
		t.Fatal("expected error for unsupported curve")
	}
}

func TestJWKToPublicKey_InvalidBase64N(t *testing.T) {
	_, err := JWKToPublicKey(JWK{
		Kty: "RSA",
		N:   "!!!invalid-base64!!!",
		E:   "AQAB",
	})
	if err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestJWKToPublicKey_InvalidBase64E(t *testing.T) {
	_, err := JWKToPublicKey(JWK{
		Kty: "RSA",
		N:   base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}),
		E:   "!!!invalid-base64!!!",
	})
	if err == nil {
		t.Fatal("expected error for invalid exponent base64")
	}
}

func TestJWKToPublicKey_EC_P384(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xBytes := privateKey.PublicKey.X.Bytes()
	yBytes := privateKey.PublicKey.Y.Bytes()

	pub, err := JWKToPublicKey(JWK{
		Kty: "EC",
		Crv: "P-384",
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pub.(*ecdsa.PublicKey); !ok {
		t.Fatal("expected *ecdsa.PublicKey")
	}
}

func TestJWKToPublicKey_EC_P521(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xBytes := privateKey.PublicKey.X.Bytes()
	yBytes := privateKey.PublicKey.Y.Bytes()

	pub, err := JWKToPublicKey(JWK{
		Kty: "EC",
		Crv: "P-521",
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pub.(*ecdsa.PublicKey); !ok {
		t.Fatal("expected *ecdsa.PublicKey")
	}
}

func TestJWKToPublicKey_EC_InvalidX(t *testing.T) {
	_, err := JWKToPublicKey(JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   "!!!invalid-base64!!!",
		Y:   base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}),
	})
	if err == nil {
		t.Fatal("expected error for invalid X base64")
	}
}

func TestJWKToPublicKey_EC_InvalidY(t *testing.T) {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	xBytes := privateKey.PublicKey.X.Bytes()

	_, err := JWKToPublicKey(JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   "!!!invalid-base64!!!",
	})
	if err == nil {
		t.Fatal("expected error for invalid Y base64")
	}
}

func TestJWKToPublicKey_DefaultCase(t *testing.T) {
	_, err := JWKToPublicKey(JWK{
		Kty: "OCT",
	})
	if err == nil {
		t.Fatal("expected error for unsupported key type")
	}
}

func TestParseJWT_InvalidJSON(t *testing.T) {
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte("{invalid json"))
	plB64 := base64.RawURLEncoding.EncodeToString([]byte("{}"))
	token := hdrB64 + "." + plB64 + ".signature"

	_, _, _, err := ParseJWT(token)
	if err == nil {
		t.Fatal("expected error for invalid header JSON")
	}
}

func TestParseJWT_InvalidPayloadBase64(t *testing.T) {
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	token := hdrB64 + ".!!!invalid-base64!!!" + ".sig"

	_, _, _, err := ParseJWT(token)
	if err == nil {
		t.Fatal("expected error for invalid payload base64")
	}
}

func TestParseJWT_InvalidSignatureBase64(t *testing.T) {
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	plB64 := base64.RawURLEncoding.EncodeToString([]byte("{}"))
	token := hdrB64 + "." + plB64 + ".!!!invalid-base64!!!"

	_, _, _, err := ParseJWT(token)
	if err == nil {
		t.Fatal("expected error for invalid signature base64")
	}
}

func TestOIDCClient_FetchJWKS_Error(t *testing.T) {
	client := NewOIDCClient(OIDCConfig{
		Issuer:     "http://localhost:1/nonexistent",
		HTTPClient: &http.Client{Timeout: time.Millisecond},
	})

	_, err := client.FetchJWKS(context.Background())
	if err == nil {
		t.Fatal("expected error for unreachable issuer")
	}
}

func TestOIDCClient_ExchangeCode_Error(t *testing.T) {
	client := NewOIDCClient(OIDCConfig{
		Issuer:     "http://localhost:1/nonexistent",
		HTTPClient: &http.Client{Timeout: time.Millisecond},
	})

	_, err := client.ExchangeCode(context.Background(), "some-code")
	if err == nil {
		t.Fatal("expected error for unreachable issuer")
	}
}

func TestOIDCClient_ExchangeCode_BadStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"invalid_grant"}`))
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
	})

	_, err := client.ExchangeCode(context.Background(), "bad-code")
	if err == nil {
		t.Fatal("expected error for bad status")
	}
}

func TestOIDCClient_ExchangeCode_InvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`not json`))
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
	})

	_, err := client.ExchangeCode(context.Background(), "some-code")
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestOIDCClient_FetchJWKS_InvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`not json`))
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
	})

	_, err := client.FetchJWKS(context.Background())
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestVerifyIDToken_WrongAlg(t *testing.T) {
	client := NewOIDCClient(OIDCConfig{
		Issuer: "http://example.com",
	})

	// Token with alg HS256 instead of RS256
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "HS256"})
	plJSON, _ := json.Marshal(map[string]string{"sub": "test"})
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	plB64 := base64.RawURLEncoding.EncodeToString(plJSON)
	token := hdrB64 + "." + plB64 + ".invalidsig"

	_, err := client.VerifyIDToken(context.Background(), token, "")
	if err == nil {
		t.Fatal("expected error for wrong alg")
	}
}

func TestVerifyIDToken_NoMatchingKey(t *testing.T) {
	key := testKey(t)
	jwk := JWK{
		Kty: "RSA",
		Kid: "some-other-key",
		N:   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string][]JWK{"keys": {jwk}})
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
	})

	header := map[string]interface{}{"alg": "RS256", "kid": "missing-key"}
	payload := map[string]interface{}{
		"iss": srv.URL,
		"sub": "test",
		"aud": "",
		"exp": time.Now().Unix() + 3600,
	}
	token := signToken(t, key, header, payload)

	_, err := client.VerifyIDToken(context.Background(), token, "")
	if err == nil {
		t.Fatal("expected error for no matching key")
	}
}

func TestVerifyIDToken_NilKeyInJWKS(t *testing.T) {
	_ = testKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string][]JWK{"keys": {}})
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
	})

	header := map[string]interface{}{"alg": "RS256", "kid": "k1"}
	payload := map[string]interface{}{
		"iss": srv.URL,
		"sub": "test",
		"aud": "",
		"exp": time.Now().Unix() + 3600,
	}
	key := testKey(t)
	token := signToken(t, key, header, payload)

	_, err := client.VerifyIDToken(context.Background(), token, "")
	if err == nil {
		t.Fatal("expected error for empty JWKS")
	}
}

func TestVerifyIDToken_TamperedSignature(t *testing.T) {
	key := testKey(t)
	jwk := JWK{
		Kty: "RSA",
		Kid: "k1",
		N:   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string][]JWK{"keys": {jwk}})
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
		ClientID:   "troth-client",
	})

	header := map[string]interface{}{"alg": "RS256", "kid": "k1"}
	payload := map[string]interface{}{
		"iss": srv.URL,
		"sub": "test",
		"aud": "troth-client",
		"exp": time.Now().Unix() + 3600,
	}
	token := signToken(t, key, header, payload)

	parts := strings.SplitN(token, ".", 3)
	tamperedSig := base64.RawURLEncoding.EncodeToString([]byte("tampered"))
	tamperedToken := parts[0] + "." + parts[1] + "." + tamperedSig

	_, err := client.VerifyIDToken(context.Background(), tamperedToken, "")
	if err == nil {
		t.Fatal("expected error for tampered signature")
	}
}

func TestVerifyIDToken_UnreachableJWKS(t *testing.T) {
	client := NewOIDCClient(OIDCConfig{
		Issuer:     "http://localhost:1",
		HTTPClient: &http.Client{Timeout: time.Millisecond},
	})

	_, err := client.VerifyIDToken(context.Background(), "a.b.c", "")
	if err == nil {
		t.Fatal("expected error for unreachable JWKS")
	}
}

func TestVerifyIDToken_ECJWK(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xBytes := privateKey.PublicKey.X.Bytes()
	yBytes := privateKey.PublicKey.Y.Bytes()

	jwk := JWK{
		Kty: "EC",
		Kid: "ec1",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string][]JWK{"keys": {jwk}})
	}))
	defer srv.Close()

	payload := fmt.Sprintf(`{"iss":"%s","sub":"test","aud":"","exp":%d}`, srv.URL, time.Now().Unix()+3600)
	plB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	hdrs := map[string]interface{}{"alg": "RS256", "kid": "ec1"}
	hdrJSON, _ := json.Marshal(hdrs)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	token := hdrB64 + "." + plB64 + ".invalidsig"

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
	})

	_, err = client.VerifyIDToken(context.Background(), token, "")
	if err == nil {
		t.Fatal("expected error for EC JWK (not RSA)")
	}
}

func TestVerifyIDToken_PIIDiscardLogged(t *testing.T) {
	key := testKey(t)
	jwk := JWK{
		Kty: "RSA",
		Kid: "k1",
		N:   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string][]JWK{"keys": {jwk}})
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		Issuer:     srv.URL,
		HTTPClient: srv.Client(),
		ClientID:   "troth-client",
	})

	header := map[string]interface{}{"alg": "RS256", "kid": "k1"}
	payload := map[string]interface{}{
		"iss": srv.URL,
		"sub": "test-sub",
		"aud": "troth-client",
		"exp": time.Now().Unix() + 3600,
		"dob": "1990-01-01",
		"fin": "FIN123456",
	}
	token := signToken(t, key, header, payload)

	vt, err := client.VerifyIDToken(context.Background(), token, "")
	if err != nil {
		t.Fatal(err)
	}
	if !vt.DiscardedDOB {
		t.Error("expected DOB discarded")
	}
	if !vt.DiscardedFIN {
		t.Error("expected FIN discarded")
	}
}

func TestPEMToPublicKey_NonRSA(t *testing.T) {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	_, err := PEMToPublicKey(pemData)
	if err == nil {
		t.Fatal("expected error for EC key")
	}
}

func TestPEMToPublicKey_InvalidPKIXBytes(t *testing.T) {
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not a valid der")})
	_, err := PEMToPublicKey(pemData)
	if err == nil {
		t.Fatal("expected error for invalid PKIX bytes")
	}
}

func TestConfig_LoadAuthConfig(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://localhost/test")
	t.Setenv("ESIGNET_CLIENT_SECRET", "test-secret")

	cfg, err := LoadAuthConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EsignetIssuer != "https://esignet.example.com" {
		t.Errorf("expected default issuer, got %s", cfg.EsignetIssuer)
	}
	if cfg.Sandbox {
		t.Error("expected sandbox false")
	}
}

func TestConfig_LoadAuthConfig_Sandbox(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://localhost/test")
	t.Setenv("ESIGNET_SANDBOX", "true")

	cfg, err := LoadAuthConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Sandbox {
		t.Error("expected sandbox true")
	}
}

func TestConfig_LoadAuthConfig_MissingDSN(t *testing.T) {
	// Ensure DSN is unset
	t.Setenv("DATABASE_DSN", "")
	_, err := LoadAuthConfig()
	if err == nil {
		t.Fatal("expected error for missing DSN")
	}
}

func TestConfig_LoadAuthConfig_InvalidLogLevel(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://localhost/test")
	t.Setenv("ESIGNET_CLIENT_SECRET", "secret")
	t.Setenv("LOG_LEVEL", "invalid")

	_, err := LoadAuthConfig()
	if err == nil {
		t.Fatal("expected error for invalid log level")
	}
}

func TestConfig_LoadAuthConfig_MissingSecretInProduction(t *testing.T) {
	t.Setenv("DATABASE_DSN", "postgres://localhost/test")
	t.Setenv("ENVIRONMENT", "production")
	t.Setenv("ESIGNET_CLIENT_SECRET", "")

	_, err := LoadAuthConfig()
	if err == nil {
		t.Fatal("expected error for missing secret in non-sandbox mode")
	}
}

func TestConfig_Issuer(t *testing.T) {
	cfg := &Config{Sandbox: false, EsignetIssuer: "https://real.issuer.com"}
	if cfg.Issuer() != "https://real.issuer.com" {
		t.Errorf("expected https://real.issuer.com, got %s", cfg.Issuer())
	}

	cfg.Sandbox = true
	if cfg.Issuer() == "https://real.issuer.com" {
		t.Error("expected sandbox issuer override")
	}
}

func TestConfig_Scopes(t *testing.T) {
	cfg := &Config{EsignetScopes: "openid age profile"}
	scopes := cfg.Scopes()
	if len(scopes) != 3 {
		t.Errorf("expected 3 scopes, got %d", len(scopes))
	}
}

func TestStore_NonExpiredStateWithTTL(t *testing.T) {
	s := NewStore(5 * time.Minute)
	state, nonce := s.GenerateState()

	_, ok := s.ConsumeState(state)
	if !ok {
		t.Fatal("expected state to be valid")
	}
	if !s.ConsumeNonce(nonce) {
		t.Fatal("expected nonce to be valid")
	}
}

func TestBase64URLDecode_Padding(t *testing.T) {
	b, err := base64URLDecode("dGVzdA")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "test" {
		t.Errorf("expected 'test', got '%s'", string(b))
	}
}

func TestParseIDTokenClaims_MissingFields(t *testing.T) {
	payload := []byte(`{}`)
	claims, err := ParseIDTokenClaims(payload)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "" {
		t.Error("expected empty subject")
	}
	if claims.Issuer != "" {
		t.Error("expected empty issuer")
	}
}

func TestParseIDTokenClaims_InvalidJSON(t *testing.T) {
	_, err := ParseIDTokenClaims([]byte(`{invalid json}`))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestExtractAgeFromToken_AgeClaimNoIs18Plus(t *testing.T) {
	is18, _, _ := ExtractAgeFromToken(&IDTokenClaims{
		AgeClaim: map[string]interface{}{"some_other_field": "value"},
	})
	if is18 != nil {
		t.Error("expected nil for age_claim without is_18_plus")
	}
}

func TestExtractAgeFromToken_AgeClaimAgeString(t *testing.T) {
	is18, _, _ := ExtractAgeFromToken(&IDTokenClaims{
		AgeClaim: map[string]interface{}{"age": "twenty"},
	})
	if is18 != nil {
		t.Error("expected nil for non-numeric age")
	}
}

func TestHandler_Callback_EmptyNonce(t *testing.T) {
	handler, _, _ := setupHandlerTest(t, esignet.ProfileAdult)
	state, _ := handler.store.GenerateState()

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code=some-code&state="+state, nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if cr.Success {
		t.Fatal("expected failure (state already consumed)")
	}
}

func TestHandler_Callback_ReusedCode(t *testing.T) {
	handler, _, baseURL := setupHandlerTest(t, esignet.ProfileAdult)

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	// First use
	req1 := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w1 := httptest.NewRecorder()
	handler.Callback(w1, req1)

	var cr1 CallbackResponse
	json.NewDecoder(w1.Result().Body).Decode(&cr1)
	w1.Result().Body.Close()
	if !cr1.Success {
		t.Fatalf("first call should succeed: %s", cr1.Error)
	}

	// Second use - need a new state for the same code, but the mock has consumed it
	state2, _ := handler.store.GenerateState()
	req2 := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+state2, nil)
	w2 := httptest.NewRecorder()
	handler.Callback(w2, req2)

	var cr2 CallbackResponse
	json.NewDecoder(w2.Result().Body).Decode(&cr2)
	w2.Result().Body.Close()
	if cr2.Success {
		t.Fatal("expected failure for reused code")
	}
}

func TestHandler_Callback_ExpiredCodePreset(t *testing.T) {
	handler, _, baseURL := setupHandlerTest(t, esignet.ProfileExpiredAssertion)

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if cr.Success {
		t.Fatal("expected failure for expired assertion")
	}
}



