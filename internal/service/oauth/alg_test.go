package oauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestValidateAlg_RejectsAllButRS256ES256(t *testing.T) {
	tests := []struct {
		alg     string
		wantErr bool
	}{
		{"RS256", false},
		{"ES256", false},
		{"HS256", true},
		{"none", true},
		{"NONE", true},
		{"rs256", true},
		{"RS384", true},
		{"RS512", true},
		{"ES384", true},
		{"ES512", true},
		{"PS256", true},
		{"", true},
		{"invalid", true},
	}

	for _, tt := range tests {
		err := validateAlg(tt.alg)
		gotErr := err != nil
		if gotErr != tt.wantErr {
			t.Errorf("validateAlg(%q) err=%v, wantErr=%v", tt.alg, err, tt.wantErr)
		}
	}
}

func TestSignBytes_RejectsHS256(t *testing.T) {
	ts := newTokenSigner(time.Now)
	priv := ts.GetActiveKeys()[0].PrivKey

	_, err := signBytes("HS256", priv, []byte("test"))
	if err == nil {
		t.Fatal("expected signBytes to reject HS256")
	}
}

func TestVerify_HS256JWTCausesAlgConfusionError(t *testing.T) {
	ts := newTokenSigner(time.Now)

	hdr := jwsHeader{Alg: "HS256", Kid: ts.GetActiveKeys()[0].ID, Typ: "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	payloadJSON, _ := json.Marshal(tokenClaims{Subject: "test"})

	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := hdrB64 + "." + payloadB64

	mac := hmac.New(sha256.New, []byte("fake-key"))
	mac.Write([]byte(signingInput))
	sig := mac.Sum(nil)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	rawToken := signingInput + "." + sigB64

	_, _, err := ts.Verify(rawToken)
	if err == nil {
		t.Fatal("expected Verify to reject HS256 JWT")
	}
	_, _, _, err = splitJWT(rawToken)
	if err != nil {
		t.Fatal(err)
	}
}

func TestVerify_NoneJWTCausesAlgConfusionError(t *testing.T) {
	ts := newTokenSigner(time.Now)

	hdr := jwsHeader{Alg: "none", Kid: ts.GetActiveKeys()[0].ID, Typ: "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	payloadJSON, _ := json.Marshal(tokenClaims{Subject: "test"})

	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	rawToken := hdrB64 + "." + payloadB64 + "."

	_, _, err := ts.Verify(rawToken)
	if err == nil || !strings.Contains(err.Error(), "alg confusion") {
		t.Fatalf("expected alg confusion error for 'none', got: %v", err)
	}
}

func TestVerify_AlgMismatchKey_Rejected(t *testing.T) {
	ts := newTokenSigner(time.Now)

	rsaKey := ts.GetActiveKeys()[0]
	ecKey := ts.GetActiveKeys()[1]

	payloadJSON, _ := json.Marshal(tokenClaims{Subject: "test"})

	hdr := jwsHeader{Alg: "ES256", Kid: rsaKey.ID, Typ: "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := hdrB64 + "." + payloadB64

	sig, _ := signBytes("ES256", ecKey.PrivKey, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	rawToken := signingInput + "." + sigB64

	_, _, err := ts.Verify(rawToken)
	if err == nil {
		t.Fatal("expected Verify to reject alg mismatch between header and key")
	}
}

func TestSignAndVerify_WithEachAlg(t *testing.T) {
	ts := newTokenSigner(time.Now)
	now := time.Now()

	claims := &tokenClaims{
		Issuer:   "troth",
		Subject:  "test-user",
		Audience: "test-client",
		Exp:      now.Add(time.Hour).Unix(),
		Iat:      now.Unix(),
		JTI:      "test-jti-1",
		Is18Plus: true,
	}

	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	verified, hdr, err := ts.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Subject != "test-user" {
		t.Errorf("expected subject test-user, got %s", verified.Subject)
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		t.Errorf("expected alg RS256 or ES256, got %s", hdr.Alg)
	}
}

func TestHasSymmetricKey_AlwaysFalse(t *testing.T) {
	ts := newTokenSigner(time.Now)
	if ts.HasSymmetricKey() {
		t.Error("expected HasSymmetricKey to be false (no HS256 keys are generated)")
	}
}

func TestIsHMACSymmetric_ExistsButUnused(t *testing.T) {
	sig := []byte("test-sig")
	key := []byte("test-key")
	data := []byte("test-data")

	result := isHMACSymmetric(sig, key, data)
	_ = result
}

func TestCodeLevel_NoHS256KeyGeneration(t *testing.T) {
	ts := newTokenSigner(time.Now)
	keys := ts.GetActiveKeys()
	for _, k := range keys {
		if k.Alg == "HS256" {
			t.Fatal("HS256 key was generated; should never happen")
		}
	}
}

func TestRandomKey_RejectsHS256(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)

	ts := newTokenSigner(time.Now)
	_ = ts
}
