package auth

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestSession_CreateAndVerify(t *testing.T) {
	cfg := NewSessionConfig()
	cfg.TTL = 5 * time.Minute

	token, err := CreateSession(cfg, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if token.Token == "" {
		t.Fatal("expected non-empty token")
	}

	claims, err := VerifySession(cfg, token.Token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", claims.UserID)
	}
}

func TestSession_Expired(t *testing.T) {
	cfg := NewSessionConfig()
	cfg.TTL = -1 * time.Minute

	token, err := CreateSession(cfg, "user-1")
	if err != nil {
		t.Fatal(err)
	}

	_, err = VerifySession(cfg, token.Token)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestSession_InvalidSignature(t *testing.T) {
	cfg := NewSessionConfig()

	token, err := CreateSession(cfg, "user-1")
	if err != nil {
		t.Fatal(err)
	}

	tampered := token.Token + "tampered"

	_, err = VerifySession(cfg, tampered)
	if err == nil {
		t.Fatal("expected error for tampered token")
	}
}

func TestSession_WrongKey(t *testing.T) {
	cfg1 := NewSessionConfig()
	cfg2 := NewSessionConfig()

	token, err := CreateSession(cfg1, "user-1")
	if err != nil {
		t.Fatal(err)
	}

	_, err = VerifySession(cfg2, token.Token)
	if err == nil {
		t.Fatal("expected error for wrong key")
	}
}

func TestSession_InvalidFormat(t *testing.T) {
	cfg := NewSessionConfig()

	_, err := VerifySession(cfg, "not-a-jwt")
	if err == nil {
		t.Fatal("expected error for invalid format")
	}

	_, err = VerifySession(cfg, "a.b")
	if err == nil {
		t.Fatal("expected error for 2-part token")
	}
}

func TestSession_InvalidPayload(t *testing.T) {
	cfg := NewSessionConfig()

	invalidToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) +
		"." +
		base64.RawURLEncoding.EncodeToString([]byte(`invalid json`)) +
		".signature"

	_, err := VerifySession(cfg, invalidToken)
	if err == nil {
		t.Fatal("expected error for invalid payload")
	}
}

func TestSession_WrongIssuer(t *testing.T) {
	cfg := NewSessionConfig()
	cfg.Issuer = "troth"

	token, err := CreateSession(cfg, "user-1")
	if err != nil {
		t.Fatal(err)
	}

	cfg.Issuer = "different"

	_, err = VerifySession(cfg, token.Token)
	if err == nil {
		t.Fatal("expected error for wrong issuer")
	}
}

func TestSession_MissingUserID(t *testing.T) {
	cfg := NewSessionConfig()

	claims := SessionClaims{
		UserID:    "",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(5 * time.Minute).Unix(),
		Issuer:    cfg.Issuer,
		JTI:       "test",
	}

	payload, _ := json.Marshal(claims)
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	token := headerB64 + "." + payloadB64 + ".dummy"

	_, err := VerifySession(cfg, token)
	if err == nil {
		t.Fatal("expected error for missing user_id")
	}
}

func TestSession_DefaultConfig(t *testing.T) {
	cfg := DefaultSessionConfig
	if cfg.TTL != 5*time.Minute {
		t.Errorf("expected 5min TTL, got %v", cfg.TTL)
	}
	if cfg.Issuer != "troth-fast-auth" {
		t.Errorf("expected troth-fast-auth, got %s", cfg.Issuer)
	}
}

func TestNewSessionConfig_GeneratesSecret(t *testing.T) {
	cfg1 := NewSessionConfig()
	cfg2 := NewSessionConfig()

	if len(cfg1.Secret) != 32 {
		t.Errorf("expected 32 byte secret, got %d", len(cfg1.Secret))
	}

	equal := true
	for i := range cfg1.Secret {
		if cfg1.Secret[i] != cfg2.Secret[i] {
			equal = false
			break
		}
	}
	if equal {
		t.Error("expected different secrets")
	}
}
