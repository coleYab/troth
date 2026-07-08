package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type SessionConfig struct {
	Secret      []byte
	TTL         time.Duration
	Issuer      string
}

var DefaultSessionConfig = SessionConfig{
	TTL:    5 * time.Minute,
	Issuer: "troth-fast-auth",
}

type SessionClaims struct {
	UserID    string `json:"uid"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	Issuer    string `json:"iss"`
	JTI       string `json:"jti"`
}

type SessionToken struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
}

func NewSessionConfig() SessionConfig {
	secret := make([]byte, 32)
	rand.Read(secret)
	cfg := DefaultSessionConfig
	cfg.Secret = secret
	return cfg
}

func CreateSession(cfg SessionConfig, userID string) (*SessionToken, error) {
	now := time.Now()
	jti := make([]byte, 16)
	rand.Read(jti)

	claims := SessionClaims{
		UserID:    userID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(cfg.TTL).Unix(),
		Issuer:    cfg.Issuer,
		JTI:       base64.RawURLEncoding.EncodeToString(jti),
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("marshal claims: %w", err)
	}

	header := `{"alg":"HS256","typ":"JWT"}`
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(header))
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)

	signingInput := headerB64 + "." + payloadB64
	mac := hmac.New(sha256.New, cfg.Secret)
	mac.Write([]byte(signingInput))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	token := signingInput + "." + signature

	return &SessionToken{
		Token:     token,
		ExpiresAt: claims.ExpiresAt,
	}, nil
}

func VerifySession(cfg SessionConfig, token string) (*SessionClaims, error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid token format")
	}

	signingInput := parts[0] + "." + parts[1]

	mac := hmac.New(sha256.New, cfg.Secret)
	mac.Write([]byte(signingInput))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return nil, fmt.Errorf("invalid signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}

	var claims SessionClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}

	if claims.Issuer != cfg.Issuer {
		return nil, fmt.Errorf("invalid issuer: %s", claims.Issuer)
	}

	if time.Now().Unix() > claims.ExpiresAt {
		return nil, fmt.Errorf("token expired")
	}

	if claims.UserID == "" {
		return nil, fmt.Errorf("missing user_id")
	}

	return &claims, nil
}
