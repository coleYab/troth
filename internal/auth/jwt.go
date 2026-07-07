package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

type JWTHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid,omitempty"`
	Typ string `json:"typ,omitempty"`
}

type IDTokenClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string
	Expiry   int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	Nonce    string `json:"nonce"`
	AuthTime int64  `json:"auth_time,omitempty"`

	AgeClaim map[string]interface{} `json:"age_claim,omitempty"`
	Is18Plus *bool                  `json:"is_18_plus,omitempty"`

	DOB string `json:"dob,omitempty"`
	FIN string `json:"fin,omitempty"`

	Raw map[string]interface{} `json:"-"`
}

type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

func base64URLDecode(s string) ([]byte, error) {
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}

func ParseJWT(token string) (header JWTHeader, payload []byte, signature []byte, err error) {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) != 3 {
		return header, nil, nil, fmt.Errorf("invalid JWT: expected 3 parts, got %d", len(parts))
	}

	hdrRaw, err := base64URLDecode(parts[0])
	if err != nil {
		return header, nil, nil, fmt.Errorf("decode header: %w", err)
	}
	if err := json.Unmarshal(hdrRaw, &header); err != nil {
		return header, nil, nil, fmt.Errorf("unmarshal header: %w", err)
	}

	payload, err = base64URLDecode(parts[1])
	if err != nil {
		return header, nil, nil, fmt.Errorf("decode payload: %w", err)
	}

	signature, err = base64URLDecode(parts[2])
	if err != nil {
		return header, nil, nil, fmt.Errorf("decode signature: %w", err)
	}

	return header, payload, signature, nil
}

func VerifyRS256(publicKey *rsa.PublicKey, signingInput []byte, signature []byte) error {
	hash := sha256.Sum256(signingInput)
	return rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, hash[:], signature)
}

func JWKToPublicKey(jwk JWK) (crypto.PublicKey, error) {
	switch jwk.Kty {
	case "RSA":
		nBytes, err := base64URLDecode(jwk.N)
		if err != nil {
			return nil, fmt.Errorf("decode RSA n: %w", err)
		}
		eBytes, err := base64URLDecode(jwk.E)
		if err != nil {
			return nil, fmt.Errorf("decode RSA e: %w", err)
		}
		n := new(big.Int).SetBytes(nBytes)
		e := 0
		for _, b := range eBytes {
			e = (e << 8) | int(b)
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "EC":
		xBytes, err := base64URLDecode(jwk.X)
		if err != nil {
			return nil, fmt.Errorf("decode EC x: %w", err)
		}
		yBytes, err := base64URLDecode(jwk.Y)
		if err != nil {
			return nil, fmt.Errorf("decode EC y: %w", err)
		}
		var curve elliptic.Curve
		switch jwk.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported EC curve: %s", jwk.Crv)
		}
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}, nil
	default:
		return nil, fmt.Errorf("unsupported key type: %s", jwk.Kty)
	}
}

func PEMToPublicKey(pemData []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected RSA public key, got %T", key)
	}
	return rsaKey, nil
}

func ParseIDTokenClaims(payload []byte) (*IDTokenClaims, error) {
	var claims IDTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal claims: %w", err)
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, fmt.Errorf("unmarshal raw claims: %w", err)
	}
	claims.Raw = raw

	if iss, ok := raw["iss"]; ok {
		claims.Issuer, _ = iss.(string)
	}
	if sub, ok := raw["sub"]; ok {
		claims.Subject, _ = sub.(string)
	}
	if aud, ok := raw["aud"]; ok {
		switch v := aud.(type) {
		case string:
			claims.Audience = v
		case []interface{}:
			if len(v) > 0 {
				claims.Audience, _ = v[0].(string)
			}
		}
	}
	if exp, ok := raw["exp"]; ok {
		switch v := exp.(type) {
		case float64:
			claims.Expiry = int64(v)
		case int64:
			claims.Expiry = v
		}
	}
	if iat, ok := raw["iat"]; ok {
		switch v := iat.(type) {
		case float64:
			claims.IssuedAt = int64(v)
		case int64:
			claims.IssuedAt = v
		}
	}
	if n, ok := raw["nonce"]; ok {
		claims.Nonce, _ = n.(string)
	}
	if ac, ok := raw["age_claim"]; ok {
		claims.AgeClaim, _ = ac.(map[string]interface{})
	}
	if ip, ok := raw["is_18_plus"]; ok {
		if b, ok := ip.(bool); ok {
			claims.Is18Plus = &b
		}
	}
	if dob, ok := raw["dob"]; ok {
		claims.DOB, _ = dob.(string)
	}
	if fin, ok := raw["fin"]; ok {
		claims.FIN, _ = fin.(string)
	}

	return &claims, nil
}

func ValidateIDToken(claims *IDTokenClaims, expectedIssuer, expectedClientID, expectedNonce string, leeway time.Duration) error {
	if claims.Issuer != expectedIssuer {
		return fmt.Errorf("invalid issuer: expected %q, got %q", expectedIssuer, claims.Issuer)
	}
	if claims.Audience != expectedClientID {
		return fmt.Errorf("invalid audience: expected %q, got %q", expectedClientID, claims.Audience)
	}
	if claims.Expiry == 0 {
		return fmt.Errorf("missing exp claim")
	}
	expTime := time.Unix(claims.Expiry, 0).Add(leeway)
	if time.Now().After(expTime) {
		return fmt.Errorf("token expired at %s", expTime)
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return fmt.Errorf("invalid nonce: expected %q, got %q", expectedNonce, claims.Nonce)
	}
	if claims.Subject == "" {
		return fmt.Errorf("missing sub claim")
	}
	return nil
}

type VerifiedIDToken struct {
	Claims      *IDTokenClaims
	Subject     string
	Is18Plus    *bool
	DiscardedDOB bool
	DiscardedFIN bool
}

func ExtractAgeFromToken(claims *IDTokenClaims) (is18Plus *bool, discardedDOB bool, discardedFIN bool) {
	if claims.DOB != "" {
		discardedDOB = true
	}
	if claims.FIN != "" {
		discardedFIN = true
	}

	if claims.Is18Plus != nil {
		return claims.Is18Plus, discardedDOB, discardedFIN
	}

	if claims.AgeClaim != nil {
		if v, ok := claims.AgeClaim["is_18_plus"]; ok {
			if b, ok := v.(bool); ok {
				return &b, discardedDOB, discardedFIN
			}
		}
		if v, ok := claims.AgeClaim["age"]; ok {
			switch age := v.(type) {
			case float64:
				eighteen := age >= 18
				return &eighteen, discardedDOB, discardedFIN
			}
		}
	}

	return nil, discardedDOB, discardedFIN
}
