package oauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

var (
	ErrAlgConfusion       = errors.New("alg confusion attack detected: algorithm must be RS256 or ES256")
	ErrKeyNotFound        = errors.New("signing key not found")
	ErrVerificationFailed = errors.New("token signature verification failed")
	ErrTokenExpired       = errors.New("token has expired")
)

type tokenSigner struct {
	mu    sync.RWMutex
	keys  []*signingKey
	keyID int
	now   func() time.Time
}

type signingKey struct {
	ID        string
	Alg       string
	PrivKey   crypto.PrivateKey
	PubKey    crypto.PublicKey
	CreatedAt time.Time
	ExpiresAt *time.Time
}

type tokenClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Exp      int64  `json:"exp"`
	Iat      int64  `json:"iat"`
	JTI      string `json:"jti"`
	Is18Plus bool   `json:"is_18_plus"`
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwk struct {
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

type jwks struct {
	Keys []jwk `json:"keys"`
}

func newTokenSigner(now func() time.Time) *tokenSigner {
	ts := &tokenSigner{
		keys: make([]*signingKey, 0),
		now:  now,
	}
	ts.AddKey("RS256")
	ts.AddKey("ES256")
	return ts
}

func (ts *tokenSigner) AddKey(alg string) *signingKey {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.keyID++

	kid := fmt.Sprintf("key-%d", ts.keyID)

	var priv crypto.PrivateKey
	var pub crypto.PublicKey

	switch alg {
	case "RS256":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(fmt.Sprintf("failed to generate RSA key: %v", err))
		}
		priv = key
		pub = &key.PublicKey
	case "ES256":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(fmt.Sprintf("failed to generate EC key: %v", err))
		}
		priv = key
		pub = &key.PublicKey
	default:
		panic(fmt.Sprintf("unsupported algorithm: %s", alg))
	}

	sk := &signingKey{
		ID:        kid,
		Alg:       alg,
		PrivKey:   priv,
		PubKey:    pub,
		CreatedAt: ts.now(),
	}
	ts.keys = append(ts.keys, sk)
	return sk
}

func (ts *tokenSigner) GetActiveKeys() []*signingKey {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	res := make([]*signingKey, len(ts.keys))
	copy(res, ts.keys)
	return res
}

func (ts *tokenSigner) Sign(claims *tokenClaims) (string, error) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()

	if len(ts.keys) == 0 {
		return "", errors.New("no signing keys available")
	}

	key := ts.keys[len(ts.keys)-1]

	header := jwsHeader{
		Alg: key.Alg,
		Kid: key.ID,
		Typ: "JWT",
	}
	hdrJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal header: %w", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal claims: %w", err)
	}

	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := hdrB64 + "." + payloadB64

	sig, err := signBytes(key.Alg, key.PrivKey, []byte(signingInput))
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return signingInput + "." + sigB64, nil
}

func signBytes(alg string, priv crypto.PrivateKey, data []byte) ([]byte, error) {
	hash := sha256.Sum256(data)
	switch alg {
	case "RS256":
		rsaKey, ok := priv.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not RSA private key")
		}
		return rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, hash[:])
	case "ES256":
		ecKey, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("key is not ECDSA private key")
		}
		r, s, err := ecdsa.Sign(rand.Reader, ecKey, hash[:])
		if err != nil {
			return nil, err
		}
		return marshalECDSASignature(r, s)
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", alg)
	}
}

func (ts *tokenSigner) Verify(rawToken string) (*tokenClaims, *jwsHeader, error) {
	header, payload, _, err := splitJWT(rawToken)
	if err != nil {
		return nil, nil, err
	}

	var hdr jwsHeader
	if err := json.Unmarshal(header, &hdr); err != nil {
		return nil, nil, fmt.Errorf("parse header: %w", err)
	}

	if err := validateAlg(hdr.Alg); err != nil {
		return nil, nil, err
	}

	ts.mu.RLock()
	var matchedKey *signingKey
	for _, k := range ts.keys {
		if k.ID == hdr.Kid {
			matchedKey = k
			break
		}
	}
	ts.mu.RUnlock()

	if matchedKey == nil {
		return nil, nil, fmt.Errorf("%w: kid=%s", ErrKeyNotFound, hdr.Kid)
	}

	if matchedKey.Alg != hdr.Alg {
		return nil, nil, fmt.Errorf("%w: header alg=%s key alg=%s", ErrAlgConfusion, hdr.Alg, matchedKey.Alg)
	}

	parts := splitString(rawToken, ".")
	if len(parts) != 3 {
		return nil, nil, errors.New("malformed JWT")
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, fmt.Errorf("decode signature: %w", err)
	}

	if err := verifyBytes(hdr.Alg, matchedKey.PubKey, []byte(signingInput), sig); err != nil {
		return nil, nil, err
	}

	var claims tokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, nil, fmt.Errorf("parse claims: %w", err)
	}

	return &claims, &hdr, nil
}

func validateAlg(alg string) error {
	switch alg {
	case "RS256", "ES256":
		return nil
	default:
		return fmt.Errorf("%w: %s", ErrAlgConfusion, alg)
	}
}

func verifyBytes(alg string, pub crypto.PublicKey, data, sig []byte) error {
	hash := sha256.Sum256(data)
	switch alg {
	case "RS256":
		rsaKey, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key is not RSA public key")
		}
		if err := rsa.VerifyPKCS1v15(rsaKey, crypto.SHA256, hash[:], sig); err != nil {
			return fmt.Errorf("%w: %v", ErrVerificationFailed, err)
		}
		return nil
	case "ES256":
		ecKey, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key is not ECDSA public key")
		}
		r, s, err := unmarshalECDSASignature(sig)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrVerificationFailed, err)
		}
		if !ecdsa.Verify(ecKey, hash[:], r, s) {
			return ErrVerificationFailed
		}
		return nil
	default:
		return fmt.Errorf("unsupported algorithm: %s", alg)
	}
}

func splitJWT(raw string) (header, payload, signature []byte, err error) {
	parts := splitString(raw, ".")
	if len(parts) != 3 {
		return nil, nil, nil, errors.New("malformed JWT: expected 3 parts")
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode header: %w", err)
	}
	pld, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode payload: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode signature: %w", err)
	}
	return hdr, pld, sig, nil
}

func (ts *tokenSigner) JWKS() *jwks {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	var keys []jwk
	for _, k := range ts.keys {
		keys = append(keys, publicKeyToJWK(k.PubKey, k.Alg, k.ID))
	}
	return &jwks{Keys: keys}
}

func publicKeyToJWK(pub crypto.PublicKey, alg, kid string) jwk {
	switch alg {
	case "RS256":
		rsaKey, ok := pub.(*rsa.PublicKey)
		if !ok {
			return jwk{}
		}
		n := base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes())
		eBig := big.NewInt(int64(rsaKey.E))
		e := base64.RawURLEncoding.EncodeToString(eBig.Bytes())
		return jwk{
			Kty: "RSA",
			Kid: kid,
			Use: "sig",
			Alg: "RS256",
			N:   n,
			E:   e,
		}
	case "ES256":
		ecKey, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return jwk{}
		}
		x := base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes())
		y := base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes())
		return jwk{
			Kty: "EC",
			Kid: kid,
			Use: "sig",
			Alg: "ES256",
			Crv: "P-256",
			X:   x,
			Y:   y,
		}
	default:
		return jwk{}
	}
}

func marshalECDSASignature(r, s *big.Int) ([]byte, error) {
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	rLen := len(rBytes)
	sLen := len(sBytes)

	if rLen > 32 || sLen > 32 {
		return nil, errors.New("signature integers too large for P-256")
	}

	sig := make([]byte, 64)
	copy(sig[32-rLen:], rBytes)
	copy(sig[64-sLen:], sBytes)
	return sig, nil
}

func unmarshalECDSASignature(sig []byte) (*big.Int, *big.Int, error) {
	if len(sig) != 64 {
		return nil, nil, fmt.Errorf("invalid ECDSA signature length: %d", len(sig))
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return r, s, nil
}

func (ts *tokenSigner) HasSymmetricKey() bool {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	for _, k := range ts.keys {
		if k.Alg == "HS256" {
			return true
		}
	}
	return false
}

func isHMACSymmetric(sig []byte, key []byte, data []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	expected := mac.Sum(nil)
	return hmac.Equal(sig, expected)
}

func splitString(s, sep string) []string {
	var result []string
	start := 0
	for i := 0; i < len(s); i++ {
		if string(s[i]) == sep {
			result = append(result, s[start:i])
			start = i + 1
		}
	}
	if start <= len(s) {
		result = append(result, s[start:])
	}
	return result
}

var _ crypto.PublicKey = (*rsa.PublicKey)(nil)
var _ crypto.PublicKey = (*ecdsa.PublicKey)(nil)

func (ts *tokenSigner) LoadKeyFromPEM(pemBytes []byte, alg string) (*signingKey, error) {
	block, _ := pemDecode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to parse PEM block")
	}

	var priv crypto.PrivateKey
	var err error

	switch alg {
	case "RS256":
		priv, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			priv, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		}
	case "ES256":
		priv, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			priv, err = x509.ParseECPrivateKey(block.Bytes)
		}
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", alg)
	}
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.keyID++

	kid := fmt.Sprintf("key-%d", ts.keyID)

	var pub crypto.PublicKey
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	}

	sk := &signingKey{
		ID:        kid,
		Alg:       alg,
		PrivKey:   priv,
		PubKey:    pub,
		CreatedAt: ts.now(),
	}
	ts.keys = append(ts.keys, sk)
	return sk, nil
}

func pemDecode(pemData []byte) (*pemBlock, error) {
	return pemDecodeBytes(pemData)
}

type pemBlock struct {
	Type string
	Bytes []byte
}

func pemDecodeBytes(data []byte) (*pemBlock, error) {
	const pemBegin = "-----BEGIN "
	const pemEnd = "-----END "

	dataStr := string(data)

	startIdx := indexOf(dataStr, pemBegin)
	if startIdx < 0 {
		return nil, errors.New("no PEM header found")
	}

	endOfFirstLine := indexOf(dataStr[startIdx:], "\n")
	if endOfFirstLine < 0 {
		return nil, errors.New("malformed PEM: no newline after header")
	}
	headerLine := dataStr[startIdx : startIdx+endOfFirstLine]
	pemType := headerLine[len(pemBegin):]
	if len(pemType) > 5 {
		pemType = pemType[:len(pemType)-5]
	}

	bodyStart := startIdx + endOfFirstLine + 1
	endMarker := pemEnd + pemType + "-----"
	endIdx := indexOf(dataStr[bodyStart:], endMarker)
	if endIdx < 0 {
		return nil, errors.New("no PEM footer found")
	}

	base64Data := dataStr[bodyStart : bodyStart+endIdx]
	decoded, err := base64.StdEncoding.DecodeString(cleanPEMBase64(base64Data))
	if err != nil {
		return nil, fmt.Errorf("decode PEM base64: %w", err)
	}

	return &pemBlock{Type: pemType, Bytes: decoded}, nil
}

func cleanPEMBase64(s string) string {
	var result []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == ' ' || c == '\t' {
			continue
		}
		result = append(result, c)
	}
	return string(result)
}

func indexOf(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}
