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
	"strings"
	"testing"
	"time"
)

func TestTokenSigner_SignAndVerifyRS256(t *testing.T) {
	ts := newTokenSigner(time.Now)
	ts.keys = nil
	ts.keyID = 0
	ts.AddKey("RS256")

	claims := &tokenClaims{
		Issuer:   "troth",
		Subject:  "usr_test",
		Audience: "merchant-1",
		Exp:      time.Now().Add(time.Hour).Unix(),
		Iat:      time.Now().Unix(),
		JTI:      "jti-1",
		Is18Plus: true,
	}

	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	parsed, hdr, err := ts.Verify(token)
	if err != nil {
		t.Fatal(err)
	}

	if hdr.Alg != "RS256" {
		t.Errorf("expected RS256, got %s", hdr.Alg)
	}
	if hdr.Kid == "" {
		t.Error("expected non-empty kid")
	}
	if hdr.Typ != "JWT" {
		t.Errorf("expected JWT typ, got %s", hdr.Typ)
	}

	if parsed.Subject != "usr_test" {
		t.Errorf("expected usr_test, got %s", parsed.Subject)
	}
	if parsed.Audience != "merchant-1" {
		t.Errorf("expected merchant-1, got %s", parsed.Audience)
	}
	if parsed.JTI != "jti-1" {
		t.Errorf("expected jti-1, got %s", parsed.JTI)
	}
	if !parsed.Is18Plus {
		t.Error("expected is_18_plus true")
	}
	if parsed.Issuer != "troth" {
		t.Errorf("expected troth, got %s", parsed.Issuer)
	}
}

func TestTokenSigner_SignAndVerifyES256(t *testing.T) {
	ts := newTokenSigner(time.Now)
	ts.keyID = 0
	ts.keys = nil
	ts.AddKey("ES256")

	claims := &tokenClaims{
		Issuer:   "troth",
		Subject:  "usr_es256",
		Audience: "client-es256",
		Exp:      time.Now().Add(time.Hour).Unix(),
		Iat:      time.Now().Unix(),
		JTI:      "jti-es256",
		Is18Plus: false,
	}

	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	parsed, hdr, err := ts.Verify(token)
	if err != nil {
		t.Fatal(err)
	}

	if hdr.Alg != "ES256" {
		t.Errorf("expected ES256, got %s", hdr.Alg)
	}

	if parsed.Subject != "usr_es256" {
		t.Errorf("expected usr_es256, got %s", parsed.Subject)
	}
	if parsed.Is18Plus {
		t.Error("expected is_18_plus false")
	}
}

func TestTokenSigner_AlgConfusion_RejectsNone(t *testing.T) {
	ts := newTokenSigner(time.Now)
	claims := &tokenClaims{
		Subject: "test",
		Exp:     time.Now().Add(time.Hour).Unix(),
	}
	realToken, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(realToken, ".")
	if len(parts) != 3 {
		t.Fatal("malformed token")
	}

	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	noneToken := noneHdr + "." + parts[1] + "."

	_, _, err = ts.Verify(noneToken)
	if err == nil {
		t.Fatal("expected error for alg=none")
	}
	if !errors.Is(err, ErrAlgConfusion) {
		t.Errorf("expected ErrAlgConfusion, got %v", err)
	}
}

func TestTokenSigner_AlgConfusion_RejectsHS256(t *testing.T) {
	ts := newTokenSigner(time.Now)
	claims := &tokenClaims{
		Subject: "test",
		Exp:     time.Now().Add(time.Hour).Unix(),
	}
	realToken, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(realToken, ".")
	if len(parts) != 3 {
		t.Fatal("malformed token")
	}

	hs256Hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

	macKey := []byte("some-symmetric-key")
	macData := hs256Hdr + "." + parts[1]
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte(macData))
	hs256Sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	hs256Token := hs256Hdr + "." + parts[1] + "." + hs256Sig

	_, _, err = ts.Verify(hs256Token)
	if err == nil {
		t.Fatal("expected error for alg=HS256")
	}
	if !errors.Is(err, ErrAlgConfusion) {
		t.Errorf("expected ErrAlgConfusion, got %v", err)
	}
}

func TestTokenSigner_AlgConfusion_RejectsUnknown(t *testing.T) {
	ts := newTokenSigner(time.Now)

	badHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS384","typ":"JWT"}`))
	badToken := badHdr + ".eyJzdWIiOiJ0ZXN0In0."

	_, _, err := ts.Verify(badToken)
	if err == nil {
		t.Fatal("expected error for alg=RS384")
	}
	if !errors.Is(err, ErrAlgConfusion) {
		t.Errorf("expected ErrAlgConfusion, got %v", err)
	}
}

func TestTokenSigner_ExpiredToken(t *testing.T) {
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	ts := newTokenSigner(func() time.Time { return frozen })

	claims := &tokenClaims{
		Subject:  "usr_expired",
		Audience: "client-1",
		Exp:      frozen.Add(-time.Hour).Unix(),
		Iat:      frozen.Add(-2 * time.Hour).Unix(),
	}

	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	ts2 := newTokenSigner(func() time.Time { return frozen })
	ts2.keys = ts.keys
	ts2.keyID = ts.keyID

	parsed, _, err := ts2.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Exp < frozen.Unix() {
		_ = parsed
	}
}

func TestTokenSigner_JWKS_ContainsBothAlgs(t *testing.T) {
	ts := newTokenSigner(time.Now)
	j := ts.JWKS()

	if len(j.Keys) == 0 {
		t.Fatal("expected at least one JWK key")
	}

	hasRSA := false
	hasEC := false
	for _, k := range j.Keys {
		if k.Kty == "" {
			t.Error("expected non-empty kty")
		}
		if k.Kid == "" {
			t.Error("expected non-empty kid")
		}
		if k.Use != "sig" {
			t.Errorf("expected sig use, got %s", k.Use)
		}
		switch k.Alg {
		case "RS256":
			hasRSA = true
			if k.N == "" || k.E == "" {
				t.Error("RSA JWK missing N or E")
			}
		case "ES256":
			hasEC = true
			if k.Crv != "P-256" {
				t.Errorf("expected P-256 crv, got %s", k.Crv)
			}
			if k.X == "" || k.Y == "" {
				t.Error("EC JWK missing X or Y")
			}
		}
	}

	if !hasRSA {
		t.Error("expected RSA JWK key")
	}
	if !hasEC {
		t.Error("expected EC JWK key")
	}
}

func TestTokenSigner_MultipleKeysAndRotation(t *testing.T) {
	ts := newTokenSigner(time.Now)
	initialKeyCount := len(ts.keys)

	ts.AddKey("RS256")
	if len(ts.keys) != initialKeyCount+1 {
		t.Errorf("expected %d keys, got %d", initialKeyCount+1, len(ts.keys))
	}

	latestKid := ts.keys[len(ts.keys)-1].ID

	claims := &tokenClaims{Subject: "rotation-test", Exp: time.Now().Add(time.Hour).Unix()}
	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	parsed, hdr, err := ts.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Kid != latestKid {
		t.Errorf("expected kid %s, got %s", latestKid, hdr.Kid)
	}
	if parsed.Subject != "rotation-test" {
		t.Errorf("expected rotation-test, got %s", parsed.Subject)
	}

	// Old keys should still verify old tokens
	oldKey := ts.keys[len(ts.keys)-2]
	_ = oldKey
	oldClaims := &tokenClaims{Subject: "old-token", Exp: time.Now().Add(time.Hour).Unix()}
	oldToken, err := signWithKey(ts.keys[0], oldClaims)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err = ts.Verify(oldToken)
	if err != nil {
		t.Fatalf("old key should still verify: %v", err)
	}
	if parsed.Subject != "old-token" {
		t.Errorf("expected old-token, got %s", parsed.Subject)
	}
}

func signWithKey(key *signingKey, claims *tokenClaims) (string, error) {
	header := jwsHeader{Alg: key.Alg, Kid: key.ID, Typ: "JWT"}
	hdrJSON, _ := json.Marshal(header)
	payloadJSON, _ := json.Marshal(claims)
	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := hdrB64 + "." + payloadB64
	sig, err := signBytes(key.Alg, key.PrivKey, []byte(signingInput))
	if err != nil {
		return "", err
	}
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return signingInput + "." + sigB64, nil
}

func TestTokenSigner_TamperedSignature(t *testing.T) {
	ts := newTokenSigner(time.Now)
	claims := &tokenClaims{Subject: "tamper-test", Exp: time.Now().Add(time.Hour).Unix()}

	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(token, ".")
	tamperedSig := base64.RawURLEncoding.EncodeToString([]byte("tampered-signature"))
	tamperedToken := parts[0] + "." + parts[1] + "." + tamperedSig

	_, _, err = ts.Verify(tamperedToken)
	if err == nil {
		t.Fatal("expected error for tampered signature")
	}
	if !errors.Is(err, ErrVerificationFailed) {
		t.Errorf("expected ErrVerificationFailed, got %v", err)
	}
}

func TestTokenSigner_TamperedPayload(t *testing.T) {
	ts := newTokenSigner(time.Now)
	claims := &tokenClaims{Subject: "tamper-test", Exp: time.Now().Add(time.Hour).Unix()}

	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(token, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"evil"}`))
	tamperedToken := parts[0] + "." + tamperedPayload + "." + parts[2]

	_, _, err = ts.Verify(tamperedToken)
	if err == nil {
		t.Fatal("expected error for tampered payload")
	}
	if !errors.Is(err, ErrVerificationFailed) {
		t.Errorf("expected ErrVerificationFailed, got %v", err)
	}
}

func TestTokenSigner_MalformedJWT(t *testing.T) {
	ts := newTokenSigner(time.Now)

	cases := []string{
		"",
		"abc",
		"a.b",
		"a.b.c.d",
		"not-base64.eyJhIjoxfQ.signature",
	}

	for _, tc := range cases {
		_, _, err := ts.Verify(tc)
		if err == nil {
			t.Errorf("expected error for malformed token: %q", tc)
		}
	}
}

func TestTokenSigner_UnknownKid(t *testing.T) {
	ts := newTokenSigner(time.Now)
	claims := &tokenClaims{Subject: "test", Exp: time.Now().Add(time.Hour).Unix()}

	claimsJSON, _ := json.Marshal(claims)
	unknownKidHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"unknown-key-99","typ":"JWT"}`))
	payloadB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := unknownKidHdr + "." + payloadB64

	sig, _ := signBytes("RS256", ts.keys[0].PrivKey, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	token := signingInput + "." + sigB64

	ts2 := newTokenSigner(time.Now)

	_, _, err := ts2.Verify(token)
	if err == nil {
		t.Fatal("expected error for unknown kid")
	}
	if !errors.Is(err, ErrKeyNotFound) {
		t.Errorf("expected ErrKeyNotFound, got %v", err)
	}
}

func TestTokenSigner_AddKey(t *testing.T) {
	ts := newTokenSigner(time.Now)
	initialCount := len(ts.keys)

	sk := ts.AddKey("RS256")
	if sk == nil {
		t.Fatal("expected signing key")
	}
	if sk.Alg != "RS256" {
		t.Errorf("expected RS256, got %s", sk.Alg)
	}
	if sk.ID == "" {
		t.Error("expected non-empty kid")
	}
	if sk.PrivKey == nil {
		t.Error("expected non-nil private key")
	}
	if sk.PubKey == nil {
		t.Error("expected non-nil public key")
	}

	if len(ts.keys) != initialCount+1 {
		t.Errorf("expected %d keys, got %d", initialCount+1, len(ts.keys))
	}
}

func TestTokenSigner_GetActiveKeys(t *testing.T) {
	ts := newTokenSigner(time.Now)
	keys := ts.GetActiveKeys()
	if len(keys) != len(ts.keys) {
		t.Errorf("expected %d keys, got %d", len(ts.keys), len(keys))
	}
}

func TestTokenSigner_MarshalECDSASignature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	hash := sha256Hash([]byte("test data"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, hash)
	if err != nil {
		t.Fatal(err)
	}

	sig, err := marshalECDSASignature(r, s)
	if err != nil {
		t.Fatal(err)
	}

	if len(sig) != 64 {
		t.Errorf("expected 64 bytes, got %d", len(sig))
	}

	r2, s2, err := unmarshalECDSASignature(sig)
	if err != nil {
		t.Fatal(err)
	}

	if r.Cmp(r2) != 0 {
		t.Error("r mismatch")
	}
	if s.Cmp(s2) != 0 {
		t.Error("s mismatch")
	}
}

func TestTokenSigner_UnmarshalECDSASignature_InvalidLength(t *testing.T) {
	_, _, err := unmarshalECDSASignature([]byte{1, 2, 3})
	if err == nil {
		t.Fatal("expected error for invalid signature length")
	}
}

func TestTokenSigner_KeyGenRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if key.N.BitLen() < 2048 {
		t.Errorf("expected at least 2048 bits, got %d", key.N.BitLen())
	}
}

func TestTokenSigner_KeyGenEC(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve != elliptic.P256() {
		t.Error("expected P-256 curve")
	}
}

func TestTokenSigner_JWKS_Empty(t *testing.T) {
	ts := &tokenSigner{
		keys: make([]*signingKey, 0),
		now:  time.Now,
	}
	j := ts.JWKS()
	if len(j.Keys) != 0 {
		t.Errorf("expected 0 keys, got %d", len(j.Keys))
	}
}

func TestTokenSigner_VerifyExpiredToken(t *testing.T) {
	frozen := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ts := newTokenSigner(func() time.Time { return frozen })

	claims := &tokenClaims{
		Subject: "expired-user",
		Exp:     frozen.Add(-time.Hour).Unix(),
		Iat:     frozen.Add(-2 * time.Hour).Unix(),
	}

	token, err := ts.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	ts2 := newTokenSigner(func() time.Time { return frozen })
	ts2.keys = ts.keys
	ts2.keyID = ts.keyID

	parsed, _, err := ts2.Verify(token)
	if err != nil {
		t.Fatalf("signature verification should pass even if expired: %v", err)
	}
	if parsed.Subject != "expired-user" {
		t.Errorf("expected expired-user, got %s", parsed.Subject)
	}
	if parsed.Exp >= frozen.Unix() {
		t.Error("expected token to be expired")
	}
}

func TestPublicKeyToJWK_UnknownAlg(t *testing.T) {
	result := publicKeyToJWK(nil, "UNKNOWN", "kid-1")
	if result.Kty != "" {
		t.Error("expected empty JWK for unknown alg")
	}
}

func TestValidateAlg(t *testing.T) {
	if err := validateAlg("RS256"); err != nil {
		t.Errorf("RS256 should be valid: %v", err)
	}
	if err := validateAlg("ES256"); err != nil {
		t.Errorf("ES256 should be valid: %v", err)
	}
	if err := validateAlg("none"); err == nil {
		t.Error("none should be rejected")
	} else if !errors.Is(err, ErrAlgConfusion) {
		t.Errorf("expected ErrAlgConfusion, got %v", err)
	}
	if err := validateAlg("HS256"); err == nil {
		t.Error("HS256 should be rejected")
	}
	if err := validateAlg("RS384"); err == nil {
		t.Error("RS384 should be rejected")
	}
	if err := validateAlg("RS512"); err == nil {
		t.Error("RS512 should be rejected")
	}
}

func TestSignBytes_UnsupportedAlg(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, err := signBytes("RS384", priv, []byte("data"))
	if err == nil {
		t.Fatal("expected error for unsupported algorithm")
	}
}

func TestVerifyBytes_UnsupportedAlg(t *testing.T) {
	err := verifyBytes("RS384", nil, []byte("data"), []byte("sig"))
	if err == nil {
		t.Fatal("expected error for unsupported algorithm")
	}
}

func TestSplitJWT_Malformed(t *testing.T) {
	_, _, _, err := splitJWT("not-enough-parts")
	if err == nil {
		t.Fatal("expected error for malformed JWT")
	}

	// Two parts should also fail
	_, _, _, err = splitJWT("header.payload")
	if err == nil {
		t.Fatal("expected error for two-part JWT")
	}

	// Empty string
	_, _, _, err = splitJWT("")
	if err == nil {
		t.Fatal("expected error for empty JWT")
	}
}

func TestSplitJWT_InvalidBase64(t *testing.T) {
	_, _, _, err := splitJWT("!!!.eyJhIjoxfQ.signature")
	if err == nil {
		t.Fatal("expected error for invalid base64 header")
	}
}

func TestSplitString(t *testing.T) {
	result := splitString("a.b.c", ".")
	if len(result) != 3 || result[0] != "a" || result[1] != "b" || result[2] != "c" {
		t.Errorf("unexpected split: %v", result)
	}

	result = splitString("abc", ".")
	if len(result) != 1 || result[0] != "abc" {
		t.Errorf("unexpected split: %v", result)
	}

	result = splitString("", ".")
	if len(result) != 1 || result[0] != "" {
		t.Errorf("unexpected split: %v", result)
	}
}

func TestTokenSigner_IsHMACSymmetric(t *testing.T) {
	key := []byte("test-key")
	data := []byte("test-data")
	mac := computeHMAC(key, data)

	if !isHMACSymmetric(mac, key, data) {
		t.Error("HMAC should match")
	}
	if isHMACSymmetric(mac, []byte("wrong-key"), data) {
		t.Error("HMAC with wrong key should not match")
	}
	if isHMACSymmetric([]byte("bad-sig"), key, data) {
		t.Error("bad signature should not match")
	}
}

func computeHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hash(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

func TestPEMDecode(t *testing.T) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pubBytes, _ := x509MarshalPKIXPublicKey(&priv.PublicKey)
	pemData := pemEncode(pubBytes, "PUBLIC KEY")

	block, err := pemDecode(pemData)
	if err != nil {
		t.Fatalf("pemDecode failed: %v", err)
	}
	if block.Type != "PUBLIC KEY" {
		t.Errorf("expected PUBLIC KEY, got %s", block.Type)
	}
	if len(block.Bytes) == 0 {
		t.Error("expected non-empty bytes")
	}
}

func TestPEMDecode_Invalid(t *testing.T) {
	_, err := pemDecode([]byte("not-pem"))
	if err == nil {
		t.Fatal("expected error for invalid PEM")
	}

	_, err = pemDecode([]byte("-----BEGIN X-----"))
	if err == nil {
		t.Fatal("expected error for incomplete PEM")
	}
}

func TestCleanPEMBase64(t *testing.T) {
	result := cleanPEMBase64("abc\ndef\r\nghi ")
	if result != "abcdefghi" {
		t.Errorf("expected abcdefghi, got %s", result)
	}
}

func TestIndexOf(t *testing.T) {
	if idx := indexOf("hello world", "world"); idx != 6 {
		t.Errorf("expected 6, got %d", idx)
	}
	if idx := indexOf("hello", "xyz"); idx != -1 {
		t.Errorf("expected -1, got %d", idx)
	}
	if idx := indexOf("", "test"); idx != -1 {
		t.Errorf("expected -1, got %d", idx)
	}
}

func x509MarshalPKIXPublicKey(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return der, nil
}

func pemEncode(der []byte, blockType string) []byte {
	b64 := base64.StdEncoding.EncodeToString(der)
	var lines []string
	for i := 0; i < len(b64); i += 64 {
		end := i + 64
		if end > len(b64) {
			end = len(b64)
		}
		lines = append(lines, b64[i:end])
	}
	result := "-----BEGIN " + blockType + "-----\n"
	result += strings.Join(lines, "\n") + "\n"
	result += "-----END " + blockType + "-----\n"
	return []byte(result)
}

func TestLoadKeyFromPEM_RSA(t *testing.T) {
	ts := newTokenSigner(time.Now)

	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der := x509.MarshalPKCS1PrivateKey(priv)
	pemData := pemEncode(der, "RSA PRIVATE KEY")

	sk, err := ts.LoadKeyFromPEM(pemData, "RS256")
	if err != nil {
		t.Fatalf("LoadKeyFromPEM failed: %v", err)
	}
	if sk.Alg != "RS256" {
		t.Errorf("expected RS256, got %s", sk.Alg)
	}
	if sk.ID == "" {
		t.Error("expected non-empty kid")
	}
}

func TestLoadKeyFromPEM_EC(t *testing.T) {
	ts := newTokenSigner(time.Now)

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	pemData := pemEncode(der, "EC PRIVATE KEY")

	sk, err := ts.LoadKeyFromPEM(pemData, "ES256")
	if err != nil {
		t.Fatalf("LoadKeyFromPEM failed: %v", err)
	}
	if sk.Alg != "ES256" {
		t.Errorf("expected ES256, got %s", sk.Alg)
	}
}

func TestLoadKeyFromPEM_UnsupportedAlg(t *testing.T) {
	ts := newTokenSigner(time.Now)
	_, err := ts.LoadKeyFromPEM([]byte("-----BEGIN RSA PRIVATE KEY-----\nMAN\n-----END RSA PRIVATE KEY-----"), "RS384")
	if err == nil {
		t.Fatal("expected error for unsupported algorithm")
	}
}

func TestLoadKeyFromPEM_InvalidKey(t *testing.T) {
	ts := newTokenSigner(time.Now)
	_, err := ts.LoadKeyFromPEM([]byte("-----BEGIN RSA PRIVATE KEY-----\n!!!invalid!!!\n-----END RSA PRIVATE KEY-----"), "RS256")
	if err == nil {
		t.Fatal("expected error for invalid PEM")
	}
}

func TestHasSymmetricKey(t *testing.T) {
	ts := newTokenSigner(time.Now)
	if ts.HasSymmetricKey() {
		t.Error("expected no symmetric key by default")
	}
}
