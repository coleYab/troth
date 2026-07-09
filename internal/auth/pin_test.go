package auth

import (
	"testing"
)

func TestHashAndVerifyPIN(t *testing.T) {
	cfg := PINConfig{
		Iterations: 1,
		KeyLen:     16,
		SaltLen:    8,
	}

	hash, err := HashPIN("1234", cfg)
	if err != nil {
		t.Fatal(err)
	}

	valid, err := VerifyPIN("1234", hash, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !valid {
		t.Error("expected valid PIN")
	}

	valid, err = VerifyPIN("wrong", hash, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if valid {
		t.Error("expected invalid PIN")
	}
}

func TestHashPIN_InvalidFormat(t *testing.T) {
	_, err := VerifyPIN("1234", "invalid-format", DefaultPINConfig)
	if err == nil {
		t.Fatal("expected error for invalid format")
	}
}

func TestHashPIN_WrongAlgorithm(t *testing.T) {
	_, err := VerifyPIN("1234", "$bcrypt$i=10$salt$hash", DefaultPINConfig)
	if err == nil {
		t.Fatal("expected error for wrong algorithm")
	}
}

func TestHashPIN_InvalidIterations(t *testing.T) {
	_, err := VerifyPIN("1234", "$pbkdf2-sha256$invalid$salt$hash", DefaultPINConfig)
	if err == nil {
		t.Fatal("expected error for invalid iterations")
	}
}

func TestHashPIN_InvalidSaltBase64(t *testing.T) {
	_, err := VerifyPIN("1234", "$pbkdf2-sha256$i=1000$!!!invalid!!!$hash", DefaultPINConfig)
	if err == nil {
		t.Fatal("expected error for invalid salt base64")
	}
}

func TestHashPIN_InvalidHashBase64(t *testing.T) {
	hash, err := HashPIN("1234", PINConfig{Iterations: 1, KeyLen: 16, SaltLen: 8})
	if err != nil {
		t.Fatal(err)
	}
	parts := splitHashParts(t, hash)
	parts[4] = "!!!invalid!!!"
	rebuilt := "$" + parts[1] + "$" + parts[2] + "$" + parts[3] + "$" + parts[4]

	_, err = VerifyPIN("1234", rebuilt, DefaultPINConfig)
	if err == nil {
		t.Fatal("expected error for invalid hash base64")
	}
}

func TestPBKDF2_ZeroKeyLen(t *testing.T) {
	result := pbkdf2HMACSHA256([]byte("password"), []byte("salt"), 1, 0)
	if result != nil {
		t.Fatal("expected nil for zero key length")
	}
}

func TestPBKDF2_ZeroIterations(t *testing.T) {
	result := pbkdf2HMACSHA256([]byte("password"), []byte("salt"), 0, 16)
	if len(result) != 16 {
		t.Errorf("expected 16 bytes, got %d", len(result))
	}
}

func splitHashParts(t *testing.T, hash string) []string {
	t.Helper()
	parts := splitString(hash, "$")
	if len(parts) != 5 {
		t.Fatalf("expected 5 parts, got %d", len(parts))
	}
	return parts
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
