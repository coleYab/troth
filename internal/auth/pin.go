package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
)

type PINConfig struct {
	Iterations int
	KeyLen     int
	SaltLen    int
}

var DefaultPINConfig = PINConfig{
	Iterations: 600000,
	KeyLen:     32,
	SaltLen:    16,
}

func HashPIN(pin string, cfg PINConfig) (string, error) {
	salt := make([]byte, cfg.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	dk := pbkdf2HMACSHA256([]byte(pin), salt, cfg.Iterations, cfg.KeyLen)

	encoded := fmt.Sprintf("$pbkdf2-sha256$i=%d$%s$%s",
		cfg.Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	)
	return encoded, nil
}

func VerifyPIN(pin, encodedHash string, cfg PINConfig) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 {
		return false, fmt.Errorf("invalid hash format: expected 5 parts, got %d", len(parts))
	}
	if parts[1] != "pbkdf2-sha256" {
		return false, fmt.Errorf("unsupported algorithm: %s", parts[1])
	}

	var iterations int
	if _, err := fmt.Sscanf(parts[2], "i=%d", &iterations); err != nil {
		return false, fmt.Errorf("parse iterations: %w", err)
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false, fmt.Errorf("decode salt: %w", err)
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("decode hash: %w", err)
	}

	computedHash := pbkdf2HMACSHA256([]byte(pin), salt, iterations, len(expectedHash))

	if subtle.ConstantTimeCompare(computedHash, expectedHash) != 1 {
		return false, nil
	}
	return true, nil
}

func pbkdf2HMACSHA256(password, salt []byte, iterations, keyLen int) []byte {
	if iterations <= 0 {
		iterations = 1
	}
	if keyLen <= 0 {
		return nil
	}

	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen

	dk := make([]byte, 0, numBlocks*hashLen)

	block := make([]byte, len(salt)+4)
	copy(block, salt)

	for blockNum := 1; blockNum <= numBlocks; blockNum++ {
		binary.BigEndian.PutUint32(block[len(salt):], uint32(blockNum))

		mac := hmac.New(sha256.New, password)
		mac.Write(block)
		u := mac.Sum(nil)

		t := make([]byte, hashLen)
		copy(t, u)

		for i := 1; i < iterations; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			xorBytes(t, t, u)
		}

		dk = append(dk, t...)
	}

	return dk[:keyLen]
}

func xorBytes(dst, a, b []byte) {
	for i := range dst {
		dst[i] = a[i] ^ b[i]
	}
}
