package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

var stubCounter atomic.Int64

type KeyManager interface {
	EncryptionKey() ([]byte, error)
	KeyID() string
}

type EnvKeyManager struct {
	key   []byte
	keyID string
}

func NewEnvKeyManager(keyBase64, kid string) (*EnvKeyManager, error) {
	if keyBase64 == "" {
		return nil, errors.New("encryption key is empty")
	}
	key, err := base64.StdEncoding.DecodeString(keyBase64)
	if err != nil {
		return nil, fmt.Errorf("decode encryption key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes (got %d)", len(key))
	}
	return &EnvKeyManager{key: key, keyID: kid}, nil
}

func (m *EnvKeyManager) EncryptionKey() ([]byte, error) {
	if len(m.key) == 0 {
		return nil, errors.New("encryption key not initialized")
	}
	return m.key, nil
}

func (m *EnvKeyManager) KeyID() string { return m.keyID }

type StubKeyManager struct {
	key  []byte
	kid  string
	idx  int
}

func NewStubKeyManager() *StubKeyManager {
	idx := int(stubCounter.Add(1))
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + idx)
	}
	return &StubKeyManager{key: key, kid: fmt.Sprintf("stub-key-%d", idx)}
}

func (m *StubKeyManager) EncryptionKey() ([]byte, error) {
	return m.key, nil
}

func (m *StubKeyManager) KeyID() string { return m.kid }

type EncryptedValue struct {
	Ciphertext string `json:"ct"`
	IV         string `json:"iv"`
	KeyID      string `json:"kid"`
}

func Encrypt(plaintext []byte, key []byte) (*EncryptedValue, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	iv := make([]byte, aesGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("generate iv: %w", err)
	}

	ciphertext := aesGCM.Seal(nil, iv, plaintext, nil)

	return &EncryptedValue{
		Ciphertext: base64.RawURLEncoding.EncodeToString(ciphertext),
		IV:         base64.RawURLEncoding.EncodeToString(iv),
	}, nil
}

func Decrypt(ev *EncryptedValue, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new cipher: %w", err)
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	iv, err := base64.RawURLEncoding.DecodeString(ev.IV)
	if err != nil {
		return nil, fmt.Errorf("decode iv: %w", err)
	}

	ciphertext, err := base64.RawURLEncoding.DecodeString(ev.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	plaintext, err := aesGCM.Open(nil, iv, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}

	return plaintext, nil
}

func EncryptWithKM(plaintext []byte, km KeyManager) (*EncryptedValue, error) {
	key, err := km.EncryptionKey()
	if err != nil {
		return nil, err
	}
	ev, err := Encrypt(plaintext, key)
	if err != nil {
		return nil, err
	}
	ev.KeyID = km.KeyID()
	return ev, nil
}

func DecryptWithKM(ev *EncryptedValue, km KeyManager) ([]byte, error) {
	key, err := km.EncryptionKey()
	if err != nil {
		return nil, err
	}
	return Decrypt(ev, key)
}
