package crypto

import (
	"testing"
)

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	km := NewStubKeyManager()
	plaintext := []byte("sensitive-esignet-ref-12345")

	ev, err := EncryptWithKM(plaintext, km)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptWithKM(ev, km)
	if err != nil {
		t.Fatal(err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("round-trip mismatch: got %s, want %s", string(decrypted), string(plaintext))
	}
}

func TestEncryptDecrypt_DifferentIVEachTime(t *testing.T) {
	km := NewStubKeyManager()
	plaintext := []byte("same-data")

	ev1, err := EncryptWithKM(plaintext, km)
	if err != nil {
		t.Fatal(err)
	}
	ev2, err := EncryptWithKM(plaintext, km)
	if err != nil {
		t.Fatal(err)
	}

	if ev1.IV == ev2.IV {
		t.Error("expected different IVs for two encryptions of the same data")
	}
	if ev1.Ciphertext == ev2.Ciphertext {
		t.Error("expected different ciphertexts for two encryptions of the same data")
	}
}

func TestDecrypt_TamperedCiphertext(t *testing.T) {
	km := NewStubKeyManager()
	plaintext := []byte("secret")

	ev, err := EncryptWithKM(plaintext, km)
	if err != nil {
		t.Fatal(err)
	}

	ev.Ciphertext = "tampered" + ev.Ciphertext[3:]
	_, err = DecryptWithKM(ev, km)
	if err == nil {
		t.Error("expected error for tampered ciphertext")
	}
}

func TestEncryptDecrypt_EmptyPlaintext(t *testing.T) {
	km := NewStubKeyManager()
	ev, err := EncryptWithKM([]byte{}, km)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptWithKM(ev, km)
	if err != nil {
		t.Fatal(err)
	}

	if len(decrypted) != 0 {
		t.Errorf("expected empty, got %d bytes", len(decrypted))
	}
}

func TestEncryptDecrypt_LargePayload(t *testing.T) {
	km := NewStubKeyManager()
	plaintext := make([]byte, 10000)
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	ev, err := EncryptWithKM(plaintext, km)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := DecryptWithKM(ev, km)
	if err != nil {
		t.Fatal(err)
	}

	if len(decrypted) != len(plaintext) {
		t.Errorf("length mismatch: %d vs %d", len(decrypted), len(plaintext))
	}
	for i := range plaintext {
		if decrypted[i] != plaintext[i] {
			t.Errorf("byte %d mismatch: %d vs %d", i, decrypted[i], plaintext[i])
			break
		}
	}
}

func TestEnvKeyManager_ValidKey(t *testing.T) {
	// 32 bytes = 44 base64 chars (with padding)
	km, err := NewEnvKeyManager("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "key-1")
	if err != nil {
		t.Fatal(err)
	}

	key, err := km.EncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Errorf("expected 32-byte key, got %d", len(key))
	}
	if km.KeyID() != "key-1" {
		t.Errorf("expected key-1, got %s", km.KeyID())
	}
}

func TestEnvKeyManager_EmptyKey(t *testing.T) {
	_, err := NewEnvKeyManager("", "key-1")
	if err == nil {
		t.Error("expected error for empty key")
	}
}

func TestEnvKeyManager_WrongLength(t *testing.T) {
	_, err := NewEnvKeyManager("Zm9v", "key-1")
	if err == nil {
		t.Error("expected error for 3-byte key (need 32)")
	}
}

func TestStubKeyManager_Consistent(t *testing.T) {
	km := NewStubKeyManager()
	key1, _ := km.EncryptionKey()
	key2, _ := km.EncryptionKey()
	if len(key1) != 32 {
		t.Errorf("expected 32-byte key, got %d", len(key1))
	}
	if string(key1) != string(key2) {
		t.Error("expected same key on multiple calls")
	}
	if km.KeyID() == "" {
		t.Error("expected non-empty key ID")
	}
}

func TestEncryptDecrypt_WrongKey(t *testing.T) {
	km1 := NewStubKeyManager()
	km2 := NewStubKeyManager()

	ev, err := EncryptWithKM([]byte("secret"), km1)
	if err != nil {
		t.Fatal(err)
	}

	_, err = DecryptWithKM(ev, km2)
	if err == nil {
		t.Error("expected error when decrypting with different key")
	}
}
