package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateKeyPairProducesDifferentKeys(t *testing.T) {
	kp1, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 1: %v", err)
	}
	kp2, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 2: %v", err)
	}

	if kp1.PublicKey == kp2.PublicKey {
		t.Error("two generated key pairs have identical public keys")
	}
	if kp1.PrivateKey == kp2.PrivateKey {
		t.Error("two generated key pairs have identical private keys")
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	sender, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate sender key: %v", err)
	}
	recipient, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate recipient key: %v", err)
	}

	plaintext := []byte("muster deploy --service api")
	sealed, err := Encrypt(plaintext, &recipient.PublicKey, &sender.PrivateKey)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	decrypted, err := Decrypt(sealed, &sender.PublicKey, &recipient.PrivateKey)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted text mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestDecryptWithWrongKeyFails(t *testing.T) {
	sender, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate sender key: %v", err)
	}
	recipient, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate recipient key: %v", err)
	}
	wrongKey, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}

	plaintext := []byte("secret data")
	sealed, err := Encrypt(plaintext, &recipient.PublicKey, &sender.PrivateKey)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	_, err = Decrypt(sealed, &sender.PublicKey, &wrongKey.PrivateKey)
	if err == nil {
		t.Fatal("expected decryption to fail with wrong key, got nil error")
	}
}

func TestEmptyPlaintextEncryptDecrypt(t *testing.T) {
	sender, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate sender key: %v", err)
	}
	recipient, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate recipient key: %v", err)
	}

	plaintext := []byte{}
	sealed, err := Encrypt(plaintext, &recipient.PublicKey, &sender.PrivateKey)
	if err != nil {
		t.Fatalf("Encrypt empty: %v", err)
	}

	decrypted, err := Decrypt(sealed, &sender.PublicKey, &recipient.PrivateKey)
	if err != nil {
		t.Fatalf("Decrypt empty: %v", err)
	}

	if len(decrypted) != 0 {
		t.Errorf("expected empty plaintext, got %d bytes", len(decrypted))
	}
}

func TestPublicKeyBase64DecodeRoundTrip(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	b64 := kp.PublicKeyBase64()
	decoded, err := DecodePublicKey(b64)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}

	if decoded != kp.PublicKey {
		t.Errorf("PublicKeyBase64/DecodePublicKey round-trip mismatch")
	}
}

func TestSaveLoadKeyPairRoundTrip(t *testing.T) {
	dir := t.TempDir()

	original, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	if err := SaveKeyPair(dir, original); err != nil {
		t.Fatalf("SaveKeyPair: %v", err)
	}

	loaded, err := LoadKeyPair(dir)
	if err != nil {
		t.Fatalf("LoadKeyPair: %v", err)
	}

	if loaded.PublicKey != original.PublicKey {
		t.Error("loaded public key does not match original")
	}
	if loaded.PrivateKey != original.PrivateKey {
		t.Error("loaded private key does not match original")
	}
}

func TestLoadOrCreateKeyPairConcurrent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cloud_keys")
	const n = 8
	keys := make(chan *KeyPair, n)
	for i := 0; i < n; i++ {
		go func() {
			kp, err := LoadOrCreateKeyPair(dir)
			if err != nil {
				t.Error(err)
			}
			keys <- kp
		}()
	}
	var first *KeyPair
	for i := 0; i < n; i++ {
		kp := <-keys
		if kp == nil {
			continue
		}
		if first == nil {
			first = kp
		} else if kp.PublicKey != first.PublicKey {
			t.Fatal("parallel first runs produced different identities")
		}
	}
	again, err := LoadOrCreateKeyPair(dir)
	if err != nil || again.PublicKey != first.PublicKey {
		t.Fatalf("reload: %v", err)
	}
	if st, err := os.Stat(filepath.Join(dir, "identity.key")); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("key file: %v %v", st, err)
	}
}

func TestLoadOrCreateKEMKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	dk, err := LoadOrCreateKEMKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, KEMKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	again, err := LoadOrCreateKEMKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dk.EncapsulationKey().Bytes(), again.EncapsulationKey().Bytes()) {
		t.Fatal("reload produced a different key")
	}
	if err := os.WriteFile(filepath.Join(dir, KEMKeyFile), []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKEMKey(dir); err == nil {
		t.Fatal("corrupt key silently replaced")
	}
}
