package crypto

import (
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// KEMKeyFile is the agent's ML-KEM-768 identity key (its 64-byte seed),
// stored next to identity.key with mode 0600.
const KEMKeyFile = "identity.mlkem"

// LoadKEMKey reads the ML-KEM-768 decapsulation key from dir.
func LoadKEMKey(dir string) (*mlkem.DecapsulationKey768, error) {
	seed, err := os.ReadFile(filepath.Join(dir, KEMKeyFile))
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != mlkem.SeedSize {
		return nil, fmt.Errorf("invalid ML-KEM key length: %d", len(seed))
	}
	return mlkem.NewDecapsulationKey768(seed)
}

// LoadOrCreateKEMKey loads the ML-KEM-768 identity key in dir, generating
// and saving one if there is none (agents enrolled before E2E v2 get theirs
// on first start). Creation is race-safe: the key is written to a temporary
// file and linked into place, and a process that loses the race loads the
// winner's key.
func LoadOrCreateKEMKey(dir string) (*mlkem.DecapsulationKey768, error) {
	if dk, err := LoadKEMKey(dir); err == nil {
		return dk, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ML-KEM key: %w", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, "."+KEMKeyFile+".tmp-*")
	if err != nil {
		return nil, fmt.Errorf("save ML-KEM key: %w", err)
	}
	defer os.Remove(tmp.Name())
	seed := dk.Bytes()
	defer clear(seed)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("save ML-KEM key: %w", err)
	}
	if _, err := tmp.Write(seed); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("save ML-KEM key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("save ML-KEM key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("save ML-KEM key: %w", err)
	}
	// Link (not rename) so an existing key is never replaced.
	if err := os.Link(tmp.Name(), filepath.Join(dir, KEMKeyFile)); err != nil {
		if existing, lerr := LoadKEMKey(dir); lerr == nil {
			return existing, nil
		}
		return nil, fmt.Errorf("save ML-KEM key: %w", err)
	}
	return dk, nil
}

// KEMFingerprint is a short fingerprint of an ML-KEM encapsulation key
// (first 16 bytes of its SHA-256, hex, grouped), like Fingerprint.
func KEMFingerprint(ek []byte) string {
	return fingerprintSum(sha256.Sum256(ek))
}
