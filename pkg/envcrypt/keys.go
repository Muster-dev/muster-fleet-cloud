package envcrypt

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// Key prefixes (Bech32 human-readable parts).
const (
	HRPPublic   = "mstpub"
	HRPSecret   = "mstsec"
	HRPRecovery = "mstrec"
)

// KindHybrid is the only recipient kind in v1: X25519 + ML-KEM-768.
const KindHybrid = "hybrid-x25519-mlkem768"

const (
	x25519Size = 32
	publicSize = x25519Size + mlkem.EncapsulationKeySize768
	secretSize = x25519Size + mlkem.SeedSize
)

// Recipient is a public key a file's data key can be wrapped to.
type Recipient struct {
	X25519 [32]byte
	EK     *mlkem.EncapsulationKey768
}

// Identity is a private key that can unwrap a data key.
type Identity struct {
	x25519 [32]byte
	dk     *mlkem.DecapsulationKey768
	// recovery is true for an mstrec1 key (same material, other prefix).
	recovery bool
}

// GenerateIdentity creates a new hybrid identity.
func GenerateIdentity() (*Identity, error) {
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &Identity{x25519: priv, dk: dk}, nil
}

// Recipient returns the identity's public half.
func (id *Identity) Recipient() *Recipient {
	pub, err := curve25519.X25519(id.x25519[:], curve25519.Basepoint)
	if err != nil {
		// Unreachable for a clamped scalar and the base point.
		panic(err)
	}
	r := &Recipient{EK: id.dk.EncapsulationKey()}
	copy(r.X25519[:], pub)
	return r
}

// String encodes the identity as mstsec1… (or mstrec1… for a recovery key).
func (id *Identity) String() string {
	raw := make([]byte, 0, secretSize)
	raw = append(raw, id.x25519[:]...)
	seed := id.dk.Bytes()
	raw = append(raw, seed...)
	clear(seed)
	defer clear(raw)
	hrp := HRPSecret
	if id.recovery {
		hrp = HRPRecovery
	}
	s, err := bech32Encode(hrp, raw)
	if err != nil {
		panic(err)
	}
	return s
}

// AsRecovery returns a copy of the identity that encodes as mstrec1….
func (id *Identity) AsRecovery() *Identity {
	c := *id
	c.recovery = true
	return &c
}

// ParseIdentity decodes an mstsec1… or mstrec1… key.
func ParseIdentity(s string) (*Identity, error) {
	hrp, raw, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("invalid secret key: %w", err)
	}
	defer clear(raw)
	if hrp != HRPSecret && hrp != HRPRecovery {
		return nil, fmt.Errorf("invalid secret key: prefix %q is not %s1 or %s1", hrp, HRPSecret, HRPRecovery)
	}
	if len(raw) != secretSize {
		return nil, fmt.Errorf("invalid secret key: %d bytes", len(raw))
	}
	id := &Identity{recovery: hrp == HRPRecovery}
	copy(id.x25519[:], raw[:x25519Size])
	id.dk, err = mlkem.NewDecapsulationKey768(raw[x25519Size:])
	if err != nil {
		return nil, fmt.Errorf("invalid secret key: %w", err)
	}
	return id, nil
}

// Bytes returns the raw public key (X25519 || ML-KEM-768 encapsulation key).
func (r *Recipient) Bytes() []byte {
	out := make([]byte, 0, publicSize)
	out = append(out, r.X25519[:]...)
	return append(out, r.EK.Bytes()...)
}

// String encodes the recipient as mstpub1….
func (r *Recipient) String() string {
	s, err := bech32Encode(HRPPublic, r.Bytes())
	if err != nil {
		panic(err)
	}
	return s
}

// Fingerprint is the first 16 bytes of SHA-256 over the raw public key, hex,
// grouped in pairs like the fleet key fingerprints.
func (r *Recipient) Fingerprint() string {
	return fingerprintSum(sha256.Sum256(r.Bytes()))
}

// ParseRecipient decodes an mstpub1… key.
func ParseRecipient(s string) (*Recipient, error) {
	hrp, raw, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	if hrp != HRPPublic {
		return nil, fmt.Errorf("invalid public key: prefix %q is not %s1", hrp, HRPPublic)
	}
	if len(raw) != publicSize {
		return nil, fmt.Errorf("invalid public key: %d bytes", len(raw))
	}
	r := &Recipient{}
	copy(r.X25519[:], raw[:x25519Size])
	var zero [32]byte
	if r.X25519 == zero {
		return nil, errors.New("invalid public key: zero X25519 key")
	}
	r.EK, err = mlkem.NewEncapsulationKey768(raw[x25519Size:])
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	return r, nil
}

func fingerprintSum(sum [32]byte) string {
	const hexdigits = "0123456789abcdef"
	b := make([]byte, 0, 16*3)
	for i := 0; i < 16; i++ {
		if i > 0 && i%2 == 0 {
			b = append(b, ':')
		}
		b = append(b, hexdigits[sum[i]>>4], hexdigits[sum[i]&0x0f])
	}
	return string(b)
}

// ParseIdentities reads every mstsec1/mstrec1 key in text (one per line,
// '#' comments and blank lines ignored, several keys allowed).
func ParseIdentities(text string) ([]*Identity, error) {
	var out []*Identity
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, f := range strings.Fields(line) {
			id, err := ParseIdentity(f)
			if err != nil {
				return nil, err
			}
			out = append(out, id)
		}
	}
	return out, nil
}

// LoadIdentityFile reads identities from a key file. The file must not be
// readable by group or others.
func LoadIdentityFile(path string) ([]*Identity, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users (mode %o); run: chmod 600 %s", path, st.Mode().Perm(), path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return ParseIdentities(string(data))
}

// WriteIdentityFile writes a new key file with mode 0600, refusing to
// replace an existing one. The public key is written next to it (.pub).
func WriteIdentityFile(path string, id *Identity, comment string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	pub := id.Recipient().String()
	body := fmt.Sprintf("# muster env identity%s\n# public key: %s\n%s\n", comment, pub, id.String())
	_, werr := f.WriteString(body)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		os.Remove(path)
		return errors.Join(werr, serr, cerr)
	}
	pubPath := strings.TrimSuffix(path, ".key") + ".pub"
	return os.WriteFile(pubPath, []byte(pub+"\n"), 0o644)
}
