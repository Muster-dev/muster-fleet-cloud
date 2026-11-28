// Package envcrypt implements the muster env encrypted secrets file
// (.muster/env/<env>.secrets.json): per-value XChaCha20-Poly1305 under a
// per-file data key (DEK), the DEK wrapped to each recipient with hybrid
// X25519 + ML-KEM-768, and an HMAC over the whole key→ciphertext mapping.
// Key names stay readable so git diffs show which key changed.
package envcrypt

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// FormatVersion is the secrets file format version.
const FormatVersion = 1

const encPrefix = "ENC[muster:v1,alg:xchacha20poly1305,iv:"

var (
	envNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	keyNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	recIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._@-]{0,127}$`)
)

// ErrIntegrity is wrapped by every MAC or value authentication failure.
var ErrIntegrity = errors.New("integrity check failed")

// File is the on-disk JSON document.
type File struct {
	Version  int               `json:"version"`
	Env      string            `json:"env"`
	Revision int               `json:"revision"`
	Values   map[string]string `json:"values"`
	Meta     Meta              `json:"_meta"`
}

// Meta holds integrity and recipient data.
type Meta struct {
	UpdatedAt       string            `json:"updated_at,omitempty"`
	UpdatedBy       string            `json:"updated_by,omitempty"`
	KeyFingerprints map[string]string `json:"key_fingerprints"`
	MAC             string            `json:"mac"`
	Recipients      []WrappedKey      `json:"recipients"`
}

// NamedRecipient pairs a recipient key with its id (e.g. "dev:ricky").
type NamedRecipient struct {
	ID  string
	Key *Recipient
}

// Session is an unlocked file: the parsed document plus its data key.
type Session struct {
	F   *File
	dek []byte
}

// ValidEnv reports whether name is a valid environment name.
func ValidEnv(name string) bool { return envNameRe.MatchString(name) }

// ValidKey reports whether name is a valid variable name.
func ValidKey(name string) bool { return keyNameRe.MatchString(name) }

// ValidRecipientID reports whether id is a valid recipient id.
func ValidRecipientID(id string) bool { return recIDRe.MatchString(id) }

// Parse decodes and structurally validates a secrets file. It does not
// check the MAC (that needs the data key).
func Parse(data []byte) (*File, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("not a muster secrets file: %w", err)
	}
	if f.Version != FormatVersion {
		return nil, fmt.Errorf("unsupported secrets file version %d", f.Version)
	}
	if !ValidEnv(f.Env) {
		return nil, fmt.Errorf("invalid environment name %q", f.Env)
	}
	if f.Values == nil {
		f.Values = map[string]string{}
	}
	if f.Meta.KeyFingerprints == nil {
		f.Meta.KeyFingerprints = map[string]string{}
	}
	for k, v := range f.Values {
		if !ValidKey(k) {
			return nil, fmt.Errorf("invalid key name %q", k)
		}
		if !strings.HasPrefix(v, encPrefix) {
			return nil, fmt.Errorf("%s: value is not encrypted (plaintext in a secrets file)", k)
		}
	}
	return &f, nil
}

// New creates an empty file for env, wrapped to recipients.
func New(env string, recipients []NamedRecipient) (*Session, error) {
	if !ValidEnv(env) {
		return nil, fmt.Errorf("invalid environment name %q", env)
	}
	if len(recipients) == 0 {
		return nil, errors.New("at least one recipient is required")
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, err
	}
	s := &Session{
		F: &File{
			Version: FormatVersion,
			Env:     env,
			Values:  map[string]string{},
			Meta:    Meta{KeyFingerprints: map[string]string{}},
		},
		dek: dek,
	}
	if err := s.wrapAll(recipients); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.seal(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Open parses data and unlocks it with the first identity that is a
// recipient, then verifies the file MAC.
func Open(data []byte, identities []*Identity) (*Session, error) {
	f, err := Parse(data)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ident := range identities {
		fp := ident.Recipient().Fingerprint()
		for _, w := range f.Meta.Recipients {
			if w.PubkeyFP != fp {
				continue
			}
			dek, err := unwrapDEK(w, ident, f.Env)
			if err != nil {
				lastErr = err
				continue
			}
			s := &Session{F: f, dek: dek}
			if err := s.verifyMAC(); err != nil {
				s.Close()
				return nil, err
			}
			return s, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntegrity, lastErr)
	}
	return nil, fmt.Errorf("%w: none of your keys can open %q (ask a recipient to run: muster env recipient add)", ErrNoRecipient, f.Env)
}

// Close wipes the data key.
func (s *Session) Close() {
	if s.dek != nil {
		clear(s.dek)
		s.dek = nil
	}
}

func (s *Session) subkey(label string) []byte {
	k, err := hkdf.Expand(sha256.New, s.dek, label, 32)
	if err != nil {
		panic(err)
	}
	return k
}

// macInput is the canonical, length-prefixed encoding the MAC covers:
// format version, env, revision and every (key, ciphertext, fingerprint)
// in key order. Recipients are not covered: a tampered entry only breaks
// that recipient's own unwrap, and adding one requires the data key.
func (f *File) macInput() []byte {
	var b bytes.Buffer
	lp(&b, []byte(labelMAC))
	lp(&b, []byte(strconv.Itoa(f.Version)))
	lp(&b, []byte(f.Env))
	lp(&b, []byte(strconv.Itoa(f.Revision)))
	keys := f.SortedKeys()
	lp(&b, []byte(strconv.Itoa(len(keys))))
	for _, k := range keys {
		lp(&b, []byte(k))
		lp(&b, []byte(f.Values[k]))
		lp(&b, []byte(f.Meta.KeyFingerprints[k]))
	}
	return b.Bytes()
}

func (s *Session) computeMAC() string {
	mk := s.subkey(labelMAC)
	defer clear(mk)
	m := hmac.New(sha256.New, mk)
	m.Write(s.F.macInput())
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func (s *Session) verifyMAC() error {
	want := s.computeMAC()
	if subtle.ConstantTimeCompare([]byte(want), []byte(s.F.Meta.MAC)) != 1 {
		return fmt.Errorf("%w: file MAC does not match (a value, key or fingerprint was added, removed or changed outside muster)", ErrIntegrity)
	}
	return nil
}

func (s *Session) seal() error {
	s.F.Meta.MAC = s.computeMAC()
	return nil
}

// fingerprint is HMAC(fp_key, key || 0x00 || plaintext), first 4 bytes, hex.
func (s *Session) fingerprint(key string, plaintext []byte) string {
	fk := s.subkey(labelFP)
	defer clear(fk)
	m := hmac.New(sha256.New, fk)
	m.Write([]byte(key))
	m.Write([]byte{0})
	m.Write(plaintext)
	return "hmac:" + hex.EncodeToString(m.Sum(nil)[:4])
}

func valueAD(env, key string) []byte { return []byte(adValue + env + "|" + key) }

func (s *Session) encrypt(key string, plaintext []byte) (string, error) {
	aead, err := chacha20poly1305.NewX(s.dek)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nil, nonce, plaintext, valueAD(s.F.Env, key))
	return encPrefix + base64.StdEncoding.EncodeToString(nonce) + ",ct:" + base64.StdEncoding.EncodeToString(ct) + "]", nil
}

func (s *Session) decrypt(key string) ([]byte, error) {
	v, ok := s.F.Values[key]
	if !ok {
		return nil, fmt.Errorf("%s: not set", key)
	}
	rest, ok := strings.CutPrefix(v, encPrefix)
	if !ok || !strings.HasSuffix(rest, "]") {
		return nil, fmt.Errorf("%w: %s: malformed ciphertext", ErrIntegrity, key)
	}
	ivB64, ctB64, ok := strings.Cut(strings.TrimSuffix(rest, "]"), ",ct:")
	if !ok {
		return nil, fmt.Errorf("%w: %s: malformed ciphertext", ErrIntegrity, key)
	}
	nonce, err1 := base64.StdEncoding.DecodeString(ivB64)
	ct, err2 := base64.StdEncoding.DecodeString(ctB64)
	if err1 != nil || err2 != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("%w: %s: malformed ciphertext", ErrIntegrity, key)
	}
	aead, err := chacha20poly1305.NewX(s.dek)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, valueAD(s.F.Env, key))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: value did not authenticate (tampered, or moved from another key or environment)", ErrIntegrity, key)
	}
	return pt, nil
}

// Get decrypts one value.
func (s *Session) Get(key string) ([]byte, error) { return s.decrypt(key) }

// DecryptAll decrypts every value (which also authenticates each one).
func (s *Session) DecryptAll() (map[string]string, error) {
	out := make(map[string]string, len(s.F.Values))
	for _, k := range s.F.SortedKeys() {
		pt, err := s.decrypt(k)
		if err != nil {
			return nil, err
		}
		out[k] = string(pt)
		clear(pt)
	}
	return out, nil
}

// SortedKeys lists the file's key names in order.
func (f *File) SortedKeys() []string {
	keys := make([]string, 0, len(f.Values))
	for k := range f.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Change is the result of Apply.
type Change struct {
	Changed []string `json:"changed"`
	Removed []string `json:"removed"`
}

// Apply sets and unsets values. Unchanged values keep their ciphertext (so
// the git diff shows only real changes). The revision is bumped and the
// MAC recomputed when anything changed.
func (s *Session) Apply(set map[string]string, unset []string, actor, now string) (Change, error) {
	ch := Change{Changed: []string{}, Removed: []string{}}
	keys := make([]string, 0, len(set))
	for k := range set {
		if !ValidKey(k) {
			return ch, fmt.Errorf("invalid key name %q", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := []byte(set[k])
		if old, err := s.decrypt(k); err == nil {
			same := subtle.ConstantTimeCompare(old, v) == 1
			clear(old)
			if same {
				continue
			}
		}
		ct, err := s.encrypt(k, v)
		if err != nil {
			return ch, err
		}
		s.F.Values[k] = ct
		s.F.Meta.KeyFingerprints[k] = s.fingerprint(k, v)
		ch.Changed = append(ch.Changed, k)
	}
	for _, k := range unset {
		if _, ok := s.F.Values[k]; ok {
			delete(s.F.Values, k)
			delete(s.F.Meta.KeyFingerprints, k)
			ch.Removed = append(ch.Removed, k)
		}
	}
	sort.Strings(ch.Removed)
	if len(ch.Changed)+len(ch.Removed) > 0 {
		s.touch(actor, now)
	}
	return ch, s.seal()
}

func (s *Session) touch(actor, now string) {
	s.F.Revision++
	if now != "" {
		s.F.Meta.UpdatedAt = now
	}
	if actor != "" {
		s.F.Meta.UpdatedBy = actor
	}
}

func (s *Session) wrapAll(recipients []NamedRecipient) error {
	seen := map[string]bool{}
	s.F.Meta.Recipients = s.F.Meta.Recipients[:0]
	for _, r := range recipients {
		if err := checkRecipient(r, seen); err != nil {
			return err
		}
		w, err := wrapDEK(s.dek, r.Key, s.F.Env, r.ID)
		if err != nil {
			return err
		}
		s.F.Meta.Recipients = append(s.F.Meta.Recipients, w)
	}
	return nil
}

func checkRecipient(r NamedRecipient, seen map[string]bool) error {
	if !ValidRecipientID(r.ID) {
		return fmt.Errorf("invalid recipient id %q", r.ID)
	}
	if r.Key == nil {
		return fmt.Errorf("recipient %s: missing key", r.ID)
	}
	if seen[r.ID] {
		return fmt.Errorf("duplicate recipient id %q", r.ID)
	}
	seen[r.ID] = true
	return nil
}

// RecipientChange is the result of SetRecipients.
type RecipientChange struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	Rotated bool     `json:"rotated"`
}

// SetRecipients makes recipients the file's exact recipient set. Adding a
// recipient only wraps the existing data key to it (existing ciphertexts
// stay untouched). Removing one — or rotate=true — generates a new data key
// and re-encrypts every value, because a removed recipient may have kept
// the old key.
func (s *Session) SetRecipients(recipients []NamedRecipient, rotate bool, actor, now string) (RecipientChange, error) {
	rc := RecipientChange{Added: []string{}, Removed: []string{}}
	if len(recipients) == 0 {
		return rc, errors.New("at least one recipient is required")
	}
	seen := map[string]bool{}
	want := map[string]NamedRecipient{}
	for _, r := range recipients {
		if err := checkRecipient(r, seen); err != nil {
			return rc, err
		}
		want[r.Key.Fingerprint()+"|"+r.ID] = r
	}
	have := map[string]WrappedKey{}
	for _, w := range s.F.Meta.Recipients {
		have[w.PubkeyFP+"|"+w.ID] = w
		if _, ok := want[w.PubkeyFP+"|"+w.ID]; !ok {
			rc.Removed = append(rc.Removed, w.ID)
		}
	}
	for k, r := range want {
		if _, ok := have[k]; !ok {
			rc.Added = append(rc.Added, r.ID)
		}
	}
	sort.Strings(rc.Added)
	sort.Strings(rc.Removed)
	if len(rc.Removed) > 0 || rotate {
		if err := s.rotate(); err != nil {
			return rc, err
		}
		rc.Rotated = true
		if err := s.wrapAll(recipients); err != nil {
			return rc, err
		}
	} else {
		// Keep existing wraps (in the requested order), wrap to new ones.
		var out []WrappedKey
		for _, r := range recipients {
			k := r.Key.Fingerprint() + "|" + r.ID
			if w, ok := have[k]; ok {
				out = append(out, w)
				continue
			}
			w, err := wrapDEK(s.dek, r.Key, s.F.Env, r.ID)
			if err != nil {
				return rc, err
			}
			out = append(out, w)
		}
		s.F.Meta.Recipients = out
	}
	if rc.Rotated || len(rc.Added) > 0 {
		s.touch(actor, now)
	}
	return rc, s.seal()
}

// rotate replaces the data key and re-encrypts every value under it.
func (s *Session) rotate() error {
	plain, err := s.DecryptAll()
	if err != nil {
		return err
	}
	newDEK := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, newDEK); err != nil {
		return err
	}
	clear(s.dek)
	s.dek = newDEK
	for k, v := range plain {
		ct, err := s.encrypt(k, []byte(v))
		if err != nil {
			return err
		}
		s.F.Values[k] = ct
		s.F.Meta.KeyFingerprints[k] = s.fingerprint(k, []byte(v))
	}
	return nil
}

// Marshal encodes the file as stable, indented JSON (map keys sorted).
func (f *File) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
