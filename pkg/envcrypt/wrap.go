package envcrypt

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// SuiteName domain-separates muster env from the E2E v2 protocol
// ("muster-e2e-v2/…"), so a key used for both never yields related secrets.
const SuiteName = "muster-env-v1/X25519+MLKEM768/HKDF-SHA256/ChaCha20Poly1305"

const (
	labelWrap = "muster-env-v1:wrap"
	labelMAC  = "muster-env-v1:mac"
	labelFP   = "muster-env-v1:fp"
	adDEK     = "muster-env-v1:dek|"
	adValue   = "muster-env-v1:val|"
)

// ErrNoRecipient means none of the given identities can open the file.
var ErrNoRecipient = errors.New("no matching recipient")

// WrappedKey is a file's data key wrapped to one recipient.
type WrappedKey struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	PubkeyFP   string `json:"pubkey_fp"`
	Eph        string `json:"eph"`
	KemCT      string `json:"kem_ct"`
	WrappedDEK string `json:"wrapped_dek"`
}

func lp(h io.Writer, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	h.Write(n[:])
	h.Write(b)
}

func wrapTranscript(ePub, rX, ek, ct []byte) []byte {
	h := sha256.New()
	lp(h, []byte(SuiteName))
	lp(h, ePub)
	lp(h, rX)
	lp(h, ek)
	lp(h, ct)
	return h.Sum(nil)
}

func deriveKEK(ssECDH, ssPQ, transcript []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(ssECDH)+len(ssPQ))
	ikm = append(ikm, ssECDH...)
	ikm = append(ikm, ssPQ...)
	defer clear(ikm)
	prk, err := hkdf.Extract(sha256.New, ikm, transcript)
	if err != nil {
		return nil, err
	}
	defer clear(prk)
	return hkdf.Expand(sha256.New, prk, labelWrap, 32)
}

func dekAD(env, id string) []byte { return []byte(adDEK + env + "|" + id) }

// wrapDEK wraps dek to r for (env, id).
func wrapDEK(dek []byte, r *Recipient, env, id string) (WrappedKey, error) {
	var ePriv [32]byte
	if _, err := io.ReadFull(rand.Reader, ePriv[:]); err != nil {
		return WrappedKey{}, err
	}
	defer clear(ePriv[:])
	ePub, err := curve25519.X25519(ePriv[:], curve25519.Basepoint)
	if err != nil {
		return WrappedKey{}, err
	}
	ssECDH, err := curve25519.X25519(ePriv[:], r.X25519[:])
	if err != nil {
		// Low-order recipient key (all-zero shared secret).
		return WrappedKey{}, fmt.Errorf("recipient %s: %w", id, err)
	}
	defer clear(ssECDH)
	ssPQ, ct := r.EK.Encapsulate()
	defer clear(ssPQ)
	ek := r.EK.Bytes()
	kek, err := deriveKEK(ssECDH, ssPQ, wrapTranscript(ePub, r.X25519[:], ek, ct))
	if err != nil {
		return WrappedKey{}, err
	}
	defer clear(kek)
	aead, err := chacha20poly1305.New(kek)
	if err != nil {
		return WrappedKey{}, err
	}
	// The KEK is unique per wrap (fresh ephemeral + encapsulation), so a
	// fixed zero nonce is safe.
	nonce := make([]byte, chacha20poly1305.NonceSize)
	sealed := aead.Seal(nil, nonce, dek, dekAD(env, id))
	return WrappedKey{
		ID:         id,
		Kind:       KindHybrid,
		PubkeyFP:   r.Fingerprint(),
		Eph:        base64.StdEncoding.EncodeToString(ePub),
		KemCT:      base64.StdEncoding.EncodeToString(ct),
		WrappedDEK: base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// unwrapDEK opens w with id for env.
func unwrapDEK(w WrappedKey, ident *Identity, env string) ([]byte, error) {
	if w.Kind != KindHybrid {
		return nil, fmt.Errorf("recipient %s: unsupported kind %q", w.ID, w.Kind)
	}
	ePub, err := base64.StdEncoding.DecodeString(w.Eph)
	if err != nil || len(ePub) != 32 {
		return nil, fmt.Errorf("recipient %s: bad ephemeral key", w.ID)
	}
	ct, err := base64.StdEncoding.DecodeString(w.KemCT)
	if err != nil {
		return nil, fmt.Errorf("recipient %s: bad KEM ciphertext", w.ID)
	}
	sealed, err := base64.StdEncoding.DecodeString(w.WrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("recipient %s: bad wrapped key", w.ID)
	}
	ssECDH, err := curve25519.X25519(ident.x25519[:], ePub)
	if err != nil {
		return nil, fmt.Errorf("recipient %s: %w", w.ID, err)
	}
	defer clear(ssECDH)
	ssPQ, err := ident.dk.Decapsulate(ct)
	if err != nil {
		return nil, fmt.Errorf("recipient %s: %w", w.ID, err)
	}
	defer clear(ssPQ)
	r := ident.Recipient()
	kek, err := deriveKEK(ssECDH, ssPQ, wrapTranscript(ePub, r.X25519[:], r.EK.Bytes(), ct))
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	aead, err := chacha20poly1305.New(kek)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	dek, err := aead.Open(nil, nonce, sealed, dekAD(env, w.ID))
	if err != nil {
		return nil, fmt.Errorf("recipient %s: data key did not authenticate (wrong key, or the entry was tampered with or moved)", w.ID)
	}
	if len(dek) != 32 {
		clear(dek)
		return nil, fmt.Errorf("recipient %s: bad data key length", w.ID)
	}
	return dek, nil
}
