// Package e2e implements end-to-end encryption v2 between muster-tunnel
// (the CLI) and muster-agent: a forward-secret, hybrid post-quantum
// handshake and the per-command record layer that protects COMMAND frames
// and their replies. docs/E2E-PROTOCOL.md specifies it precisely; keep the
// two in sync.
//
// Handshake (three messages, carried in existing MTP frames so the relay
// needs no changes):
//
//  1. KEY_EXCHANGE      CLI -> agent  s_c, e_c, ek_c         (ek_c: ephemeral ML-KEM-768)
//  2. KEY_EXCHANGE_ACK  agent -> CLI  s_a, EK_a, e_a, ct_e   (EK_a: pinned ML-KEM-768)
//  3. COMMAND           CLI -> agent  ct_s || AEAD(command)
//
// The session keys mix four X25519 results (ee, es, se, ss), the ephemeral
// ML-KEM secret (encapsulated to ek_c) and the static ML-KEM secret
// (encapsulated to EK_a) through HKDF-SHA256, salted with a hash of the
// whole transcript. Forward secrecy comes from ee and the ephemeral ML-KEM
// secret; authentication from the pinned static keys.
package e2e

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/curve25519"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/protocol"
)

// Version is the E2E protocol version implemented here.
const Version = 2

// ProtocolName is hashed first into every transcript.
const ProtocolName = "muster-e2e-v2/X25519+MLKEM768/HKDF-SHA256/ChaCha20Poly1305"

// HandshakeIDSize is the size of a handshake ID (the RequestID of the
// KEY_EXCHANGE frame that started it).
const HandshakeIDSize = 16

// Sizes of the ML-KEM-768 values.
const (
	KEMKeySize        = mlkem.EncapsulationKeySize768
	KEMCiphertextSize = mlkem.CiphertextSize768
	KEMSeedSize       = mlkem.SeedSize
)

const (
	labelC2A = "muster e2e v2 cli->agent"
	labelA2C = "muster e2e v2 agent->cli"
)

// ErrHandshake is wrapped by every handshake failure.
var ErrHandshake = errors.New("e2e v2 handshake failed")

func hsErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrHandshake, fmt.Sprintf(format, args...))
}

// x25519 computes a DH shared secret, refusing low-order points (an
// all-zero result).
func x25519(priv, pub *[32]byte) ([]byte, error) {
	out, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return nil, hsErr("x25519: %v", err)
	}
	return out, nil
}

func newEphemeral() (priv, pub [32]byte, err error) {
	if _, err = io.ReadFull(rand.Reader, priv[:]); err != nil {
		return priv, pub, err
	}
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return priv, pub, err
	}
	copy(pub[:], p)
	return priv, pub, nil
}

// transcript hashes the first two handshake messages, the identities they
// were exchanged between and the handshake ID. Every variable-length field
// is length-prefixed, so no two transcripts encode alike.
type transcript struct {
	cliName, agentName string
	hsID               [HandshakeIDSize]byte
	sC, eC             [32]byte
	ekC                []byte
	sA                 [32]byte
	ekA                []byte
	eA                 [32]byte
	ctE                []byte
}

func (t *transcript) hash() []byte {
	h := sha256.New()
	put := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	put([]byte(ProtocolName))
	put([]byte(t.cliName))
	put([]byte(t.agentName))
	put(t.hsID[:])
	put(t.sC[:])
	put(t.eC[:])
	put(t.ekC)
	put(t.sA[:])
	put(t.ekA)
	put(t.eA[:])
	put(t.ctE)
	return h.Sum(nil)
}

// stage1 derives PRK1 = HKDF-Extract(salt=T2, ee||es||se||ss||K_e).
func stage1(t2 []byte, ee, es, se, ss, kE []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(ee)+len(es)+len(se)+len(ss)+len(kE))
	ikm = append(ikm, ee...)
	ikm = append(ikm, es...)
	ikm = append(ikm, se...)
	ikm = append(ikm, ss...)
	ikm = append(ikm, kE...)
	defer clear(ikm)
	return hkdf.Extract(sha256.New, ikm, t2)
}

// stage2 derives the per-direction keys from PRK1, the static ML-KEM secret
// and T3 = SHA-256(T2 || ct_s).
func stage2(t2, prk1, kS, ctS []byte) (c2a, a2c, t3 []byte, err error) {
	h := sha256.New()
	h.Write(t2)
	h.Write(ctS)
	t3 = h.Sum(nil)
	ikm := make([]byte, 0, len(prk1)+len(kS))
	ikm = append(ikm, prk1...)
	ikm = append(ikm, kS...)
	defer clear(ikm)
	prk, err := hkdf.Extract(sha256.New, ikm, t3)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(prk)
	if c2a, err = hkdf.Expand(sha256.New, prk, labelC2A, 32); err != nil {
		return nil, nil, nil, err
	}
	if a2c, err = hkdf.Expand(sha256.New, prk, labelA2C, 32); err != nil {
		return nil, nil, nil, err
	}
	return c2a, a2c, t3, nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string, n int, what string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, hsErr("%s: %v", what, err)
	}
	if len(raw) != n {
		return nil, hsErr("%s: %d bytes, want %d", what, len(raw), n)
	}
	return raw, nil
}

func unb64Key(s, what string) ([32]byte, error) {
	var k [32]byte
	raw, err := unb64(s, 32, what)
	if err != nil {
		return k, err
	}
	copy(k[:], raw)
	return k, nil
}

// TranscriptName returns the agent name as it is bound into the transcript:
// the bare name (a legacy "<org>/<name>" address keeps only the name, as
// the relay routes it).
func TranscriptName(agent string) string {
	return protocol.NameFromID(strings.TrimSpace(agent))
}

// ---------------------------------------------------------------------------
// CLI side

// ClientHandshake is the CLI's state between message 1 and message 2.
type ClientHandshake struct {
	tr     transcript
	static *crypto.KeyPair
	ePriv  [32]byte
	kemDK  *mlkem.DecapsulationKey768
	done   bool
}

// NewClientHandshake starts a handshake from the CLI (identity static, named
// cliName by the relay) to agent. hsID must be the RequestID of the
// KEY_EXCHANGE frame that carries the returned message.
func NewClientHandshake(static *crypto.KeyPair, cliName, agent string, hsID [HandshakeIDSize]byte) (*ClientHandshake, *protocol.E2EKeyExchange, error) {
	ePriv, ePub, err := newEphemeral()
	if err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	c := &ClientHandshake{static: static, ePriv: ePriv, kemDK: dk}
	c.tr.cliName = cliName
	c.tr.agentName = TranscriptName(agent)
	c.tr.hsID = hsID
	c.tr.sC = static.PublicKey
	c.tr.eC = ePub
	c.tr.ekC = dk.EncapsulationKey().Bytes()
	msg := &protocol.E2EKeyExchange{
		Versions:  []int{Version},
		Ephemeral: b64(ePub[:]),
		KEMKey:    b64(c.tr.ekC),
	}
	return c, msg, nil
}

// AgentStatic is the agent's long-lived identity as presented in message 2:
// the X25519 key and the ML-KEM-768 encapsulation key, pinned together.
type AgentStatic struct {
	X25519 [32]byte
	KEM    []byte
}

// ParseAgentStatic extracts the agent's static keys from a KEY_EXCHANGE_ACK.
// KEM is nil when the ACK carries no v2 part (a v1 agent).
func ParseAgentStatic(ack *protocol.KeyExchange) (AgentStatic, error) {
	var st AgentStatic
	k, err := crypto.DecodePublicKey(ack.PublicKey)
	if err != nil {
		return st, fmt.Errorf("agent public key: %w", err)
	}
	st.X25519 = k
	if ack.E2E.Supports(Version) {
		if st.KEM, err = unb64(ack.E2E.KEMKey, KEMKeySize, "agent ML-KEM key"); err != nil {
			return st, err
		}
		if _, err := mlkem.NewEncapsulationKey768(st.KEM); err != nil {
			return st, hsErr("agent ML-KEM key: %v", err)
		}
	}
	return st, nil
}

// Finish processes message 2 (the agent's v2 part, whose static keys the
// caller has already checked against its pins) and returns the CLI's
// session and the static-KEM ciphertext that must lead the COMMAND payload.
// A ClientHandshake can be finished once.
func (c *ClientHandshake) Finish(agent AgentStatic, reply *protocol.E2EKeyExchange) (*Session, error) {
	if c.done {
		return nil, hsErr("handshake already used")
	}
	c.done = true
	defer clear(c.ePriv[:])
	if !reply.Supports(Version) || agent.KEM == nil {
		return nil, hsErr("agent did not answer with v2")
	}
	if kem, err := unb64(reply.KEMKey, KEMKeySize, "agent ML-KEM key"); err != nil || !bytes.Equal(kem, agent.KEM) {
		return nil, hsErr("message 2 ML-KEM key differs from the agent's static key")
	}
	eA, err := unb64Key(reply.Ephemeral, "agent ephemeral key")
	if err != nil {
		return nil, err
	}
	ctE, err := unb64(reply.KEMCiphertext, KEMCiphertextSize, "agent KEM ciphertext")
	if err != nil {
		return nil, err
	}
	ekA, err := mlkem.NewEncapsulationKey768(agent.KEM)
	if err != nil {
		return nil, hsErr("agent ML-KEM key: %v", err)
	}
	c.tr.sA = agent.X25519
	c.tr.ekA = agent.KEM
	c.tr.eA = eA
	c.tr.ctE = ctE

	ee, err := x25519(&c.ePriv, &eA)
	if err != nil {
		return nil, err
	}
	defer clear(ee)
	es, err := x25519(&c.ePriv, &agent.X25519)
	if err != nil {
		return nil, err
	}
	defer clear(es)
	se, err := x25519(&c.static.PrivateKey, &eA)
	if err != nil {
		return nil, err
	}
	defer clear(se)
	ss, err := x25519(&c.static.PrivateKey, &agent.X25519)
	if err != nil {
		return nil, err
	}
	defer clear(ss)
	kE, err := c.kemDK.Decapsulate(ctE)
	if err != nil {
		return nil, hsErr("decapsulate: %v", err)
	}
	defer clear(kE)
	c.kemDK = nil

	t2 := c.tr.hash()
	prk1, err := stage1(t2, ee, es, se, ss, kE)
	if err != nil {
		return nil, err
	}
	defer clear(prk1)
	kS, ctS := ekA.Encapsulate()
	defer clear(kS)
	c2a, a2c, _, err := stage2(t2, prk1, kS, ctS)
	if err != nil {
		return nil, err
	}
	return newSession(RoleCLI, c.tr.hsID, c2a, a2c, ctS)
}

// ---------------------------------------------------------------------------
// Agent side

// Pending is the agent's state between message 2 and message 3. It holds
// no ephemeral private keys (they are discarded once message 2 is built),
// only the stage-1 key and the transcript hash.
type Pending struct {
	hsID      [HandshakeIDSize]byte
	cliName   string
	cliStatic [32]byte
	t2        []byte
	prk1      []byte
}

// CLIStatic returns the CLI identity key the handshake was run with. It is
// only proven once Complete and the COMMAND decryption succeed.
func (p *Pending) CLIStatic() [32]byte { return p.cliStatic }

// CLIName returns the relay-assigned CLI connection name bound in the
// transcript.
func (p *Pending) CLIName() string { return p.cliName }

// Discard erases the pending secret; the handshake can no longer complete.
func (p *Pending) Discard() {
	clear(p.prk1)
	p.prk1 = nil
}

// Respond processes message 1 on the agent (identity static + kem, named
// agentName) from the CLI connection cliName whose KEY_EXCHANGE carried
// cliStatic. It returns the v2 part of message 2 and the pending state.
func Respond(static *crypto.KeyPair, kem *mlkem.DecapsulationKey768, cliName, agentName string, hsID [HandshakeIDSize]byte, cliStatic [32]byte, init *protocol.E2EKeyExchange) (*protocol.E2EKeyExchange, *Pending, error) {
	if !init.Supports(Version) {
		return nil, nil, hsErr("CLI did not offer v2")
	}
	eC, err := unb64Key(init.Ephemeral, "CLI ephemeral key")
	if err != nil {
		return nil, nil, err
	}
	ekCRaw, err := unb64(init.KEMKey, KEMKeySize, "CLI ML-KEM key")
	if err != nil {
		return nil, nil, err
	}
	ekC, err := mlkem.NewEncapsulationKey768(ekCRaw)
	if err != nil {
		return nil, nil, hsErr("CLI ML-KEM key: %v", err)
	}
	ePriv, ePub, err := newEphemeral()
	if err != nil {
		return nil, nil, err
	}
	defer clear(ePriv[:])

	kE, ctE := ekC.Encapsulate()
	defer clear(kE)
	tr := transcript{
		cliName: cliName, agentName: TranscriptName(agentName), hsID: hsID,
		sC: cliStatic, eC: eC, ekC: ekCRaw,
		sA: static.PublicKey, ekA: kem.EncapsulationKey().Bytes(), eA: ePub, ctE: ctE,
	}
	ee, err := x25519(&ePriv, &eC)
	if err != nil {
		return nil, nil, err
	}
	defer clear(ee)
	es, err := x25519(&static.PrivateKey, &eC)
	if err != nil {
		return nil, nil, err
	}
	defer clear(es)
	se, err := x25519(&ePriv, &cliStatic)
	if err != nil {
		return nil, nil, err
	}
	defer clear(se)
	ss, err := x25519(&static.PrivateKey, &cliStatic)
	if err != nil {
		return nil, nil, err
	}
	defer clear(ss)
	t2 := tr.hash()
	prk1, err := stage1(t2, ee, es, se, ss, kE)
	if err != nil {
		return nil, nil, err
	}
	reply := &protocol.E2EKeyExchange{
		Versions:      []int{Version},
		Ephemeral:     b64(ePub[:]),
		KEMKey:        b64(tr.ekA),
		KEMCiphertext: b64(ctE),
	}
	return reply, &Pending{hsID: hsID, cliName: cliName, cliStatic: cliStatic, t2: t2, prk1: prk1}, nil
}

// Advertisement is the v2 part of a KEY_EXCHANGE_ACK answering a CLI that
// did not start a v2 handshake: it only announces the agent's static
// ML-KEM key, so v2 CLIs can still pin it.
func Advertisement(kem *mlkem.DecapsulationKey768) *protocol.E2EKeyExchange {
	return &protocol.E2EKeyExchange{Versions: []int{Version}, KEMKey: b64(kem.EncapsulationKey().Bytes())}
}

// Complete finishes the handshake with the static-KEM ciphertext from the
// COMMAND payload. The pending state is consumed (and erased) either way.
func (p *Pending) Complete(kem *mlkem.DecapsulationKey768, ctS []byte) (*Session, error) {
	prk1 := p.prk1
	p.prk1 = nil
	defer clear(prk1)
	if len(prk1) == 0 {
		return nil, hsErr("handshake already used")
	}
	if len(ctS) != KEMCiphertextSize {
		return nil, hsErr("static KEM ciphertext: %d bytes", len(ctS))
	}
	kS, err := kem.Decapsulate(ctS)
	if err != nil {
		return nil, hsErr("decapsulate: %v", err)
	}
	defer clear(kS)
	c2a, a2c, _, err := stage2(p.t2, prk1, kS, ctS)
	if err != nil {
		return nil, err
	}
	return newSession(RoleAgent, p.hsID, c2a, a2c, nil)
}
