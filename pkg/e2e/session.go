package e2e

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/protocol"
)

// Role says which end of a session this is.
type Role int

// Session roles.
const (
	RoleCLI Role = iota + 1
	RoleAgent
)

// Record layout (the payload of a frame with FlagEncrypted|FlagE2EV2):
//
//	hsID(16) || seq(8, big endian) || [ct_s(1088), COMMAND only] || AEAD ciphertext
//
// The AEAD is ChaCha20-Poly1305 with the direction's key, nonce
// 0x00000000 || seq, and associated data recordAD (frame header fields plus
// the cleartext record prefix).
const (
	recordHeaderSize = HandshakeIDSize + 8
	// RecordOverhead is what Seal adds to a plaintext (excluding ct_s).
	RecordOverhead = recordHeaderSize + chacha20poly1305.Overhead
)

const adLabel = "muster-e2e-v2 record"

// ErrRecord is wrapped by every record-layer failure.
var ErrRecord = errors.New("e2e v2 record rejected")

func recErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRecord, fmt.Sprintf(format, args...))
}

// Session protects the frames of one command (one handshake) in both
// directions. Each direction has its own key and a strictly increasing
// counter starting at 0, used as the nonce: nonces never repeat, and a
// dropped, replayed or reordered frame fails to open.
type Session struct {
	mu      sync.Mutex
	role    Role
	hsID    [HandshakeIDSize]byte
	send    cipher.AEAD
	recv    cipher.AEAD
	sendSeq uint64
	recvSeq uint64
	// ctS (CLI only) leads the first sealed frame, which must be COMMAND.
	ctS []byte
}

func newSession(role Role, hsID [HandshakeIDSize]byte, c2a, a2c, ctS []byte) (*Session, error) {
	defer clear(c2a)
	defer clear(a2c)
	ac2a, err := chacha20poly1305.New(c2a)
	if err != nil {
		return nil, err
	}
	aa2c, err := chacha20poly1305.New(a2c)
	if err != nil {
		return nil, err
	}
	s := &Session{role: role, hsID: hsID, ctS: ctS}
	if role == RoleCLI {
		s.send, s.recv = ac2a, aa2c
	} else {
		s.send, s.recv = aa2c, ac2a
	}
	return s, nil
}

// HandshakeID returns the ID of the handshake the session came from.
func (s *Session) HandshakeID() [HandshakeIDSize]byte { return s.hsID }

func nonce(seq uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

// recordAD binds the frame header (everything the relay can see and could
// alter) and the cleartext record prefix into the AEAD.
func recordAD(f *protocol.Frame, prefix []byte) []byte {
	ad := make([]byte, 0, len(adLabel)+3+16+2*protocol.IDSize+len(prefix))
	ad = append(ad, adLabel...)
	ad = append(ad, f.Version, f.MsgType, f.Flags)
	ad = append(ad, f.RequestID[:]...)
	ad = append(ad, f.SourceID[:]...)
	ad = append(ad, f.DestID[:]...)
	ad = append(ad, prefix...)
	return ad
}

// Seal encrypts plaintext into f.Payload and sets FlagEncrypted|FlagE2EV2.
// Every other header field (type, request ID, source, destination, other
// flags) must already hold its final value: all of them are authenticated.
// On the CLI the first sealed frame must be the COMMAND.
func (s *Session) Seal(f *protocol.Frame, plaintext []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var extra []byte
	if s.role == RoleCLI && s.sendSeq == 0 {
		if f.MsgType != protocol.MsgCommand {
			return recErr("first CLI record must be COMMAND, not %s", protocol.MsgTypeName(f.MsgType))
		}
		extra = s.ctS
	}
	if s.sendSeq == ^uint64(0) {
		return recErr("counter exhausted")
	}
	f.Flags |= protocol.FlagEncrypted | protocol.FlagE2EV2
	prefix := make([]byte, recordHeaderSize, recordHeaderSize+len(extra)+len(plaintext)+chacha20poly1305.Overhead)
	copy(prefix, s.hsID[:])
	binary.BigEndian.PutUint64(prefix[HandshakeIDSize:], s.sendSeq)
	prefix = append(prefix, extra...)
	f.Payload = s.send.Seal(prefix, nonce(s.sendSeq), plaintext, recordAD(f, prefix))
	s.sendSeq++
	if extra != nil {
		s.ctS = nil
	}
	return nil
}

// Open authenticates and decrypts a sealed frame. It fails unless the frame
// carries FlagE2EV2, belongs to this handshake, and is exactly the next
// record in its direction.
func (s *Session) Open(f *protocol.Frame) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.Flags&(protocol.FlagEncrypted|protocol.FlagE2EV2) != protocol.FlagEncrypted|protocol.FlagE2EV2 {
		return nil, recErr("%s is not sealed with v2", protocol.MsgTypeName(f.MsgType))
	}
	extra := 0
	if s.role == RoleAgent && s.recvSeq == 0 {
		if f.MsgType != protocol.MsgCommand {
			return nil, recErr("first CLI record must be COMMAND")
		}
		extra = KEMCiphertextSize
	}
	hsID, seq, err := parseHeader(f.Payload)
	if err != nil {
		return nil, err
	}
	if hsID != s.hsID {
		return nil, recErr("record belongs to another handshake")
	}
	if seq != s.recvSeq {
		return nil, recErr("record %d out of order (want %d): dropped, replayed or reordered frame", seq, s.recvSeq)
	}
	if len(f.Payload) < recordHeaderSize+extra+chacha20poly1305.Overhead {
		return nil, recErr("record too short")
	}
	prefix := f.Payload[:recordHeaderSize+extra]
	pt, err := s.recv.Open(nil, nonce(seq), f.Payload[len(prefix):], recordAD(f, prefix))
	if err != nil {
		return nil, recErr("authentication failed for %s", protocol.MsgTypeName(f.MsgType))
	}
	s.recvSeq++
	return pt, nil
}

func parseHeader(payload []byte) (hsID [HandshakeIDSize]byte, seq uint64, err error) {
	if len(payload) < recordHeaderSize {
		return hsID, 0, recErr("record too short")
	}
	copy(hsID[:], payload[:HandshakeIDSize])
	seq = binary.BigEndian.Uint64(payload[HandshakeIDSize:recordHeaderSize])
	return hsID, seq, nil
}

// ParseCommand reads the cleartext prefix of a v2 COMMAND payload: the
// handshake ID (to find the pending handshake) and the static-KEM
// ciphertext (to complete it).
func ParseCommand(payload []byte) (hsID [HandshakeIDSize]byte, ctS []byte, err error) {
	hsID, seq, err := parseHeader(payload)
	if err != nil {
		return hsID, nil, err
	}
	if seq != 0 {
		return hsID, nil, recErr("COMMAND must be record 0")
	}
	if len(payload) < recordHeaderSize+KEMCiphertextSize+chacha20poly1305.Overhead {
		return hsID, nil, recErr("COMMAND record too short")
	}
	return hsID, payload[recordHeaderSize : recordHeaderSize+KEMCiphertextSize], nil
}

// RecordHandshakeID returns the handshake ID of any v2 record.
func RecordHandshakeID(payload []byte) ([HandshakeIDSize]byte, error) {
	id, _, err := parseHeader(payload)
	return id, err
}
