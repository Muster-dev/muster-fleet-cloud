package e2e

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/protocol"
)

type peers struct {
	cli      *crypto.KeyPair
	agent    *crypto.KeyPair
	agentKEM *mlkem.DecapsulationKey768
}

func newPeers(t testing.TB) peers {
	t.Helper()
	cli, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return peers{cli, agent, kem}
}

func (p peers) static() AgentStatic {
	return AgentStatic{X25519: p.agent.PublicKey, KEM: p.agentKEM.EncapsulationKey().Bytes()}
}

func hsID() [HandshakeIDSize]byte {
	var id [HandshakeIDSize]byte
	_, _ = rand.Read(id[:])
	return id
}

const (
	cliName   = "cli-12345678"
	agentName = "prod-1"
)

// handshake runs messages 1 and 2 and returns the CLI session plus the
// agent's pending state.
func handshake(t *testing.T, p peers) (*Session, *Pending) {
	t.Helper()
	id := hsID()
	ch, m1, err := NewClientHandshake(p.cli, cliName, agentName, id)
	if err != nil {
		t.Fatal(err)
	}
	m2, pend, err := Respond(p.agent, p.agentKEM, cliName, agentName, id, p.cli.PublicKey, m1)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ch.Finish(p.static(), m2)
	if err != nil {
		t.Fatal(err)
	}
	return cs, pend
}

func frame(typ uint8, reqID [16]byte, src, dst string) *protocol.Frame {
	return protocol.NewFrame(typ, reqID, src, dst, 0, nil)
}

func sealCommand(t *testing.T, cs *Session, reqID [16]byte, body string) *protocol.Frame {
	t.Helper()
	f := frame(protocol.MsgCommand, reqID, cliName, agentName)
	if err := cs.Seal(f, []byte(body)); err != nil {
		t.Fatal(err)
	}
	return f
}

// agentOpen completes the handshake from a COMMAND and opens it.
func agentOpen(p peers, pend *Pending, f *protocol.Frame) (*Session, []byte, error) {
	_, ctS, err := ParseCommand(f.Payload)
	if err != nil {
		return nil, nil, err
	}
	as, err := pend.Complete(p.agentKEM, ctS)
	if err != nil {
		return nil, nil, err
	}
	pt, err := as.Open(f)
	return as, pt, err
}

func TestHandshakeRoundTrip(t *testing.T) {
	p := newPeers(t)
	cs, pend := handshake(t, p)
	reqID := hsID()
	cmd := sealCommand(t, cs, reqID, `{"action":"exec"}`)
	if cmd.Flags != protocol.FlagEncrypted|protocol.FlagE2EV2 {
		t.Fatalf("flags %#x", cmd.Flags)
	}
	if bytes.Contains(cmd.Payload, []byte("exec")) {
		t.Fatal("plaintext visible in payload")
	}
	as, pt, err := agentOpen(p, pend, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != `{"action":"exec"}` {
		t.Fatalf("got %q", pt)
	}

	// Replies, in order, with their own header fields.
	for i, typ := range []uint8{protocol.MsgCommandAck, protocol.MsgStreamData, protocol.MsgStreamData, protocol.MsgCommandResult} {
		f := protocol.NewFrame(typ, reqID, agentName, cliName, protocol.FlagStreamContinued, nil)
		body := []byte{byte('a' + i)}
		if typ == protocol.MsgCommandAck {
			body = nil
		}
		if err := as.Seal(f, body); err != nil {
			t.Fatal(err)
		}
		got, err := cs.Open(f)
		if err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("reply %d: got %q want %q", i, got, body)
		}
	}

	// A second CLI record (COMMAND_CANCEL) opens on the agent.
	cancel := frame(protocol.MsgCommandCancel, reqID, cliName, agentName)
	if err := cs.Seal(cancel, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := as.Open(cancel); err != nil {
		t.Fatalf("cancel: %v", err)
	}
}

func TestPendingIsSingleUse(t *testing.T) {
	p := newPeers(t)
	cs, pend := handshake(t, p)
	cmd := sealCommand(t, cs, hsID(), "x")
	if _, _, err := agentOpen(p, pend, cmd); err != nil {
		t.Fatal(err)
	}
	if _, _, err := agentOpen(p, pend, cmd); !errors.Is(err, ErrHandshake) {
		t.Fatalf("replayed COMMAND completed the handshake again: %v", err)
	}
}

func TestClientHandshakeIsSingleUse(t *testing.T) {
	p := newPeers(t)
	id := hsID()
	ch, m1, _ := NewClientHandshake(p.cli, cliName, agentName, id)
	m2, _, err := Respond(p.agent, p.agentKEM, cliName, agentName, id, p.cli.PublicKey, m1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Finish(p.static(), m2); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Finish(p.static(), m2); err == nil {
		t.Fatal("second Finish succeeded")
	}
}

// expectCommandFails runs a handshake with mutations applied and checks the
// agent cannot open the CLI's COMMAND (or the handshake fails earlier).
func expectCommandFails(t *testing.T, name string, mut1 func(*protocol.E2EKeyExchange), mut2 func(*protocol.E2EKeyExchange), agentView func(*AgentStatic), agentSideCLIName, agentSideAgentName string, agentSideCLIKey *[32]byte) {
	t.Helper()
	p := newPeers(t)
	id := hsID()
	ch, m1, err := NewClientHandshake(p.cli, cliName, agentName, id)
	if err != nil {
		t.Fatal(err)
	}
	if mut1 != nil {
		mut1(m1)
	}
	ck := p.cli.PublicKey
	if agentSideCLIKey != nil {
		ck = *agentSideCLIKey
	}
	m2, pend, err := Respond(p.agent, p.agentKEM, agentSideCLIName, agentSideAgentName, id, ck, m1)
	if err != nil {
		return // rejected at message 1
	}
	if mut2 != nil {
		mut2(m2)
	}
	st := p.static()
	if agentView != nil {
		agentView(&st)
	}
	cs, err := ch.Finish(st, m2)
	if err != nil {
		return // rejected at message 2
	}
	cmd := sealCommand(t, cs, hsID(), "secret")
	if _, _, err := agentOpen(p, pend, cmd); err == nil {
		t.Errorf("%s: agent accepted the COMMAND", name)
	}
}

func flipB64(s string) string {
	raw, _ := base64.StdEncoding.DecodeString(s)
	raw[len(raw)/2] ^= 0x01
	return base64.StdEncoding.EncodeToString(raw)
}

func otherX25519() string {
	kp, _ := crypto.GenerateKeyPair()
	return kp.PublicKeyBase64()
}

func TestTamperedTranscriptFails(t *testing.T) {
	cases := []struct {
		name string
		m1   func(*protocol.E2EKeyExchange)
		m2   func(*protocol.E2EKeyExchange)
	}{
		{"swapped CLI ephemeral", func(m *protocol.E2EKeyExchange) { m.Ephemeral = otherX25519() }, nil},
		{"flipped CLI ML-KEM key", func(m *protocol.E2EKeyExchange) { m.KEMKey = flipB64(m.KEMKey) }, nil},
		{"swapped agent ephemeral", nil, func(m *protocol.E2EKeyExchange) { m.Ephemeral = otherX25519() }},
		{"flipped KEM ciphertext", nil, func(m *protocol.E2EKeyExchange) { m.KEMCiphertext = flipB64(m.KEMCiphertext) }},
		{"replaced agent ML-KEM key in message 2", nil, func(m *protocol.E2EKeyExchange) {
			dk, _ := mlkem.GenerateKey768()
			m.KEMKey = base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
		}},
		{"no versions", func(m *protocol.E2EKeyExchange) { m.Versions = nil }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expectCommandFails(t, c.name, c.m1, c.m2, nil, cliName, agentName, nil)
		})
	}
}

func TestWrongIdentityFails(t *testing.T) {
	// The CLI believes in a different agent identity (a relay MITM that
	// substituted its own static keys, which the CLI then pinned).
	t.Run("agent X25519", func(t *testing.T) {
		expectCommandFails(t, "", nil, nil, func(st *AgentStatic) { st.X25519, _ = crypto.DecodePublicKey(otherX25519()) }, cliName, agentName, nil)
	})
	t.Run("agent ML-KEM", func(t *testing.T) {
		dk, _ := mlkem.GenerateKey768()
		expectCommandFails(t, "", nil, nil, func(st *AgentStatic) { st.KEM = dk.EncapsulationKey().Bytes() }, cliName, agentName, nil)
	})
	t.Run("CLI static", func(t *testing.T) {
		k, _ := crypto.DecodePublicKey(otherX25519())
		expectCommandFails(t, "", nil, nil, nil, cliName, agentName, &k)
	})
	t.Run("CLI name", func(t *testing.T) {
		expectCommandFails(t, "", nil, nil, nil, "cli-other", agentName, nil)
	})
	t.Run("agent name", func(t *testing.T) {
		expectCommandFails(t, "", nil, nil, nil, cliName, "prod-2", nil)
	})
}

// A party that knows a CLI's public key but not its private key cannot run
// a handshake as that CLI: se = DH(s_c, e_a) needs the private key.
func TestImpersonatingCLIWithoutPrivateKeyFails(t *testing.T) {
	p := newPeers(t)
	attacker, _ := crypto.GenerateKeyPair()
	forged := &crypto.KeyPair{PublicKey: p.cli.PublicKey, PrivateKey: attacker.PrivateKey}
	id := hsID()
	ch, m1, _ := NewClientHandshake(forged, cliName, agentName, id)
	m2, pend, err := Respond(p.agent, p.agentKEM, cliName, agentName, id, p.cli.PublicKey, m1)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ch.Finish(p.static(), m2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agentOpen(p, pend, sealCommand(t, cs, hsID(), "x")); err == nil {
		t.Fatal("agent accepted a COMMAND from a CLI without the private key")
	}
}

func TestReplayAndReorderFail(t *testing.T) {
	p := newPeers(t)
	cs, pend := handshake(t, p)
	reqID := hsID()
	as, _, err := agentOpen(p, pend, sealCommand(t, cs, reqID, "x"))
	if err != nil {
		t.Fatal(err)
	}
	var frames []*protocol.Frame
	for i := 0; i < 3; i++ {
		f := protocol.NewFrame(protocol.MsgStreamData, reqID, agentName, cliName, 0, nil)
		if err := as.Seal(f, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, f)
	}
	if _, err := cs.Open(frames[1]); !errors.Is(err, ErrRecord) {
		t.Fatalf("out-of-order (dropped) record accepted: %v", err)
	}
	if _, err := cs.Open(frames[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Open(frames[0]); !errors.Is(err, ErrRecord) {
		t.Fatalf("replayed record accepted: %v", err)
	}
	if _, err := cs.Open(frames[1]); err != nil {
		t.Fatal(err)
	}

	// A record from another handshake (e.g. an earlier command's) fails.
	cs2, pend2 := handshake(t, p)
	as2, _, err := agentOpen(p, pend2, sealCommand(t, cs2, reqID, "y"))
	if err != nil {
		t.Fatal(err)
	}
	f := protocol.NewFrame(protocol.MsgStreamData, reqID, agentName, cliName, 0, nil)
	_ = as2.Seal(f, []byte("z"))
	if _, err := cs.Open(f); !errors.Is(err, ErrRecord) {
		t.Fatalf("cross-handshake record accepted: %v", err)
	}
}

func TestSwappedHeaderFails(t *testing.T) {
	muts := map[string]func(*protocol.Frame){
		"msg type":   func(f *protocol.Frame) { f.MsgType = protocol.MsgCommandError },
		"request id": func(f *protocol.Frame) { f.RequestID[0] ^= 1 },
		"source":     func(f *protocol.Frame) { f.SourceID = protocol.PadID("prod-2") },
		"dest":       func(f *protocol.Frame) { f.DestID = protocol.PadID("cli-87654321") },
		"flags":      func(f *protocol.Frame) { f.Flags ^= protocol.FlagStreamContinued },
		"version":    func(f *protocol.Frame) { f.Version = 9 },
		"v2 flag":    func(f *protocol.Frame) { f.Flags &^= protocol.FlagE2EV2 },
		"payload":    func(f *protocol.Frame) { f.Payload[len(f.Payload)-1] ^= 1 },
		"seq":        func(f *protocol.Frame) { f.Payload[HandshakeIDSize+7] ^= 1 },
		"truncated":  func(f *protocol.Frame) { f.Payload = f.Payload[:RecordOverhead-1] },
	}
	for name, mut := range muts {
		t.Run(name, func(t *testing.T) {
			p := newPeers(t)
			cs, pend := handshake(t, p)
			reqID := hsID()
			as, _, err := agentOpen(p, pend, sealCommand(t, cs, reqID, "x"))
			if err != nil {
				t.Fatal(err)
			}
			f := protocol.NewFrame(protocol.MsgCommandResult, reqID, agentName, cliName, 0, nil)
			if err := as.Seal(f, []byte(`{"exit_code":0}`)); err != nil {
				t.Fatal(err)
			}
			mut(f)
			if _, err := cs.Open(f); err == nil {
				t.Fatal("tampered frame accepted")
			}
		})
	}

	// The COMMAND itself: tampering with the header or ct_s fails.
	cmdMuts := map[string]func(*protocol.Frame){
		"request id": func(f *protocol.Frame) { f.RequestID[3] ^= 1 },
		"dest":       func(f *protocol.Frame) { f.DestID = protocol.PadID("prod-2") },
		"source":     func(f *protocol.Frame) { f.SourceID = protocol.PadID("cli-other") },
		"ct_s":       func(f *protocol.Frame) { f.Payload[recordHeaderSize+5] ^= 1 },
	}
	for name, mut := range cmdMuts {
		t.Run("command "+name, func(t *testing.T) {
			p := newPeers(t)
			cs, pend := handshake(t, p)
			f := sealCommand(t, cs, hsID(), "x")
			mut(f)
			if _, _, err := agentOpen(p, pend, f); err == nil {
				t.Fatal("tampered COMMAND accepted")
			}
		})
	}
}

func TestFirstCLIRecordMustBeCommand(t *testing.T) {
	p := newPeers(t)
	cs, _ := handshake(t, p)
	if err := cs.Seal(frame(protocol.MsgCommandCancel, hsID(), cliName, agentName), nil); err == nil {
		t.Fatal("sealed a CANCEL before the COMMAND")
	}
}

func TestParseAgentStatic(t *testing.T) {
	p := newPeers(t)
	ack := &protocol.KeyExchange{PublicKey: p.agent.PublicKeyBase64(), E2E: Advertisement(p.agentKEM)}
	st, err := ParseAgentStatic(ack)
	if err != nil {
		t.Fatal(err)
	}
	if st.X25519 != p.agent.PublicKey || !bytes.Equal(st.KEM, p.agentKEM.EncapsulationKey().Bytes()) {
		t.Fatal("static keys mismatch")
	}
	st, err = ParseAgentStatic(&protocol.KeyExchange{PublicKey: p.agent.PublicKeyBase64()})
	if err != nil || st.KEM != nil {
		t.Fatalf("v1 ack: %v %v", st.KEM, err)
	}
	ack.E2E.KEMKey = "AAAA"
	if _, err := ParseAgentStatic(ack); err == nil {
		t.Fatal("short KEM key accepted")
	}
}

func TestLowOrderEphemeralRejected(t *testing.T) {
	p := newPeers(t)
	id := hsID()
	_, m1, _ := NewClientHandshake(p.cli, cliName, agentName, id)
	m1.Ephemeral = base64.StdEncoding.EncodeToString(make([]byte, 32)) // the zero point
	if _, _, err := Respond(p.agent, p.agentKEM, cliName, agentName, id, p.cli.PublicKey, m1); err == nil {
		t.Fatal("low-order ephemeral accepted")
	}
}

func FuzzOpen(f *testing.F) {
	p := newPeers(f)
	id := hsID()
	ch, m1, _ := NewClientHandshake(p.cli, cliName, agentName, id)
	m2, pend, _ := Respond(p.agent, p.agentKEM, cliName, agentName, id, p.cli.PublicKey, m1)
	cs, _ := ch.Finish(p.static(), m2)
	cmd := protocol.NewFrame(protocol.MsgCommand, id, cliName, agentName, 0, nil)
	_ = cs.Seal(cmd, []byte("x"))
	_, ctS, _ := ParseCommand(cmd.Payload)
	as, _ := pend.Complete(p.agentKEM, ctS)
	_, _ = as.Open(cmd)
	reply := protocol.NewFrame(protocol.MsgStreamData, id, agentName, cliName, 0, nil)
	_ = as.Seal(reply, []byte("line"))
	f.Add(protocol.Encode(reply))
	f.Add(protocol.Encode(cmd))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := protocol.Decode(data)
		if err != nil {
			return
		}
		_, _, _ = ParseCommand(fr.Payload)
		pt, err := cs.Open(fr)
		if err == nil && !bytes.Equal(pt, []byte("line")) {
			t.Fatalf("forged record opened: %q", pt)
		}
	})
}
