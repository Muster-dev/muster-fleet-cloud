//go:build unix

package agent

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/config"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/e2e"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/protocol"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/tunnel"
)

// keyExchange sends KEY_EXCHANGE (with a v2 handshake when hs is true) and
// returns the ACK, plus the client handshake state.
func (h *harness) keyExchange(src string, v2 bool) (*protocol.KeyExchange, *e2e.ClientHandshake, [16]byte) {
	h.t.Helper()
	id := tunnel.NewRequestID()
	kx := protocol.KeyExchange{PublicKey: h.cli.PublicKeyBase64()}
	var ch *e2e.ClientHandshake
	if v2 {
		var err error
		ch, kx.E2E, err = e2e.NewClientHandshake(h.cli, src, "prod-1", id)
		if err != nil {
			h.t.Fatal(err)
		}
	}
	h.sendJSON(protocol.MsgKeyExchange, id, src, kx)
	for {
		f := readFrame(h.t, h.ws)
		if f.RequestID != id {
			continue
		}
		if f.MsgType != protocol.MsgKeyExchangeAck {
			h.t.Fatalf("got %s", protocol.MsgTypeName(f.MsgType))
		}
		var ack protocol.KeyExchange
		if err := json.Unmarshal(f.Payload, &ack); err != nil {
			h.t.Fatal(err)
		}
		return &ack, ch, id
	}
}

// handshakeV2 runs messages 1 and 2 and returns the CLI's session.
func (h *harness) handshakeV2(src string) *e2e.Session {
	h.t.Helper()
	ack, ch, _ := h.keyExchange(src, true)
	st, err := e2e.ParseAgentStatic(ack)
	if err != nil {
		h.t.Fatal(err)
	}
	if st.X25519 != h.agentPub || st.KEM == nil {
		h.t.Fatalf("unexpected agent static keys")
	}
	sess, err := ch.Finish(st, ack.E2E)
	if err != nil {
		h.t.Fatal(err)
	}
	return sess
}

func (h *harness) commandV2(src string, sess *e2e.Session, req protocol.CommandRequest) (*protocol.Frame, [16]byte) {
	h.t.Helper()
	req.Timestamp = time.Now().Unix()
	plain, _ := json.Marshal(req)
	id := tunnel.NewRequestID()
	f := protocol.NewFrame(protocol.MsgCommand, id, src, "prod-1", 0, nil)
	if err := sess.Seal(f, plain); err != nil {
		h.t.Fatal(err)
	}
	if err := h.ws.Write(protocol.Encode(f)); err != nil {
		h.t.Fatal(err)
	}
	return f, id
}

// collectV2 reads replies for reqID: every one must be a v2 record (except
// a plaintext COMMAND_ERROR sent before the session existed).
func (h *harness) collectV2(reqID [16]byte, sess *e2e.Session) (lines []string, res protocol.CommandResult, errp *protocol.ErrorPayload) {
	h.t.Helper()
	for {
		f := readFrame(h.t, h.ws)
		if f.RequestID != reqID {
			continue
		}
		var pt []byte
		if f.MsgType == protocol.MsgCommandError && !f.IsEncrypted() {
			pt = f.Payload
		} else {
			var err error
			if pt, err = sess.Open(f); err != nil {
				h.t.Fatalf("open %s: %v", protocol.MsgTypeName(f.MsgType), err)
			}
		}
		switch f.MsgType {
		case protocol.MsgStreamData:
			var l protocol.StreamLine
			_ = json.Unmarshal(pt, &l)
			lines = append(lines, l.Line)
		case protocol.MsgCommandResult:
			_ = json.Unmarshal(pt, &res)
			return
		case protocol.MsgCommandError:
			errp = &protocol.ErrorPayload{}
			_ = json.Unmarshal(pt, errp)
			return
		}
	}
}

func TestAgentAdvertisesV2(t *testing.T) {
	h := startAgent(t, nil)
	found := false
	for _, f := range h.hello.Features {
		found = found || f == protocol.FeatureE2EV2
	}
	if !found {
		t.Fatalf("features %v", h.hello.Features)
	}
	// A v1 KEY_EXCHANGE still gets the X25519 key, plus the v2
	// advertisement (no handshake).
	ack, _, _ := h.keyExchange("cli-aaaa0000", false)
	if ack.PublicKey != base64.StdEncoding.EncodeToString(h.agentPub[:]) {
		t.Fatal("v1 public key missing")
	}
	if !ack.E2E.Supports(2) || ack.E2E.Ephemeral != "" || ack.E2E.KEMCiphertext != "" {
		t.Fatalf("advertisement %+v", ack.E2E)
	}
	if got := ack.E2E.KEMKey; got != base64.StdEncoding.EncodeToString(h.agent.KEMPublicKey()) {
		t.Fatal("advertised ML-KEM key differs")
	}
}

func TestAgentE2EV2Command(t *testing.T) {
	h := startAgent(t, nil)
	h.sendJSON(protocol.MsgSessionInfo, tunnel.NewRequestID(), protocol.RelayID, protocol.SessionInfo{CLI: "cli-v2v2v2v2", TokenID: "tok_v2", TokenName: "v2"})
	sess := h.handshakeV2("cli-v2v2v2v2")
	cmd, id := h.commandV2("cli-v2v2v2v2", sess, protocol.CommandRequest{Action: "exec", Command: "muster env", Env: map[string]string{"EXTRA": "x"}, PersistentKey: true})
	lines, res, errp := h.collectV2(id, sess)
	if errp != nil || res.ExitCode != 0 {
		t.Fatalf("%+v %+v", res, errp)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "caller=v2") || !strings.Contains(lines[0], "extra=x") {
		t.Fatalf("lines %q", lines)
	}
	if h.agent.pending.len() != 0 {
		t.Fatal("handshake left pending")
	}

	// The pin records that this CLI speaks v2.
	pins, _ := h.agent.Trust().List()
	if len(pins) != 1 || pins[0].E2EVersion != 2 {
		t.Fatalf("pins %+v", pins)
	}

	// Replaying the exact COMMAND frame fails: its handshake is gone.
	if err := h.ws.Write(protocol.Encode(cmd)); err != nil {
		t.Fatal(err)
	}
	_, _, errp = h.collectV2(id, sess)
	if errp == nil || errp.Code != protocol.ErrDecrypt {
		t.Fatalf("replayed v2 command: %+v", errp)
	}

	// After v2, the same token and key may not fall back to v1.
	id = h.command("cli-v2v2v2v2", protocol.CommandRequest{Action: "exec", Command: "muster env", PersistentKey: true})
	if _, _, errp := h.collect(id); errp == nil || !strings.Contains(errp.Message, "downgrade") {
		t.Fatalf("v1 after v2 not refused: %+v", errp)
	}
}

func TestAgentRejectsV1FromV2CLI(t *testing.T) {
	h := startAgent(t, nil)
	id := h.command("cli-dddd0000", protocol.CommandRequest{Action: "exec", Command: "muster env", E2EV2: true})
	if _, _, errp := h.collect(id); errp == nil || !strings.Contains(errp.Message, "downgrade") {
		t.Fatalf("downgraded command accepted: %+v", errp)
	}
	// A genuine v1 CLI (no marker) still works.
	id = h.command("cli-dddd0000", protocol.CommandRequest{Action: "exec", Command: "muster env"})
	if _, res, errp := h.collect(id); errp != nil || res.ExitCode != 0 {
		t.Fatalf("v1 CLI: %+v %+v", res, errp)
	}
}

func TestAgentRequireE2EV2(t *testing.T) {
	h := startAgent(t, func(c *config.AgentConfig) { c.RequireE2EV2 = true })
	id := h.command("cli-rrrr0000", protocol.CommandRequest{Action: "exec", Command: "muster env"})
	if _, _, errp := h.collect(id); errp == nil || !strings.Contains(errp.Message, "requires end-to-end encryption v2") {
		t.Fatalf("v1 accepted: %+v", errp)
	}
	sess := h.handshakeV2("cli-rrrr0000")
	_, id = h.commandV2("cli-rrrr0000", sess, protocol.CommandRequest{Action: "exec", Command: "muster env"})
	if _, res, errp := h.collectV2(id, sess); errp != nil || res.ExitCode != 0 {
		t.Fatalf("v2: %+v %+v", res, errp)
	}
}

func TestAgentV2CommandFromOtherConnectionRejected(t *testing.T) {
	h := startAgent(t, nil)
	sess := h.handshakeV2("cli-aaaa1111")
	// Same handshake, COMMAND arriving from another CLI connection: the
	// pending handshake is keyed by connection, so it is not found.
	_, id := h.commandV2("cli-bbbb2222", sess, protocol.CommandRequest{Action: "exec", Command: "muster env"})
	if _, _, errp := h.collectV2(id, sess); errp == nil || errp.Code != protocol.ErrDecrypt {
		t.Fatalf("cross-connection command: %+v", errp)
	}
}

func TestAgentV2TamperedCommandRejected(t *testing.T) {
	h := startAgent(t, nil)
	sess := h.handshakeV2("cli-tttt0000")
	f := protocol.NewFrame(protocol.MsgCommand, tunnel.NewRequestID(), "cli-tttt0000", "prod-1", 0, nil)
	plain, _ := json.Marshal(protocol.CommandRequest{Action: "exec", Command: "muster env", Timestamp: time.Now().Unix()})
	if err := sess.Seal(f, plain); err != nil {
		t.Fatal(err)
	}
	f.RequestID[0] ^= 0xff // header swap: bound as associated data
	if err := h.ws.Write(protocol.Encode(f)); err != nil {
		t.Fatal(err)
	}
	if _, _, errp := h.collectV2(f.RequestID, sess); errp == nil || errp.Code != protocol.ErrDecrypt {
		t.Fatalf("tampered command: %+v", errp)
	}
}

func TestAgentV2CancelMustBeSealed(t *testing.T) {
	old := KillGrace
	KillGrace = time.Second
	t.Cleanup(func() { KillGrace = old })
	h := startAgent(t, nil)
	sess := h.handshakeV2("cli-cccc0000")
	_, id := h.commandV2("cli-cccc0000", sess, protocol.CommandRequest{Action: "exec", Command: "muster status"})
	// Wait for "started".
	for started := false; !started; {
		f := readFrame(t, h.ws)
		if f.RequestID != id {
			continue
		}
		pt, err := sess.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		var l protocol.StreamLine
		_ = json.Unmarshal(pt, &l)
		started = f.MsgType == protocol.MsgStreamData && l.Line == "started"
	}

	// An unsealed cancel (what a relay could inject) is ignored.
	if err := h.ws.Write(protocol.Encode(protocol.NewFrame(protocol.MsgCommandCancel, id, "cli-cccc0000", "prod-1", 0, nil))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if h.agent.RunningCount() != 1 {
		t.Fatal("unsealed cancel stopped a v2 command")
	}

	cf := protocol.NewFrame(protocol.MsgCommandCancel, id, "cli-cccc0000", "prod-1", 0, nil)
	if err := sess.Seal(cf, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.ws.Write(protocol.Encode(cf)); err != nil {
		t.Fatal(err)
	}
	_, res, errp := h.collectV2(id, sess)
	if errp != nil || res.Status != protocol.StatusCancelled {
		t.Fatalf("%+v %+v", res, errp)
	}
}

func TestPendingStore(t *testing.T) {
	agentKP, _ := crypto.GenerateKeyPair()
	cliKP, _ := crypto.GenerateKeyPair()
	kem, _ := mlkem.GenerateKey768()
	newPending := func(id [16]byte) *e2e.Pending {
		_, m1, _ := e2e.NewClientHandshake(cliKP, "cli-1", "prod-1", id)
		_, p, err := e2e.Respond(agentKP, kem, "cli-1", "prod-1", id, cliKP.PublicKey, m1)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	s := newPendingStore(time.Hour, 2)
	a, b, c := [16]byte{1}, [16]byte{2}, [16]byte{3}
	s.put("cli-1", a, newPending(a))
	time.Sleep(time.Millisecond)
	s.put("cli-1", b, newPending(b))
	s.put("cli-2", c, newPending(c)) // evicts the oldest (a)
	if s.take("cli-1", a) != nil {
		t.Fatal("oldest entry not evicted")
	}
	if s.take("cli-2", b) != nil {
		t.Fatal("entry found under another CLI")
	}
	if s.take("cli-1", b) == nil || s.take("cli-1", b) != nil {
		t.Fatal("take is not single-use")
	}
	s.dropCLI("cli-2")
	if s.len() != 0 {
		t.Fatal("dropCLI left entries")
	}

	exp := newPendingStore(time.Millisecond, 4)
	exp.put("cli-1", a, newPending(a))
	time.Sleep(5 * time.Millisecond)
	if exp.take("cli-1", a) != nil {
		t.Fatal("expired handshake returned")
	}
}
