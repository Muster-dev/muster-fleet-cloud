//go:build unix

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/config"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/protocol"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/tunnel"
)

// miniRelay routes frames between one agent and CLI sessions the way the
// production relay does (allowed message types, SourceID stamping,
// SESSION_INFO before the first routed frame), with a hook that lets a
// test play a malicious relay.
type miniRelay struct {
	t   *testing.T
	srv *httptest.Server

	mu     sync.Mutex
	conns  map[string]*tunnel.WSConn
	agent  string
	nextID atomic.Int32
	// tamper sees every routed frame (toAgent tells the direction) and
	// returns the frames to forward instead (none drops it).
	tamper func(toAgent bool, f *protocol.Frame) []*protocol.Frame
	// seen records routed payloads (to check what the relay can read).
	seen [][]byte
}

var (
	e2eCLIToAgent = map[uint8]bool{protocol.MsgCommand: true, protocol.MsgCommandCancel: true, protocol.MsgKeyExchange: true, protocol.MsgHeartbeat: true}
	e2eAgentToCLI = map[uint8]bool{protocol.MsgCommandAck: true, protocol.MsgCommandResult: true, protocol.MsgCommandError: true,
		protocol.MsgStreamData: true, protocol.MsgStreamEnd: true, protocol.MsgKeyExchangeAck: true, protocol.MsgHeartbeatAck: true}
)

func newMiniRelay(t *testing.T) *miniRelay {
	r := &miniRelay{t: t, conns: map[string]*tunnel.WSConn{}}
	r.srv = httptest.NewServer(tunnel.AcceptHandler(r.handle))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *miniRelay) url() string { return "ws" + strings.TrimPrefix(r.srv.URL, "http") }

func (r *miniRelay) handle(ws *tunnel.WSConn) {
	data, err := ws.Read()
	if err != nil {
		return
	}
	f, err := protocol.Decode(data)
	if err != nil || f.MsgType != protocol.MsgAuthRequest {
		return
	}
	var req protocol.AuthRequest
	_ = json.Unmarshal(f.Payload, &req)
	name := fmt.Sprintf("cli-%08d", r.nextID.Add(1))
	isAgent := req.ClientType == protocol.ClientAgent
	if isAgent {
		name = req.Name
	}
	p, _ := json.Marshal(protocol.AuthResponse{OK: true, OrgID: "org_t", Name: name, SessionID: "s"})
	_ = ws.Write(protocol.Encode(protocol.NewFrame(protocol.MsgAuthResponse, f.RequestID, protocol.RelayID, name, 0, p)))
	if isAgent {
		data, err := ws.Read()
		if err != nil {
			return
		}
		h, _ := protocol.Decode(data)
		_ = ws.Write(protocol.Encode(protocol.NewFrame(protocol.MsgRelayAck, h.RequestID, protocol.RelayID, name, 0, nil)))
	}
	r.mu.Lock()
	r.conns[name] = ws
	if isAgent {
		r.agent = name
	}
	r.mu.Unlock()
	announced := false
	for {
		_ = ws.SetReadTimeout(time.Minute)
		data, err := ws.Read()
		if err != nil {
			return
		}
		f, err := protocol.Decode(data)
		if err != nil {
			return
		}
		dest := protocol.NameFromID(protocol.ParseID(f.DestID))
		if dest == protocol.RelayID {
			if f.MsgType == protocol.MsgHeartbeat {
				_ = ws.Write(protocol.Encode(protocol.NewFrame(protocol.MsgHeartbeatAck, f.RequestID, protocol.RelayID, name, 0, nil)))
			}
			continue
		}
		allowed := e2eCLIToAgent
		if isAgent {
			allowed = e2eAgentToCLI
		}
		if !allowed[f.MsgType] {
			continue
		}
		r.mu.Lock()
		peer := r.conns[dest]
		tamper := r.tamper
		r.seen = append(r.seen, append([]byte(nil), f.Payload...))
		r.mu.Unlock()
		if peer == nil {
			continue
		}
		if !isAgent && !announced {
			announced = true
			si, _ := json.Marshal(protocol.SessionInfo{CLI: name, TokenID: "tok_e2e", TokenName: "e2e"})
			_ = peer.Write(protocol.Encode(protocol.NewFrame(protocol.MsgSessionInfo, tunnel.NewRequestID(), protocol.RelayID, dest, 0, si)))
		}
		f.SourceID = protocol.PadID(name)
		out := []*protocol.Frame{f}
		if tamper != nil {
			out = tamper(!isAgent, f)
		}
		for _, o := range out {
			_ = peer.Write(protocol.Encode(o))
		}
	}
}

func (r *miniRelay) setTamper(fn func(toAgent bool, f *protocol.Frame) []*protocol.Frame) {
	r.mu.Lock()
	r.tamper = fn
	r.mu.Unlock()
}

type e2eEnv struct {
	relay *miniRelay
	agent *Agent
	dir   string
}

// startE2E runs a real agent behind a miniRelay.
func startE2E(t *testing.T, mut func(*config.AgentConfig)) *e2eEnv {
	t.Helper()
	relay := newMiniRelay(t)
	dir := t.TempDir()
	muster := filepath.Join(dir, "muster")
	if err := os.WriteFile(muster, []byte(fakeMuster), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultAgentConfig()
	cfg.Relay.URL = relay.url()
	cfg.Relay.Token = "mst_node_x"
	cfg.Identity.Name = "prod-1"
	cfg.Project.Dir = dir
	cfg.Project.Mode = "muster"
	cfg.MusterPath = muster
	cfg.AllowedCommands = []string{"muster env"}
	if mut != nil {
		mut(cfg)
	}
	keys, _ := crypto.GenerateKeyPair()
	a, err := New(cfg, keys, Options{ConfigPath: filepath.Join(dir, "config.json"), Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(10 * time.Second)
	for {
		relay.mu.Lock()
		ok := relay.agent != ""
		relay.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent did not connect")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return &e2eEnv{relay: relay, agent: a, dir: dir}
}

func (e *e2eEnv) dial(t *testing.T, cli *crypto.KeyPair) *tunnel.Session {
	t.Helper()
	s, err := tunnel.DialSession(context.Background(), e.relay.url(), "mst_cli_x", tunnel.SessionOptions{Keys: cli})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func runV2(t *testing.T, s *tunnel.Session, cmd string) ([]string, int, error, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hs, err := s.Handshake(ctx, "prod-1")
	if err != nil {
		return nil, 0, err, false
	}
	var lines []string
	code, err := s.ExecHandshake(ctx, hs, protocol.CommandRequest{Action: "exec", Command: cmd, Stream: true}, func(l protocol.StreamLine) {
		lines = append(lines, l.Line)
	})
	return lines, code, err, hs.V2
}

func TestE2EV2ThroughRelay(t *testing.T) {
	env := startE2E(t, nil)
	cli, _ := crypto.GenerateKeyPair()
	s := env.dial(t, cli)
	lines, code, err, v2 := runV2(t, s, "muster env")
	if err != nil || code != 0 || !v2 {
		t.Fatalf("code %d err %v v2 %v", code, err, v2)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "caller=e2e") {
		t.Fatalf("lines %q", lines)
	}
	// Several commands on one session, each with its own handshake.
	if _, code, err, _ := runV2(t, s, "muster env"); err != nil || code != 0 {
		t.Fatalf("second command: %d %v", code, err)
	}
	// The relay never saw the command or its output in the clear.
	env.relay.mu.Lock()
	defer env.relay.mu.Unlock()
	for _, p := range env.relay.seen {
		if bytes.Contains(p, []byte("muster env")) || bytes.Contains(p, []byte("caller=")) {
			t.Fatalf("plaintext visible to the relay: %q", p)
		}
	}
}

// Interop: a v1 CLI (KEY_EXCHANGE without "e2e", NaCl box) against a v2
// agent keeps working.
func TestE2EV1CLIWithV2Agent(t *testing.T) {
	env := startE2E(t, nil)
	cli, _ := crypto.GenerateKeyPair()
	s := env.dial(t, cli)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pub, err := s.AgentKey(ctx, "prod-1")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	code, err := s.Exec(ctx, "prod-1", pub, protocol.CommandRequest{Action: "exec", Command: "muster env"}, func(l protocol.StreamLine) { lines = append(lines, l.Line) })
	if err != nil || code != 0 || len(lines) != 1 {
		t.Fatalf("code %d err %v lines %q", code, err, lines)
	}
}

func stripE2E(f *protocol.Frame) {
	var kx map[string]json.RawMessage
	if json.Unmarshal(f.Payload, &kx) == nil {
		delete(kx, "e2e")
		f.Payload, _ = json.Marshal(kx)
	}
}

// A relay that strips the v2 handshake (in either message) cannot make two
// v2 peers talk v1: the CLI's sealed e2e_v2 marker gives it away.
func TestE2EDowngradeByRelayDetected(t *testing.T) {
	for _, where := range []string{"both", "ack", "init"} {
		t.Run(where, func(t *testing.T) {
			env := startE2E(t, nil)
			env.relay.setTamper(func(toAgent bool, f *protocol.Frame) []*protocol.Frame {
				switch {
				case f.MsgType == protocol.MsgKeyExchange && (where == "both" || where == "init"):
					stripE2E(f)
				case f.MsgType == protocol.MsgKeyExchangeAck && (where == "both" || where == "ack"):
					stripE2E(f)
				}
				return []*protocol.Frame{f}
			})
			cli, _ := crypto.GenerateKeyPair()
			s := env.dial(t, cli)
			_, _, err, v2 := runV2(t, s, "muster env")
			if where == "init" {
				// The agent still answers with v2 fields, which the CLI
				// cannot use without its own: the handshake fails.
				if err == nil {
					t.Fatal("handshake with stripped init succeeded")
				}
				return
			}
			var re *tunnel.RemoteError
			if v2 || !errors.As(err, &re) || !strings.Contains(re.Message, "downgrade") {
				t.Fatalf("downgrade not detected: v2=%v err=%v", v2, err)
			}
		})
	}
}

// A relay that tampers with, replays or drops agent replies is detected.
func TestE2ERelayTamperingWithRepliesDetected(t *testing.T) {
	cases := map[string]func(f *protocol.Frame) []*protocol.Frame{
		"flip flags": func(f *protocol.Frame) []*protocol.Frame {
			f.Flags ^= protocol.FlagStreamContinued
			return []*protocol.Frame{f}
		},
		"replay": func(f *protocol.Frame) []*protocol.Frame {
			dup := *f
			return []*protocol.Frame{f, &dup}
		},
		"drop": func(f *protocol.Frame) []*protocol.Frame { return nil },
		"retype": func(f *protocol.Frame) []*protocol.Frame {
			f.MsgType = protocol.MsgCommandResult
			return []*protocol.Frame{f}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			env := startE2E(t, nil)
			env.relay.setTamper(func(toAgent bool, f *protocol.Frame) []*protocol.Frame {
				if !toAgent && f.MsgType == protocol.MsgStreamData {
					return mut(f)
				}
				return []*protocol.Frame{f}
			})
			cli, _ := crypto.GenerateKeyPair()
			_, code, err, _ := runV2(t, env.dial(t, cli), "muster env")
			if err == nil || !strings.Contains(err.Error(), "e2e v2 record rejected") {
				t.Fatalf("tampering not detected: code %d err %v", code, err)
			}
		})
	}
}

// A v2 agent with require_e2e_v2 refuses a v1 CLI; a v2 CLI with
// require refuses a v1 agent (covered in cmd/muster-tunnel).
func TestE2ERequireV2(t *testing.T) {
	env := startE2E(t, func(c *config.AgentConfig) { c.RequireE2EV2 = true })
	cli, _ := crypto.GenerateKeyPair()
	s := env.dial(t, cli)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pub, err := s.AgentKey(ctx, "prod-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(ctx, "prod-1", pub, protocol.CommandRequest{Action: "exec", Command: "muster env"}, nil); err == nil {
		t.Fatal("v1 command accepted with require_e2e_v2")
	}
	if _, code, err, _ := runV2(t, s, "muster env"); err != nil || code != 0 {
		t.Fatalf("v2: %d %v", code, err)
	}
}
