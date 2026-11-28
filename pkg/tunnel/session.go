package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/e2e"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/protocol"
)

// RemoteError is an ERROR or COMMAND_ERROR returned by the relay or agent.
type RemoteError struct {
	Code    string
	Message string
}

func (e *RemoteError) Error() string { return e.Code + ": " + e.Message }

// Session is an authenticated CLI connection to the relay. Command payloads
// are end-to-end encrypted between the CLI and the agent so the relay cannot
// read them: with E2E v2 (Handshake + ExecHandshake) when the agent supports
// it, else with v1 (NaCl box between the identity keys).
type Session struct {
	c          *Client
	keys       *crypto.KeyPair
	persistent bool
	auth       *protocol.AuthResponse

	// CancelGrace is how long Exec keeps reading after it sent
	// COMMAND_CANCEL, waiting for the agent's final COMMAND_RESULT
	// (default DefaultCancelGrace).
	CancelGrace time.Duration
}

// DefaultCancelGrace covers the agent's SIGTERM→SIGKILL window (3 s) plus
// a round trip.
const DefaultCancelGrace = 5 * time.Second

// SessionOptions configures DialSession.
type SessionOptions struct {
	OrgID   string // optional org check
	Version string
	Logf    func(string, ...any)
	// Keys is the CLI's long-lived identity keypair (config.CLIKeyDir).
	// Agents pin it per CLI token. nil uses a fresh per-session keypair
	// (v0.3 behaviour; agents cannot pin it).
	Keys *crypto.KeyPair
}

// DialSession connects to the relay and authenticates with a CLI token.
func DialSession(ctx context.Context, relayURL, token string, opts SessionOptions) (*Session, error) {
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	c, err := NewClient(relayURL, token, Options{
		ClientType: protocol.ClientCLI,
		OrgID:      opts.OrgID,
		Version:    opts.Version,
		Logf:       opts.Logf,
	})
	if err != nil {
		return nil, err
	}
	keys, persistent := opts.Keys, opts.Keys != nil
	if keys == nil {
		if keys, err = crypto.GenerateKeyPair(); err != nil {
			return nil, err
		}
	}
	dctx, cancel := context.WithTimeout(ctx, DefaultDialTimeout)
	defer cancel()
	if err := c.ConnectContext(dctx); err != nil {
		return nil, err
	}
	auth, err := c.Authenticate()
	if err != nil {
		c.Close()
		return nil, err
	}
	return &Session{c: c, keys: keys, persistent: persistent, auth: auth, CancelGrace: DefaultCancelGrace}, nil
}

// Close closes the session.
func (s *Session) Close() error { return s.c.Close() }

// OrgID returns the authenticated org.
func (s *Session) OrgID() string { return s.auth.OrgID }

// PublicKey returns the key commands are sealed with.
func (s *Session) PublicKey() [32]byte { return s.keys.PublicKey }

// Name returns the relay-assigned connection name.
func (s *Session) Name() string { return s.auth.Name }

// Client exposes the underlying client (for raw frame access in tests).
func (s *Session) Client() *Client { return s.c }

// roundTrip sends f and returns frames with the same request ID to handle
// until it returns done=true. Relay-level heartbeat acks are skipped.
func (s *Session) roundTrip(ctx context.Context, f *protocol.Frame, timeout time.Duration, handle func(*protocol.Frame) (bool, error)) error {
	if err := s.c.SendFrame(f); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { s.c.SetReadTimeout(time.Millisecond) })
	defer stop()
	for {
		s.c.SetReadTimeout(timeout)
		resp, err := s.c.ReadFrame()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if resp.RequestID != f.RequestID {
			continue
		}
		if resp.MsgType == protocol.MsgError {
			var ep protocol.ErrorPayload
			_ = json.Unmarshal(resp.Payload, &ep)
			return &RemoteError{Code: ep.Code, Message: ep.Message}
		}
		done, err := handle(resp)
		if err != nil || done {
			return err
		}
	}
}

// AgentKey performs a v1 KEY_EXCHANGE with an agent and returns its public
// key. The caller should pin it (trust on first use) — the key travels
// through the relay, so pinning is what protects against a malicious relay
// swapping keys on later sessions.
//
// Deprecated: use Handshake, which also runs the E2E v2 handshake.
func (s *Session) AgentKey(ctx context.Context, agent string) ([32]byte, error) {
	ack, err := s.keyExchange(ctx, agent, NewRequestID(), protocol.KeyExchange{PublicKey: s.keys.PublicKeyBase64()})
	if err != nil {
		return [32]byte{}, err
	}
	pub, err := crypto.DecodePublicKey(ack.PublicKey)
	if err != nil {
		return pub, fmt.Errorf("agent public key: %w", err)
	}
	return pub, nil
}

func (s *Session) keyExchange(ctx context.Context, agent string, id [16]byte, kx protocol.KeyExchange) (*protocol.KeyExchange, error) {
	payload, err := json.Marshal(kx)
	if err != nil {
		return nil, err
	}
	var ack protocol.KeyExchange
	f := protocol.NewFrame(protocol.MsgKeyExchange, id, s.Name(), agent, 0, payload)
	err = s.roundTrip(ctx, f, 20*time.Second, func(r *protocol.Frame) (bool, error) {
		if r.MsgType != protocol.MsgKeyExchangeAck {
			return false, nil
		}
		if err := json.Unmarshal(r.Payload, &ack); err != nil {
			return true, fmt.Errorf("parse KEY_EXCHANGE_ACK: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return &ack, nil
}

// AgentHandshake is the outcome of KEY_EXCHANGE with an agent: the agent's
// static identity (to check against pins before use) and, when the agent
// answered with E2E v2, the in-progress v2 handshake. It is good for one
// ExecHandshake.
type AgentHandshake struct {
	// Agent is the agent name the handshake was run with.
	Agent string
	// Static is the agent's identity. Static.KEM is nil for agents that do
	// not support E2E v2.
	Static e2e.AgentStatic
	// V2 is true when the agent completed message 2 of the v2 handshake.
	V2 bool

	client *e2e.ClientHandshake
	reply  *protocol.E2EKeyExchange
	used   bool
}

// Handshake runs KEY_EXCHANGE with agent, offering E2E v2. Agents that only
// speak v1 answer with their X25519 key (V2 false). An agent that
// advertises v2 but does not complete the handshake is an error, never a
// silent fall back to v1.
func (s *Session) Handshake(ctx context.Context, agent string) (*AgentHandshake, error) {
	id := NewRequestID()
	ch, init, err := e2e.NewClientHandshake(s.keys, s.Name(), agent, id)
	if err != nil {
		return nil, err
	}
	ack, err := s.keyExchange(ctx, agent, id, protocol.KeyExchange{PublicKey: s.keys.PublicKeyBase64(), E2E: init})
	if err != nil {
		return nil, err
	}
	st, err := e2e.ParseAgentStatic(ack)
	if err != nil {
		return nil, err
	}
	hs := &AgentHandshake{Agent: agent, Static: st}
	if st.KEM != nil {
		if ack.E2E.Ephemeral == "" || ack.E2E.KEMCiphertext == "" {
			return nil, fmt.Errorf("agent %s supports end-to-end encryption v2 but did not complete the handshake (see the agent log)", agent)
		}
		hs.V2, hs.client, hs.reply = true, ch, ack.E2E
	}
	return hs, nil
}

// Ping sends a HEARTBEAT to an agent through the relay and waits for its ack.
func (s *Session) Ping(ctx context.Context, agent string) error {
	f := protocol.NewFrame(protocol.MsgHeartbeat, NewRequestID(), s.Name(), agent, 0, nil)
	return s.roundTrip(ctx, f, 15*time.Second, func(r *protocol.Frame) (bool, error) {
		return r.MsgType == protocol.MsgHeartbeatAck, nil
	})
}

// ListAgents asks the relay for the org's connected agents (raw JSON).
func (s *Session) ListAgents(ctx context.Context) (json.RawMessage, error) {
	var out json.RawMessage
	f := protocol.NewFrame(protocol.MsgAgentListRequest, NewRequestID(), s.Name(), protocol.RelayID, 0, nil)
	err := s.roundTrip(ctx, f, 15*time.Second, func(r *protocol.Frame) (bool, error) {
		if r.MsgType != protocol.MsgAgentList {
			return false, nil
		}
		out = append(json.RawMessage(nil), r.Payload...)
		return true, nil
	})
	return out, err
}

// Exec sends a COMMAND sealed with E2E v1 to agent and streams output lines
// to out until COMMAND_RESULT. Replies must be encrypted by agentPub;
// anything else is rejected.
//
// If ctx is cancelled while the command runs, Exec sends COMMAND_CANCEL
// (same request ID), keeps streaming for up to CancelGrace while the agent
// stops the command, and returns protocol.ExitCancelled with ctx.Err(). The
// session must not be reused after a cancelled Exec.
//
// Deprecated: use Handshake + ExecHandshake, which use E2E v2 (forward
// secrecy, post-quantum key exchange) when the agent supports it.
func (s *Session) Exec(ctx context.Context, agent string, agentPub [32]byte, req protocol.CommandRequest, out func(protocol.StreamLine)) (int, error) {
	return s.run(ctx, agent, req, s.v1Records(agentPub), out)
}

// ExecHandshake is Exec over a handshake from Handshake, whose Static keys
// the caller has checked against its pins. With a v2 handshake the command
// and every reply are E2E v2 records; otherwise the command is sealed with
// v1 and marked as coming from a v2-capable CLI, so a v2 agent refuses it
// if the handshake was downgraded in transit.
func (s *Session) ExecHandshake(ctx context.Context, hs *AgentHandshake, req protocol.CommandRequest, out func(protocol.StreamLine)) (int, error) {
	if hs == nil || hs.used {
		return 0, errors.New("handshake already used: run Handshake again for each command")
	}
	hs.used = true
	if !hs.V2 {
		req.E2EV2 = true
		return s.run(ctx, hs.Agent, req, s.v1Records(hs.Static.X25519), out)
	}
	sess, err := hs.client.Finish(hs.Static, hs.reply)
	if err != nil {
		return 0, err
	}
	return s.run(ctx, hs.Agent, req, v2Records(sess), out)
}

// records abstracts how one command's frames are protected.
type records struct {
	v2 bool
	// seal fills f.Payload (and flags) for the COMMAND or COMMAND_CANCEL.
	seal func(f *protocol.Frame, plaintext []byte) error
	// open authenticates a reply and returns its plaintext.
	open func(f *protocol.Frame) ([]byte, error)
}

func (s *Session) v1Records(agentPub [32]byte) records {
	return records{
		seal: func(f *protocol.Frame, plaintext []byte) error {
			if f.MsgType == protocol.MsgCommandCancel {
				return nil // v1 cancels are empty
			}
			sealed, err := crypto.Seal(plaintext, &agentPub, s.keys)
			if err != nil {
				return err
			}
			f.Payload = sealed
			f.Flags |= protocol.FlagEncrypted
			return nil
		},
		open: func(r *protocol.Frame) ([]byte, error) {
			if !r.IsEncrypted() {
				return nil, fmt.Errorf("agent sent an unencrypted %s", protocol.MsgTypeName(r.MsgType))
			}
			sender, pt, err := crypto.Open(r.Payload, s.keys)
			if err != nil {
				return nil, fmt.Errorf("decrypt %s: %w", protocol.MsgTypeName(r.MsgType), err)
			}
			if !crypto.KeysEqual(sender, agentPub) {
				return nil, fmt.Errorf("%s was not sent by the expected agent key", protocol.MsgTypeName(r.MsgType))
			}
			return pt, nil
		},
	}
}

func v2Records(sess *e2e.Session) records {
	return records{
		v2:   true,
		seal: sess.Seal,
		open: func(r *protocol.Frame) ([]byte, error) {
			pt, err := sess.Open(r)
			if err != nil {
				return nil, fmt.Errorf("agent reply: %w", err)
			}
			return pt, nil
		},
	}
}

func (s *Session) run(ctx context.Context, agent string, req protocol.CommandRequest, rec records, out func(protocol.StreamLine)) (int, error) {
	req.Timestamp = time.Now().Unix()
	req.PersistentKey = s.persistent
	plain, err := json.Marshal(req)
	if err != nil {
		return 0, err
	}
	reqID := NewRequestID()
	f := protocol.NewFrame(protocol.MsgCommand, reqID, s.Name(), agent, 0, nil)
	err = rec.seal(f, plain)
	clear(plain)
	if err != nil {
		return 0, err
	}

	hctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.c.Heartbeat(hctx, 30*time.Second)

	if err := ctx.Err(); err != nil {
		return protocol.ExitCancelled, err
	}
	if err := s.c.SendFrame(f); err != nil {
		return 0, err
	}

	type readResult struct {
		f   *protocol.Frame
		err error
	}
	// One read at a time, so no read is left in flight after a normal
	// return (the session stays usable).
	var pending chan readResult
	readNext := func() chan readResult {
		ch := make(chan readResult, 1)
		go func() {
			s.c.SetReadTimeout(95 * time.Second)
			fr, err := s.c.ReadFrame()
			ch <- readResult{fr, err}
		}()
		return ch
	}

	cancelled := false
	var grace <-chan time.Time
	done := ctx.Done()
	for {
		if pending == nil {
			pending = readNext()
		}
		var rr readResult
		select {
		case <-done:
			done = nil
			cancelled = true
			cf := protocol.NewFrame(protocol.MsgCommandCancel, reqID, s.Name(), agent, 0, nil)
			if err := rec.seal(cf, nil); err != nil {
				return protocol.ExitCancelled, ctx.Err()
			}
			if err := s.c.SendFrame(cf); err != nil {
				return protocol.ExitCancelled, ctx.Err()
			}
			g := s.CancelGrace
			if g <= 0 {
				g = DefaultCancelGrace
			}
			t := time.NewTimer(g)
			defer t.Stop()
			grace = t.C
			continue
		case <-grace:
			return protocol.ExitCancelled, ctx.Err()
		case rr = <-pending:
			pending = nil
		}
		if rr.err != nil {
			if cancelled {
				return protocol.ExitCancelled, ctx.Err()
			}
			return 0, rr.err
		}
		r := rr.f
		if r.RequestID != reqID {
			continue
		}
		switch r.MsgType {
		case protocol.MsgError:
			if cancelled {
				// e.g. an older relay refusing COMMAND_CANCEL (E_BAD_FRAME).
				return protocol.ExitCancelled, ctx.Err()
			}
			var ep protocol.ErrorPayload
			_ = json.Unmarshal(r.Payload, &ep)
			return 0, &RemoteError{Code: ep.Code, Message: ep.Message}
		case protocol.MsgCommandAck:
			// v2 acks are records too: open them to keep the sequence.
			if rec.v2 {
				if _, err := rec.open(r); err != nil {
					return 0, err
				}
			}
		case protocol.MsgStreamData:
			pt, err := rec.open(r)
			if err != nil {
				return 0, err
			}
			var line protocol.StreamLine
			if err := json.Unmarshal(pt, &line); err == nil && out != nil {
				out(line)
			}
		case protocol.MsgCommandResult:
			pt, err := rec.open(r)
			if err != nil {
				return 0, err
			}
			var res protocol.CommandResult
			if err := json.Unmarshal(pt, &res); err != nil {
				return 0, fmt.Errorf("parse COMMAND_RESULT: %w", err)
			}
			if cancelled {
				return protocol.ExitCancelled, ctx.Err()
			}
			return res.ExitCode, nil
		case protocol.MsgCommandError:
			// The agent answers in plaintext when it could not decrypt the
			// command (no session yet). Such an error can only fail the
			// command, never report success.
			var ep protocol.ErrorPayload
			pt := r.Payload
			if r.IsEncrypted() {
				var err error
				if pt, err = rec.open(r); err != nil {
					return 0, err
				}
			}
			_ = json.Unmarshal(pt, &ep)
			if cancelled {
				return protocol.ExitCancelled, ctx.Err()
			}
			return 0, &RemoteError{Code: ep.Code, Message: ep.Message}
		}
	}
}
