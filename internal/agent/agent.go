package agent

import (
	"context"
	"crypto/mlkem"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/config"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/e2e"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/protocol"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/tunnel"
)

const (
	// HeartbeatInterval is how often the agent pings the relay.
	HeartbeatInterval = 30 * time.Second
	// ReadTimeout: if nothing (not even a heartbeat ack) arrives for this
	// long, the relay is considered gone and the agent reconnects.
	ReadTimeout = 95 * time.Second
	// MaxClockSkew bounds how old/new a command's timestamp may be.
	MaxClockSkew = 5 * time.Minute
	// MaxConcurrentCommands bounds parallel command execution.
	MaxConcurrentCommands = 4
	// PendingHandshakeTTL is how long an E2E v2 handshake may wait between
	// KEY_EXCHANGE_ACK and its COMMAND.
	PendingHandshakeTTL = 2 * time.Minute
	// MaxPendingHandshakes bounds the handshakes kept waiting for a COMMAND.
	MaxPendingHandshakes = 256
)

// Agent is the muster-agent daemon.
type Agent struct {
	cfg        *config.AgentConfig
	configPath string
	keys       *crypto.KeyPair
	kem        *mlkem.DecapsulationKey768
	version    string
	client     *tunnel.Client
	executor   *Executor
	logf       func(string, ...any)

	sem    chan struct{}
	replay *replayCache[[crypto.NonceSize]byte] // v1 box nonces
	reqIDs *replayCache[[16]byte]               // COMMAND request IDs (v1 and v2)
	trust  *TrustStore
	// pending holds E2E v2 handshakes between KEY_EXCHANGE_ACK and COMMAND.
	pending *pendingStore

	mu sync.Mutex
	// sessions maps a CLI connection name to what the relay told us about
	// it (SESSION_INFO). Cleared on every relay (re)connect: the relay
	// re-sends SESSION_INFO to a new connection.
	sessions map[string]protocol.SessionInfo
	// running tracks in-flight commands so COMMAND_CANCEL / SESSION_CLOSED
	// can stop them.
	running map[runKey]*runningCmd
	// connectedSince is when the current relay connection was registered
	// (for the state file); nil while disconnected.
	connectedSince *time.Time
}

type runKey struct {
	cli   string
	reqID [16]byte
}

type runningCmd struct {
	cancel context.CancelFunc
	// sess is the command's E2E v2 session; COMMAND_CANCEL must then be
	// sealed in it (the relay cannot cancel a v2 command on its own).
	sess *e2e.Session
}

// Options configures an Agent.
type Options struct {
	// ConfigPath is where the config is persisted when the relay issues a
	// node token. Required for enrollment.
	ConfigPath string
	Version    string
	Logf       func(string, ...any)
	// KEMKey is the agent's ML-KEM-768 identity key. nil loads (or
	// creates) keys/identity.mlkem next to ConfigPath, or uses a fresh
	// in-memory key when ConfigPath is empty.
	KEMKey *mlkem.DecapsulationKey768
}

// New creates a new Agent from config.
func New(cfg *config.AgentConfig, keys *crypto.KeyPair, opts Options) (*Agent, error) {
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if !config.ValidCLIKeyPolicy(cfg.CLIKeyPolicy) {
		return nil, fmt.Errorf("invalid cli_key_policy %q (tofu, strict or off)", cfg.CLIKeyPolicy)
	}
	client, err := tunnel.NewClient(cfg.Relay.URL, cfg.Relay.Token, tunnel.Options{
		ClientType: protocol.ClientAgent,
		Name:       cfg.Identity.Name,
		OrgID:      cfg.Identity.OrgID,
		Version:    opts.Version,
		Logf:       opts.Logf,
	})
	if err != nil {
		return nil, err
	}
	kem := opts.KEMKey
	if kem == nil {
		if opts.ConfigPath != "" {
			kem, err = crypto.LoadOrCreateKEMKey(config.KeyDirFor(opts.ConfigPath))
		} else {
			kem, err = mlkem.GenerateKey768()
		}
		if err != nil {
			return nil, fmt.Errorf("ML-KEM identity key: %w", err)
		}
	}
	return &Agent{
		cfg:        cfg,
		configPath: opts.ConfigPath,
		keys:       keys,
		kem:        kem,
		version:    opts.Version,
		client:     client,
		logf:       opts.Logf,
		executor: NewExecutor(ExecutorOptions{
			MusterPath:      cfg.MusterPath,
			AllowedCommands: cfg.EffectiveCommands(),
			DefaultCwd:      cfg.Project.Dir,
			AllowShell:      cfg.AllowShell,
			AllowPush:       cfg.Project.Mode == "push",
		}),
		sem:      make(chan struct{}, MaxConcurrentCommands),
		replay:   newReplayCache[[crypto.NonceSize]byte](2 * MaxClockSkew),
		reqIDs:   newReplayCache[[16]byte](2 * MaxClockSkew),
		pending:  newPendingStore(PendingHandshakeTTL, MaxPendingHandshakes),
		trust:    NewTrustStore(trustPath(opts.ConfigPath)),
		sessions: make(map[string]protocol.SessionInfo),
		running:  make(map[runKey]*runningCmd),
	}, nil
}

func trustPath(configPath string) string {
	if configPath == "" {
		return ""
	}
	return config.TrustedCLIsPath(configPath)
}

// Trust returns the agent's CLI key trust store.
func (a *Agent) Trust() *TrustStore { return a.trust }

// KEMPublicKey returns the agent's ML-KEM-768 encapsulation key (pinned by
// CLIs together with its X25519 key).
func (a *Agent) KEMPublicKey() []byte { return a.kem.EncapsulationKey().Bytes() }

// Run starts the agent with automatic reconnection. It returns when ctx is
// cancelled or the relay permanently rejects the credential (revoked).
func (a *Agent) Run(ctx context.Context) error {
	if w := a.cfg.LegacyAllowlistWarning(); w != "" && !a.cfg.AllowShell {
		a.logf("warning: %s", w)
	}
	rcfg := tunnel.DefaultReconnectConfig()
	if d, err := time.ParseDuration(a.cfg.ReconnectBaseDelay); err == nil && d > 0 {
		rcfg.BaseDelay = d
	}
	if d, err := time.ParseDuration(a.cfg.ReconnectMaxDelay); err == nil && d > 0 {
		rcfg.MaxDelay = d
	}
	err := a.client.ConnectLoop(ctx, rcfg, a.onAuth, a.session)
	if tunnel.IsAuthError(err) {
		return fmt.Errorf("%w (the node credential may have been revoked; re-join with a new join token)", err)
	}
	return err
}

// Enroll connects once, authenticates (exchanging a join token for a node
// token if needed), registers, persists the config and disconnects.
func (a *Agent) Enroll(ctx context.Context) (*protocol.AuthResponse, error) {
	dctx, cancel := context.WithTimeout(ctx, tunnel.DefaultDialTimeout)
	defer cancel()
	if err := a.client.ConnectContext(dctx); err != nil {
		return nil, err
	}
	defer a.client.Close()
	resp, err := a.client.Authenticate()
	if err != nil {
		return nil, err
	}
	if err := a.onAuth(resp); err != nil {
		return nil, err
	}
	if err := a.register(); err != nil {
		return nil, err
	}
	return resp, nil
}

// onAuth persists the identity and node credential the relay returned.
// It runs before any reconnect could happen, so the (now used) join token is
// never presented again.
func (a *Agent) onAuth(resp *protocol.AuthResponse) error {
	changed := false
	if resp.NodeToken != "" {
		a.cfg.Relay.Token = resp.NodeToken
		a.client.SetToken(resp.NodeToken)
		changed = true
		a.logf("enrolled with relay as %s (node credential saved)", resp.Name)
	}
	if resp.OrgID != "" && resp.OrgID != a.cfg.Identity.OrgID {
		a.cfg.Identity.OrgID = resp.OrgID
		changed = true
	}
	if resp.Name != "" && resp.Name != a.cfg.Identity.Name {
		a.cfg.Identity.Name = resp.Name
		changed = true
	}
	if !changed {
		return nil
	}
	if a.configPath == "" {
		if resp.NodeToken != "" {
			return errors.New("relay issued a node token but no config path is set to persist it")
		}
		return nil
	}
	if err := config.SaveAgentConfigTo(a.configPath, a.cfg); err != nil {
		return fmt.Errorf("persist node credential: %w", err)
	}
	return nil
}

// Hello builds the AGENT_HELLO payload.
func (a *Agent) Hello() protocol.AgentHello {
	host, _ := os.Hostname()
	mode := a.cfg.Project.Mode
	if mode == "" {
		mode = "muster"
	}
	projectDir := false
	if a.cfg.Project.Dir != "" {
		if st, err := os.Stat(a.cfg.Project.Dir); err == nil && st.IsDir() {
			projectDir = true
		}
	}
	features := []string{protocol.FeatureCancel, protocol.FeatureCallerEnv, protocol.FeatureE2EV2}
	if a.cfg.CLIKeyPolicy != config.CLIKeyPolicyOff {
		features = append(features, protocol.FeatureCLIKeyPinning)
	}
	return protocol.AgentHello{
		AgentName:       a.client.Identity(),
		Version:         a.version,
		PublicKey:       a.keys.PublicKeyBase64(),
		Hostname:        host,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		Mode:            mode,
		ProjectDir:      projectDir,
		AllowedCommands: append([]string(nil), a.executor.opts.AllowedCommands...),
		AllowShell:      a.cfg.AllowShell,
		Features:        features,
	}
}

func (a *Agent) register() error {
	hello, err := json.Marshal(a.Hello())
	if err != nil {
		return err
	}
	f := protocol.NewFrame(protocol.MsgAgentHello, tunnel.NewRequestID(), a.client.Identity(), protocol.RelayID, 0, hello)
	if err := a.client.SendFrame(f); err != nil {
		return fmt.Errorf("send AGENT_HELLO: %w", err)
	}
	a.client.SetReadTimeout(15 * time.Second)
	ack, err := a.client.ReadFrame()
	a.client.SetReadTimeout(0)
	if err != nil {
		return fmt.Errorf("read RELAY_ACK: %w", err)
	}
	if ack.MsgType != protocol.MsgRelayAck {
		return fmt.Errorf("expected RELAY_ACK, got %s", protocol.MsgTypeName(ack.MsgType))
	}
	return nil
}

func (a *Agent) session(ctx context.Context) error {
	a.mu.Lock()
	a.sessions = make(map[string]protocol.SessionInfo)
	a.mu.Unlock()
	a.pending.clear() // CLI connection names do not survive a reconnect
	if err := a.register(); err != nil {
		return err
	}
	a.logf("agent %s registered with relay %s", a.client.Identity(), a.client.URLs().WS)
	a.writeState(true)
	defer a.writeState(false)

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go a.client.Heartbeat(sctx, HeartbeatInterval)
	go func() {
		<-sctx.Done()
		if ctx.Err() != nil {
			a.client.Close() // shutdown: unblock ReadFrame (no reconnect follows)
		}
	}()
	return a.messageLoop(sctx, ctx)
}

// messageLoop reads frames until the connection fails. Commands run under
// runCtx (the agent's lifetime), not the connection's: a relay blip must not
// kill a deploy halfway through.
func (a *Agent) messageLoop(ctx, runCtx context.Context) error {
	for {
		a.client.SetReadTimeout(ReadTimeout)
		frame, err := a.client.ReadFrame()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		src := protocol.ParseID(frame.SourceID)

		switch frame.MsgType {
		case protocol.MsgHeartbeat:
			ack := protocol.NewFrame(protocol.MsgHeartbeatAck, frame.RequestID, a.client.Identity(), src, 0, nil)
			if err := a.client.SendFrame(ack); err != nil {
				return err
			}

		case protocol.MsgHeartbeatAck:
			a.writeState(true) // keepalive response; refresh the state file

		case protocol.MsgRelayAck:
			// keepalive response

		case protocol.MsgCommand:
			a.startCommand(runCtx, src, frame)

		case protocol.MsgCommandCancel:
			if a.cancelCommand(runKey{src, frame.RequestID}, frame) {
				a.logf("command from %s cancelled by the CLI", src)
			}

		case protocol.MsgSessionInfo:
			if src != protocol.RelayID {
				continue // only the relay may describe sessions
			}
			var si protocol.SessionInfo
			if err := json.Unmarshal(frame.Payload, &si); err != nil || si.CLI == "" {
				a.logf("malformed SESSION_INFO ignored")
				continue
			}
			si.TokenName = cleanLabel(si.TokenName)
			a.mu.Lock()
			a.sessions[si.CLI] = si
			a.mu.Unlock()

		case protocol.MsgSessionClosed:
			if src != protocol.RelayID {
				continue
			}
			var sc protocol.SessionClosed
			if err := json.Unmarshal(frame.Payload, &sc); err != nil || sc.CLI == "" {
				continue
			}
			a.pending.dropCLI(sc.CLI)
			if n := a.closeSession(sc.CLI); n > 0 {
				a.logf("CLI %s disconnected: cancelled %d running command(s)", sc.CLI, n)
			}

		case protocol.MsgKeyExchange:
			a.handleKeyExchange(frame)

		case protocol.MsgError:
			var ep protocol.ErrorPayload
			_ = json.Unmarshal(frame.Payload, &ep)
			a.logf("relay error: %s %s", ep.Code, ep.Message)

		default:
			a.logf("unhandled message type: %s", protocol.MsgTypeName(frame.MsgType))
		}
	}
}

// responder sends replies to one CLI: sealed in the command's E2E v2
// session, sealed with NaCl box (v1) when the request was, else plaintext.
type responder struct {
	a     *Agent
	reqID [16]byte
	dest  string
	peer  *[32]byte    // v1: CLI public key; nil → plaintext replies
	sess  *e2e.Session // v2 session; takes precedence over peer

	mu sync.Mutex // orders v2 records with the frames that carry them
}

func (r *responder) send(msgType uint8, flags uint8, v any) {
	var payload []byte
	if v != nil {
		raw, err := json.Marshal(v)
		if err != nil {
			return
		}
		payload = raw
	}
	f := protocol.NewFrame(msgType, r.reqID, r.a.client.Identity(), r.dest, flags, nil)
	switch {
	case r.sess != nil:
		r.mu.Lock()
		defer r.mu.Unlock()
		if err := r.sess.Seal(f, payload); err != nil {
			r.a.logf("encrypt reply: %v", err)
			return
		}
	case r.peer != nil && payload != nil:
		sealed, err := crypto.Seal(payload, r.peer, r.a.keys)
		if err != nil {
			r.a.logf("encrypt reply: %v", err)
			return
		}
		f.Payload = sealed
		f.Flags |= protocol.FlagEncrypted
	default:
		f.Payload = payload
	}
	if err := r.a.client.SendFrame(f); err != nil {
		r.a.logf("send %s to %s: %v", protocol.MsgTypeName(msgType), r.dest, err)
	}
}

func (r *responder) fail(code, msg string) {
	r.send(protocol.MsgCommandError, 0, protocol.ErrorPayload{Code: code, Message: msg})
}

// startCommand decrypts a COMMAND and registers it under (CLI, request ID)
// before handing it to a goroutine, so a COMMAND_CANCEL that follows
// immediately finds it (and, for v2, can be checked against its session).
func (a *Agent) startCommand(runCtx context.Context, src string, frame *protocol.Frame) {
	r := &responder{a: a, reqID: frame.RequestID, dest: src}
	k := runKey{src, frame.RequestID}
	a.mu.Lock()
	_, dup := a.running[k]
	info, known := a.sessions[src]
	a.mu.Unlock()
	if dup {
		r.fail(protocol.ErrCommandRejected, "duplicate request ID")
		return
	}
	if !known {
		info = protocol.SessionInfo{CLI: src}
	}
	plaintext, e2eVersion, ok := a.openCommand(r, frame)
	if !ok {
		return
	}

	ctx, cancel := context.WithCancel(runCtx)
	rc := &runningCmd{cancel: cancel, sess: r.sess}
	a.mu.Lock()
	if _, dup := a.running[k]; dup {
		a.mu.Unlock()
		cancel()
		r.fail(protocol.ErrCommandRejected, "duplicate request ID")
		return
	}
	a.running[k] = rc
	a.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			a.mu.Lock()
			if a.running[k] == rc {
				delete(a.running, k)
			}
			a.mu.Unlock()
		}()
		a.handleCommand(ctx, r, plaintext, e2eVersion, info)
	}()
}

// openCommand authenticates and decrypts a COMMAND frame, setting up r to
// answer in kind. It returns the plaintext and the E2E version (0 for a
// plaintext command); on failure it has already answered the CLI.
func (a *Agent) openCommand(r *responder, frame *protocol.Frame) ([]byte, int, bool) {
	switch {
	case frame.Flags&protocol.FlagE2EV2 != 0:
		if !frame.IsEncrypted() {
			r.fail(protocol.ErrDecrypt, "malformed v2 command")
			return nil, 0, false
		}
		hsID, ctS, err := e2e.ParseCommand(frame.Payload)
		if err != nil {
			r.fail(protocol.ErrDecrypt, "malformed v2 command")
			return nil, 0, false
		}
		p := a.pending.take(r.dest, hsID)
		if p == nil {
			a.logf("v2 command from %s for an unknown or expired handshake rejected", r.dest)
			r.fail(protocol.ErrDecrypt, "unknown or expired e2e handshake (replayed command?)")
			return nil, 0, false
		}
		sess, err := p.Complete(a.kem, ctS)
		if err != nil {
			a.logf("v2 handshake with %s failed: %v", r.dest, err)
			r.fail(protocol.ErrDecrypt, "decryption failed")
			return nil, 0, false
		}
		pt, err := sess.Open(frame)
		if err != nil {
			a.logf("decrypt failed from %s: %v", r.dest, err)
			r.fail(protocol.ErrDecrypt, "decryption failed")
			return nil, 0, false
		}
		cliStatic := p.CLIStatic()
		r.sess, r.peer = sess, &cliStatic
		if !a.reqIDs.add(frame.RequestID) {
			r.fail(protocol.ErrCommandRejected, "replayed command")
			return nil, 0, false
		}
		return pt, e2e.Version, true

	case frame.IsEncrypted():
		senderPub, pt, err := crypto.Open(frame.Payload, a.keys)
		if err != nil {
			a.logf("decrypt failed from %s: %v", r.dest, err)
			r.fail(protocol.ErrDecrypt, "decryption failed")
			return nil, 0, false
		}
		nonce, _ := crypto.SealNonce(frame.Payload)
		if !a.replay.add(nonce) || !a.reqIDs.add(frame.RequestID) {
			a.logf("replayed command from %s rejected", r.dest)
			r.fail(protocol.ErrCommandRejected, "replayed command")
			return nil, 0, false
		}
		r.peer = &senderPub
		return pt, 1, true

	default:
		if !a.cfg.AllowPlaintext {
			r.fail(protocol.ErrDecrypt, "agent requires end-to-end encrypted commands")
			return nil, 0, false
		}
		return frame.Payload, 0, true
	}
}

// cancelCommand cancels one running command. It reports whether one was
// found and the COMMAND_CANCEL frame was acceptable for it: a v2 command
// only stops for a cancel sealed in its own session.
func (a *Agent) cancelCommand(k runKey, frame *protocol.Frame) bool {
	a.mu.Lock()
	rc, ok := a.running[k]
	a.mu.Unlock()
	if !ok {
		return false
	}
	if rc.sess != nil {
		if frame == nil {
			return false
		}
		if _, err := rc.sess.Open(frame); err != nil {
			a.logf("unauthenticated COMMAND_CANCEL from %s ignored: %v", k.cli, err)
			return false
		}
	}
	rc.cancel()
	return true
}

// closeSession forgets a CLI session and cancels all its running commands.
func (a *Agent) closeSession(cli string) int {
	a.mu.Lock()
	delete(a.sessions, cli)
	var victims []*runningCmd
	for k, rc := range a.running {
		if k.cli == cli {
			victims = append(victims, rc)
		}
	}
	a.mu.Unlock()
	for _, rc := range victims {
		rc.cancel()
	}
	return len(victims)
}

// RunningCount returns the number of in-flight commands.
func (a *Agent) RunningCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.running)
}

// CallerEnv returns the agent-controlled environment for a command from the
// CLI session described by info. Values come from the relay's SESSION_INFO,
// never from the command itself.
func CallerEnv(info protocol.SessionInfo) map[string]string {
	env := map[string]string{
		protocol.EnvViaAgent:     "1",
		protocol.EnvCloudCaller:  info.TokenName,
		protocol.EnvCallerID:     info.TokenID,
		protocol.EnvDeploySource: "cloud",
	}
	if info.TokenName != "" {
		env[protocol.EnvDeploySource] = "cloud:" + info.TokenName
	} else if info.TokenID != "" {
		env[protocol.EnvCloudCaller] = info.TokenID
		env[protocol.EnvDeploySource] = "cloud:" + info.TokenID
	}
	return env
}

// cleanLabel keeps a relay-supplied display name printable and short.
func cleanLabel(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func (a *Agent) handleCommand(ctx context.Context, r *responder, plaintext []byte, e2eVersion int, info protocol.SessionInfo) {
	req, err := ParseCommandRequest(plaintext)
	if err != nil {
		r.fail(protocol.ErrCommandRejected, "malformed command")
		return
	}
	if e2eVersion > 0 {
		skew := time.Since(time.Unix(req.Timestamp, 0))
		if skew > MaxClockSkew || skew < -MaxClockSkew {
			r.fail(protocol.ErrCommandRejected, "command timestamp outside allowed clock skew")
			return
		}
	}
	if e2eVersion == 1 {
		switch {
		case req.E2EV2:
			// The CLI speaks v2 and so do we, yet it sealed with v1: someone
			// in the middle stripped the v2 handshake.
			a.logf("command from %s rejected: v1 command from a v2 CLI (handshake downgraded in transit?)", r.dest)
			r.fail(protocol.ErrCommandRejected, "end-to-end encryption downgrade detected: this agent and the CLI both support v2 but the command was sealed with v1")
			return
		case a.cfg.RequireE2EV2:
			r.fail(protocol.ErrCommandRejected, "this agent requires end-to-end encryption v2: upgrade muster-tunnel")
			return
		}
	}

	if r.peer != nil {
		switch d, err := a.trust.CheckE2E(a.cfg.CLIKeyPolicy, info.TokenID, info.TokenName, *r.peer, req.PersistentKey, e2eVersion); {
		case err != nil:
			a.logf("command from %s rejected: %v", r.dest, err)
			r.fail(protocol.ErrCommandRejected, err.Error())
			return
		case d == TrustPinned:
			a.logf("pinned CLI key %s for token %s (%s)", crypto.Fingerprint(*r.peer), info.TokenID, info.TokenName)
		}
	} else if a.cfg.CLIKeyPolicy == config.CLIKeyPolicyStrict {
		r.fail(protocol.ErrCommandRejected, "plaintext commands are not allowed with cli_key_policy strict")
		return
	}

	select {
	case a.sem <- struct{}{}:
		defer func() { <-a.sem }()
	default:
		r.fail(protocol.ErrAgentBusy, "agent is busy")
		return
	}

	outputCh, err := a.executor.Execute(ctx, req, CallerEnv(info))
	if errors.Is(err, context.Canceled) {
		r.send(protocol.MsgCommandResult, 0, protocol.CommandResult{ExitCode: protocol.ExitCancelled, Status: protocol.StatusCancelled})
		return
	}
	if err != nil {
		a.logf("command from %s rejected: %v", r.dest, err)
		r.fail(protocol.ErrCommandRejected, err.Error())
		return
	}
	caller := info.TokenName
	if caller == "" {
		caller = "unknown caller"
	}
	a.logf("running %s command for %s (%s)", req.Action, r.dest, caller)
	r.send(protocol.MsgCommandAck, 0, nil)

	for line := range outputCh {
		if line.Done {
			res := protocol.CommandResult{ExitCode: line.ExitCode, Status: protocol.StatusDone}
			if line.Cancelled {
				res.Status = protocol.StatusCancelled
				a.logf("command for %s stopped (process group terminated), exit %d", r.dest, line.ExitCode)
			}
			r.send(protocol.MsgCommandResult, 0, res)
			continue
		}
		r.send(protocol.MsgStreamData, protocol.FlagStreamContinued, protocol.StreamLine{Line: line.Text, Stream: line.Stream})
	}
}

// handleKeyExchange answers KEY_EXCHANGE with the agent's static keys and,
// when the CLI started an E2E v2 handshake, message 2 of it. The handshake
// waits in a.pending for its COMMAND.
func (a *Agent) handleKeyExchange(frame *protocol.Frame) {
	src := protocol.ParseID(frame.SourceID)
	ack := protocol.KeyExchange{PublicKey: a.keys.PublicKeyBase64(), E2E: e2e.Advertisement(a.kem)}
	var req protocol.KeyExchange
	if err := json.Unmarshal(frame.Payload, &req); err == nil && req.E2E.Supports(e2e.Version) {
		cliStatic, err := crypto.DecodePublicKey(req.PublicKey)
		if err == nil {
			var reply *protocol.E2EKeyExchange
			var p *e2e.Pending
			reply, p, err = e2e.Respond(a.keys, a.kem, src, a.client.Identity(), frame.RequestID, cliStatic, req.E2E)
			if err == nil {
				ack.E2E = reply
				a.pending.put(src, frame.RequestID, p)
			}
		}
		if err != nil {
			// The ACK still advertises v2 (without a handshake), so the CLI
			// fails instead of falling back to v1.
			a.logf("e2e v2 handshake from %s failed: %v", src, err)
		}
	}
	payload, _ := json.Marshal(ack)
	f := protocol.NewFrame(protocol.MsgKeyExchangeAck, frame.RequestID, a.client.Identity(), src, 0, payload)
	if err := a.client.SendFrame(f); err != nil {
		a.logf("send KEY_EXCHANGE_ACK: %v", err)
	}
}

// replayCache remembers recently seen values (nonces, request IDs).
type replayCache[K comparable] struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[K]time.Time
}

func newReplayCache[K comparable](ttl time.Duration) *replayCache[K] {
	return &replayCache[K]{ttl: ttl, seen: make(map[K]time.Time)}
}

// add records k and reports whether it was new.
func (c *replayCache[K]) add(k K) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.seen) > 1024 {
		for x, t := range c.seen {
			if now.Sub(t) > c.ttl {
				delete(c.seen, x)
			}
		}
	}
	if t, ok := c.seen[k]; ok && now.Sub(t) <= c.ttl {
		return false
	}
	c.seen[k] = now
	return true
}

type pendingKey struct {
	cli  string
	hsID [e2e.HandshakeIDSize]byte
}

type pendingEntry struct {
	p  *e2e.Pending
	at time.Time
}

// pendingStore holds E2E v2 handshakes between message 2 and the COMMAND.
// Each is taken (and so usable) once; expired and evicted ones are erased.
type pendingStore struct {
	mu  sync.Mutex
	ttl time.Duration
	max int
	m   map[pendingKey]pendingEntry
}

func newPendingStore(ttl time.Duration, max int) *pendingStore {
	return &pendingStore{ttl: ttl, max: max, m: make(map[pendingKey]pendingEntry)}
}

func (s *pendingStore) put(cli string, id [e2e.HandshakeIDSize]byte, p *e2e.Pending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	k := pendingKey{cli, id}
	if old, ok := s.m[k]; ok {
		old.p.Discard()
	}
	if len(s.m) >= s.max {
		var oldestK pendingKey
		var oldest time.Time
		for x, e := range s.m {
			if now.Sub(e.at) > s.ttl {
				e.p.Discard()
				delete(s.m, x)
				continue
			}
			if oldest.IsZero() || e.at.Before(oldest) {
				oldestK, oldest = x, e.at
			}
		}
		if len(s.m) >= s.max {
			s.m[oldestK].p.Discard()
			delete(s.m, oldestK)
		}
	}
	s.m[k] = pendingEntry{p: p, at: now}
}

// take removes and returns the pending handshake, or nil if there is none
// (never started, already used, or expired).
func (s *pendingStore) take(cli string, id [e2e.HandshakeIDSize]byte) *e2e.Pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := pendingKey{cli, id}
	e, ok := s.m[k]
	if !ok {
		return nil
	}
	delete(s.m, k)
	if time.Since(e.at) > s.ttl {
		e.p.Discard()
		return nil
	}
	return e.p
}

func (s *pendingStore) dropCLI(cli string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		if k.cli == cli {
			e.p.Discard()
			delete(s.m, k)
		}
	}
}

func (s *pendingStore) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		e.p.Discard()
		delete(s.m, k)
	}
}

func (s *pendingStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// IsJoinToken reports whether tok is a one-time join token.
func IsJoinToken(tok string) bool { return strings.HasPrefix(tok, "mst_agent_") }
