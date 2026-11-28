package main

import (
	"crypto/mlkem"
	"strings"
	"testing"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/config"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/e2e"
)

func agentStatic(t *testing.T, v2 bool) e2e.AgentStatic {
	t.Helper()
	kp, _ := crypto.GenerateKeyPair()
	st := e2e.AgentStatic{X25519: kp.PublicKey}
	if v2 {
		dk, _ := mlkem.GenerateKey768()
		st.KEM = dk.EncapsulationKey().Bytes()
	}
	return st
}

func TestPinAgent(t *testing.T) {
	const x, k = "relay|org|prod-1", "relay|org|prod-1|mlkem768"
	pin := func(known config.KnownAgents, st e2e.AgentStatic, accept, require bool) (bool, []string, error) {
		return pinAgent(known, x, k, "prod-1", st, accept, require)
	}

	t.Run("v1 agent upgrades to v2, then downgrade is refused", func(t *testing.T) {
		known := config.KnownAgents{}
		v1 := agentStatic(t, false)
		changed, notes, err := pin(known, v1, false, false)
		if err != nil || !changed || known[k] != "" {
			t.Fatalf("first pin: %v %v %v", changed, err, known)
		}
		if !strings.Contains(strings.Join(notes, "\n"), "legacy end-to-end encryption v1") {
			t.Fatalf("no v1 warning: %q", notes)
		}
		if changed, _, err := pin(known, v1, false, false); err != nil || changed {
			t.Fatalf("same v1 key: %v %v", changed, err)
		}
		// Same X25519 key, now with ML-KEM: upgrade pins the KEM key.
		v2 := v1
		v2.KEM = agentStatic(t, true).KEM
		if changed, _, err := pin(known, v2, false, false); err != nil || !changed || known[k] == "" {
			t.Fatalf("upgrade: %v %v", changed, err)
		}
		if changed, notes, err := pin(known, v2, false, false); err != nil || changed || len(notes) != 0 {
			t.Fatalf("same v2 keys: %v %v %q", changed, err, notes)
		}
		// The relay strips v2 again: refused.
		if _, _, err := pin(known, v1, false, false); err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("downgrade allowed: %v", err)
		}
		// Different ML-KEM key with the same X25519 key: refused.
		other := v1
		other.KEM = agentStatic(t, true).KEM
		if _, _, err := pin(known, other, false, false); err == nil || !strings.Contains(err.Error(), "CHANGED") {
			t.Fatalf("KEM key change allowed: %v", err)
		}
		// --accept-new-key accepts both kinds of change.
		if _, _, err := pin(known, other, true, false); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pin(known, v1, true, false); err != nil || known[k] != "" {
			t.Fatalf("accepted downgrade: %v %v", err, known)
		}
	})

	t.Run("X25519 change refused", func(t *testing.T) {
		known := config.KnownAgents{}
		if _, _, err := pin(known, agentStatic(t, true), false, false); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pin(known, agentStatic(t, true), false, false); err == nil {
			t.Fatal("key change allowed")
		}
	})

	t.Run("require v2", func(t *testing.T) {
		known := config.KnownAgents{}
		if _, _, err := pin(known, agentStatic(t, false), false, true); err == nil {
			t.Fatal("v1 agent allowed with require")
		}
		if len(known) != 0 {
			t.Fatal("pinned a refused agent")
		}
		if _, _, err := pin(known, agentStatic(t, true), false, true); err != nil {
			t.Fatal(err)
		}
	})
}
