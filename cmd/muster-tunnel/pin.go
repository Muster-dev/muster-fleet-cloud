package main

import (
	"encoding/base64"
	"fmt"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/config"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/crypto"
	"github.com/Muster-dev/muster-fleet-cloud/pkg/e2e"
)

// pinAgent applies trust-on-first-use pinning to an agent's static keys
// (X25519, plus ML-KEM-768 for E2E v2 agents) under the KnownAgents keys
// xKey and kemKey. It updates known and reports whether it changed, with
// notices for the user.
//
//   - First contact pins whatever the agent presents.
//   - A changed X25519 or ML-KEM key is refused unless acceptNew.
//   - An agent pinned with an ML-KEM key that now answers without v2 is
//     refused as a downgrade unless acceptNew.
//   - A v1-pinned agent that starts offering v2 gets its ML-KEM key pinned.
//   - requireV2 refuses agents that do not support v2.
func pinAgent(known config.KnownAgents, xKey, kemKey, agent string, st e2e.AgentStatic, acceptNew, requireV2 bool) (changed bool, notes []string, err error) {
	x := base64.StdEncoding.EncodeToString(st.X25519[:])
	kem := ""
	if st.KEM != nil {
		kem = base64.StdEncoding.EncodeToString(st.KEM)
	}
	pinnedX, haveX := known[xKey]
	pinnedK, haveK := known[kemKey]
	set := func() {
		known[xKey] = x
		if kem != "" {
			known[kemKey] = kem
		} else {
			delete(known, kemKey)
		}
		changed = true
	}

	if requireV2 && kem == "" {
		return false, nil, fmt.Errorf("agent %s does not support end-to-end encryption v2 and v2 is required (--require-e2e-v2 / MUSTER_CLOUD_REQUIRE_E2E_V2); upgrade muster-agent on that machine", agent)
	}

	switch {
	case !haveX:
		set()
		notes = append(notes, fmt.Sprintf("pinning key for agent %s (%s)", agent, describe(st)))
	case pinnedX != x:
		if !acceptNew {
			old, _ := crypto.DecodePublicKey(pinnedX)
			return false, nil, fmt.Errorf("agent %s public key CHANGED (pinned %s, now %s). If the agent was re-installed, re-run with --accept-new-key; otherwise the relay may be tampering with traffic", agent, crypto.Fingerprint(old), crypto.Fingerprint(st.X25519))
		}
		set()
		notes = append(notes, fmt.Sprintf("replacing pinned key for agent %s (%s)", agent, describe(st)))
	case haveK && kem == "":
		if !acceptNew {
			return false, nil, fmt.Errorf("agent %s supported end-to-end encryption v2 before but now answers with v1 only: refusing a possible downgrade by the relay. If muster-agent on that machine was really downgraded, re-run with --accept-new-key", agent)
		}
		set()
		notes = append(notes, fmt.Sprintf("agent %s no longer supports end-to-end encryption v2; pinned as v1", agent))
	case haveK && pinnedK != kem:
		if !acceptNew {
			old, _ := base64.StdEncoding.DecodeString(pinnedK)
			return false, nil, fmt.Errorf("agent %s post-quantum (ML-KEM) key CHANGED (pinned %s, now %s). If the agent was re-installed, re-run with --accept-new-key; otherwise the relay may be tampering with traffic", agent, crypto.KEMFingerprint(old), crypto.KEMFingerprint(st.KEM))
		}
		set()
		notes = append(notes, fmt.Sprintf("replacing pinned key for agent %s (%s)", agent, describe(st)))
	case !haveK && kem != "":
		set()
		notes = append(notes, fmt.Sprintf("agent %s now supports end-to-end encryption v2; pinned its post-quantum key %s", agent, crypto.KEMFingerprint(st.KEM)))
	}
	if kem == "" {
		notes = append(notes, fmt.Sprintf("warning: agent %s only supports legacy end-to-end encryption v1 (no forward secrecy); upgrade muster-agent on that machine", agent))
	}
	return changed, notes, nil
}

func describe(st e2e.AgentStatic) string {
	if st.KEM == nil {
		return crypto.Fingerprint(st.X25519)
	}
	return crypto.Fingerprint(st.X25519) + ", post-quantum " + crypto.KEMFingerprint(st.KEM)
}
