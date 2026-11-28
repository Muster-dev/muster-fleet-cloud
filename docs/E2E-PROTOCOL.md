# End-to-end encryption v2

Specification of the end-to-end encryption between `muster-tunnel` (the CLI)
and `muster-agent`, as implemented in [`pkg/e2e`](../pkg/e2e). It replaces
the v1 scheme (NaCl box between long-lived keys, see
[protocol.md](protocol.md#end-to-end-encryption)) for peers that both
support it. It ships in muster-fleet-cloud v0.5.0.

v2 fixes three problems with v1:

1. **No forward secrecy.** v1 sealed every command and reply with the
   long-lived identity keys. If either key leaked later, all recorded
   traffic could be decrypted.
2. **No post-quantum protection.** Recorded v1 traffic falls to a future
   quantum computer ("harvest now, decrypt later").
3. **Header fields and stream integrity were not authenticated.** A relay
   could change the request ID, message type or flags of a reply. It could
   also replay, drop or reorder agent replies, or replay a command across
   an agent restart.

The relay, the frame format and the message types are unchanged. v2 rides
in `KEY_EXCHANGE`, `KEY_EXCHANGE_ACK` and `COMMAND`, plus a new flag bit
that the relay forwards untouched.

---

## Construction

### Keys

| Key | Owner | Lifetime | Where |
|---|---|---|---|
| `s_a` X25519 | agent | long-lived | `keys/identity.key` (0600) |
| `EK_a`/`DK_a` ML-KEM-768 | agent | long-lived | `keys/identity.mlkem` (64-byte seed, 0600), created on first start |
| `s_c` X25519 | CLI | long-lived (or per session for legacy callers) | `~/.muster/cloud_keys/identity.key` (0600) |
| `e_c` X25519, `ek_c`/`dk_c` ML-KEM-768 | CLI | one handshake | memory only |
| `e_a` X25519 | agent | one handshake | memory only, erased once message 2 is built |

The agent's X25519 key and its ML-KEM key form **one identity** and are
pinned together. A change to either one counts as a key change.

### Messages

```
CLI (s_c)                         relay                         agent (s_a, DK_a)
 |                                                                       |
 | 1. KEY_EXCHANGE  rid=H                                                |
 |    {public_key: s_c,                                                  |
 |     e2e: {versions:[2], eph: e_c, kem_key: ek_c}}  ----------------> |
 |                                                                       |  K_e, ct_e = Encaps(ek_c)
 |                                                                       |  PRK1 = Extract(T2, ee|es|se|ss|K_e)
 |                                                                       |  keep (H, cli) -> PRK1, T2   [2 min, single use]
 | 2. KEY_EXCHANGE_ACK rid=H                                             |
 |    {public_key: s_a,                                                  |
 | <-- e2e: {versions:[2], eph: e_a, kem_key: EK_a, kem_ct: ct_e}} ---- |
 |                                                                       |
 | check s_a + EK_a against pins                                         |
 | K_s, ct_s = Encaps(EK_a)                                              |
 | keys = Expand(Extract(T3, PRK1|K_s))                                  |
 |                                                                       |
 | 3. COMMAND flags=ENC|E2EV2                                            |
 |    H | seq=0 | ct_s | AEAD_c2a(CommandRequest)  ------------------->  |  take (H, cli); K_s = Decaps(ct_s)
 |                                                                       |
 | <-- COMMAND_ACK / STREAM_DATA / COMMAND_RESULT (records seq 0,1,2..) |
 | --> COMMAND_CANCEL (record seq 1, if cancelled)                      |
```

`H` is the 16-byte RequestID of the `KEY_EXCHANGE` frame, used as the
handshake ID. Each command gets its own handshake. `muster-tunnel` already
ran a key exchange before every command, so v2 adds no round trips.

### Key schedule

`DH(x, Y)` is X25519, and it refuses low-order points (an all-zero result).
`||` is concatenation. `lp(x)` is `uint32_be(len(x)) || x`.

```
ee = DH(e_c, e_a)    es = DH(e_c, s_a)    se = DH(s_c, e_a)    ss = DH(s_c, s_a)
K_e, ct_e = ML-KEM-768.Encaps(ek_c)        # by the agent, message 2
K_s, ct_s = ML-KEM-768.Encaps(EK_a)        # by the CLI, message 3

T2 = SHA-256( lp(ProtocolName) || lp(cli_name) || lp(agent_name) || lp(H)
            || lp(s_c) || lp(e_c) || lp(ek_c)
            || lp(s_a) || lp(EK_a) || lp(e_a) || lp(ct_e) )
PRK1 = HKDF-Extract(salt = T2, ikm = ee || es || se || ss || K_e)

T3   = SHA-256( T2 || ct_s )
PRK  = HKDF-Extract(salt = T3, ikm = PRK1 || K_s)
k_c2a = HKDF-Expand(PRK, "muster e2e v2 cli->agent", 32)
k_a2c = HKDF-Expand(PRK, "muster e2e v2 agent->cli", 32)

ProtocolName = "muster-e2e-v2/X25519+MLKEM768/HKDF-SHA256/ChaCha20Poly1305"
```

`cli_name` is the relay-assigned CLI connection name. That is the SourceID
the relay stamps on the CLI's frames, which the CLI learns in AUTH_RESPONSE.
`agent_name` is the agent's bare name. Both ends bind the names they actually
see, so a relay that routes a handshake to the wrong peer or connection
produces mismatched keys.

The design follows patterns already in use rather than a new one:

- **Authentication** is the Noise `KK` / triple-DH pattern. Both static
  keys are known (pinned), and `es`, `se` and `ss` authenticate both ends
  implicitly. The session key also depends on `ee`, so the static keys
  alone never recover it.
- **The hybrid combiner** follows X-Wing and the TLS 1.3 hybrid design.
  The classical and ML-KEM secrets are concatenated into one HKDF
  extraction, with every public key and ciphertext in the salt
  (transcript hash). The keys stay secret if *either* X25519 or ML-KEM-768
  holds.
- **Static ML-KEM to the server** follows the PQ-KEMTLS idea. Encapsulating
  to the pinned `EK_a` gives the CLI implicit, post-quantum authentication
  of the agent. Only the holder of `DK_a` can derive `k_c2a`/`k_a2c`.

Key confirmation is implicit. The agent proves its keys by producing
records the CLI can open. The CLI proves its keys when its COMMAND opens
under `k_c2a`. That needs `s_c` (through `se` and `ss`) as well as `e_c`
and `dk_c`.

We chose not to pull in `github.com/flynn/noise`. It has no ML-KEM
support, so we would still have needed a custom hybrid step. A Noise
handshake also wants its own message framing and three distinct messages,
which our existing frames already provide. The construction above uses
only Go 1.24 stdlib (`crypto/mlkem`, `crypto/hkdf`, `crypto/sha256`) and
`golang.org/x/crypto` (`curve25519`, `chacha20poly1305`), which were
already dependencies.

### Record layer

A frame is a v2 record when its Flags have `FlagEncrypted (0x01) |
FlagE2EV2 (0x10)`. Payload:

```
[0:16]    H   handshake ID
[16:24]   seq uint64 big endian (per direction, starts at 0)
[24:1112] ct_s  (COMMAND only, ML-KEM-768 ciphertext)
[...]     ChaCha20-Poly1305 ciphertext + 16-byte tag
```

- Key: `k_c2a` for CLI → agent, `k_a2c` for agent → CLI.
- Nonce: `0x00000000 || uint64_be(seq)`. Each direction has its own key
  and a strictly increasing counter, so nonces can't repeat. Nothing random
  goes into a nonce.
- Associated data: `"muster-e2e-v2 record" || Version || MsgType || Flags ||
  RequestID || SourceID(32) || DestID(32) || <cleartext prefix (H, seq,
  ct_s)>`. Every header field the relay can see is authenticated, except
  PayloadLength, which is implied by the AEAD. Senders write their own
  relay name as SourceID. The relay re-stamps SourceID with the same value.
- The receiver accepts only `seq == expected`. A dropped, duplicated,
  reordered or cross-command record fails.
- CLI → agent records are the COMMAND (seq 0) and, if the user cancels,
  COMMAND_CANCEL (seq 1). Agent → CLI records are COMMAND_ACK (empty
  plaintext), each STREAM_DATA and the final COMMAND_RESULT or
  COMMAND_ERROR, in order.
- When the agent cannot decrypt a COMMAND (unknown handshake, bad record),
  it answers with a plaintext COMMAND_ERROR, because no session exists. The
  CLI treats a plaintext error as a failure only. It can never turn into a
  success.

### Replay protection (agent)

| Layer | v1 | v2 |
|---|---|---|
| Single-use handshake: a COMMAND completes its pending handshake once; pending entries expire after 2 min (max 256, oldest evicted), are keyed by CLI connection, and are dropped on SESSION_CLOSED / reconnect | – | ✓ |
| Request-ID cache (10 min) for authenticated commands | ✓ (new) | ✓ |
| Box-nonce cache (10 min) | ✓ | – |
| `ts` within ±5 min of the agent clock | ✓ | ✓ |
| Survives agent restart | ✗ (caches are in memory: a v1 command can be replayed within 5 min of a restart) | ✓ (pending handshakes do not survive a restart, so an old COMMAND has nothing to complete) |
| Replies (CLI side) | ✗ | ✓ (sequence numbers) |

### Negotiation, downgrade protection and compatibility

- **CLI → agent.** The CLI always offers v2 in `KEY_EXCHANGE.e2e`. A v1
  agent ignores the field and answers `{public_key}`. A v2 agent always puts
  `e2e` in its ACK. If the CLI did not offer v2, that `e2e` is just an
  advertisement (`versions` + `kem_key`).
- **CLI decision.**
  - ACK with a complete v2 part: use v2.
  - ACK that advertises v2 but is incomplete: error. The CLI never falls back
    in that case.
  - ACK without `e2e`: fall back to v1 and set the sealed marker
    `"e2e_v2": true` inside the v1 box.
- **In-band downgrade detection.** A v2 agent refuses a v1 command whose
  sealed payload carries `e2e_v2: true`. The relay can strip `e2e` from
  message 1 or message 2, but it cannot remove the marker from inside the
  box. So two v2 peers cannot be pushed to v1, even on first contact
  (tested in `TestE2EDowngradeByRelayDetected`).
- **Pin-based downgrade detection** (defense in depth):
  - CLI: `cloud_known_agents.json` holds `<relay>|<org>|<agent>|mlkem768` →
    `EK_a` once the agent has been seen with v2. From then on, an ACK
    without v2 or with a different `EK_a` is refused unless
    `--accept-new-key` is given.
  - Agent: `trusted_clis.json` records `"e2e_version": 2` for a token pin
    after its first v2 command. Later v1 commands under that token are
    refused (`muster-agent trust reset <token>` clears it).
- **Strict modes.**
  - Agent: `"require_e2e_v2": true` in config.json refuses all v1 commands.
  - CLI: `--require-e2e-v2` or `MUSTER_CLOUD_REQUIRE_E2E_V2=1` refuses
    agents without v2.
- **Plaintext commands** (`allow_plaintext`, off by default) are a separate,
  weaker legacy path, unchanged. Keep it off: a relay can inject plaintext
  commands to agents that allow them.

| CLI ↓ / agent → | agent ≤ v0.4.x (v1) | agent v0.5.0 (v2) | agent v0.5.0, `require_e2e_v2` |
|---|---|---|---|
| tunnel ≤ v0.4.x (v1) | v1 | v1 (accepted, unless that token already used v2) | refused: "upgrade muster-tunnel" |
| tunnel v0.5.0 (v2) | v1 + warning "agent only supports v1" (marker ignored) | **v2** | **v2** |
| tunnel v0.5.0 `--require-e2e-v2` | refused: "upgrade muster-agent" | **v2** | **v2** |
| tunnel v0.5.0, agent pinned as v2, agent later downgraded | refused (downgrade) unless `--accept-new-key` | – | – |

Library callers of `tunnel.Session.Exec`/`AgentKey` (deprecated) still get
plain v1 with no marker. `Handshake` + `ExecHandshake` is the v2 API.

**Deprecation path for v1:**

1. **v0.5.0:** v2 by default, and v1 accepted from peers that never used v2.
   The CLI warns on every v1 agent.
2. **Next minor release:** `muster-agent join`/`pair` write
   `require_e2e_v2: true` for new installs.
3. **Later release:** remove v1 sealing, `Exec`/`AgentKey`, and the
   `allow_plaintext` path.

---

## Threat model

**Assets:** command contents (including env vars and pushed hook scripts),
command output, the integrity of what runs, and the exit code.

**Adversaries:**

- **R:** the relay operator, or anyone who controls the relay or the TLS
  path to it. R sees every frame and can drop, delay, reorder, replay,
  modify and inject frames. R also controls the agent list, `features`,
  SESSION_INFO (token identity) and SESSION_CLOSED.
- **Q:** a passive adversary who records traffic today and gets a
  cryptographically relevant quantum computer later.
- **K:** an adversary who later steals long-lived keys (an agent's `keys/`,
  or a CLI's `cloud_keys/`).

### What the relay can and cannot do

| R can | R cannot |
|---|---|
| See frame headers: source and destination names, message type, flags, request ID, payload sizes and timing (so: who talks to which agent, when, roughly how much output) | Read commands, env, hook scripts or output |
| Refuse service: drop frames, disconnect, send SESSION_CLOSED (which stops running commands), inject a plaintext COMMAND_ERROR to fail a command | Make a command report success, or forge, alter, reorder, truncate or replay output, the exit code or a v2 COMMAND_CANCEL |
| Read plaintext commands sent to agents with `allow_plaintext: true` | Push two v2 peers down to v1 |
| Lie in SESSION_INFO about which token a CLI used (this affects which pin is checked and the caller env) | Run a command as a CLI without that CLI's private key once its token is pinned (`tofu`/`strict`) |
| Impersonate an agent or CLI **on first contact** (TOFU) by substituting its own static keys | Swap keys after first contact without the user seeing a "key CHANGED" error |

### What TOFU protects and what it doesn't

- After first contact, a pinned agent identity (`s_a`, `EK_a`) means only
  that agent can decrypt commands or produce replies. A pinned CLI key
  (per token, on the agent) means only that CLI can issue commands under
  that token.
- TOFU does **not** protect the first contact. A relay that is already
  malicious when a CLI first talks to an agent can present its own keys and
  MITM that session and every later one, until the key is checked out of
  band. Compare `muster-agent status` ("Key", "PQ key") with
  `cloud_known_agents.json`, or use `cli_key_policy: strict` with
  `muster-agent trust add` on the agent side.
- The ML-KEM key of an agent that was first pinned under v1 is pinned when
  it first appears (upgrade TOFU). Classically this can't be abused,
  because the X25519 key is already pinned and `es`/`ss` require `s_a`. A
  substituted `EK_a` also makes every command fail, since the real agent
  decapsulates something else. Only post-quantum *authentication* depends
  on that first v2 contact being honest.
- The agent's `features` list and the relay's agent list are never used for
  security decisions.

### What key compromise exposes

| Event | v1 | v2 |
|---|---|---|
| Agent `keys/` stolen later (K) | All recorded traffic to and from that agent, past and future | Nothing recorded before. Future: K can impersonate the agent (with relay access) until it is re-keyed and CLIs re-pin |
| CLI `cloud_keys/` stolen later (K) | All recorded traffic of that CLI | Nothing recorded before. Future: K can issue commands as that CLI where its token is valid |
| Both static keys stolen later | Everything | Nothing recorded before (`ee` and `K_e` come from erased ephemeral secrets) |
| Quantum computer later, passive recording (Q) | Everything (X25519 only) | Nothing: `K_e` (ephemeral ML-KEM) and `K_s` keep the keys secret |
| Quantum computer + active relay | Full MITM | The CLI → agent direction stays authenticated by `EK_a` (ML-KEM). The CLI's identity is X25519 only, so a quantum relay can impersonate a CLI to an agent. That needs an active attack in real time, not harvesting |
| Device of a CLI or agent compromised while running | Everything it can see | Same. v2 does not protect endpoints |

**Implementation notes.** Ephemeral X25519 scalars, DH outputs, ML-KEM
shared secrets, HKDF inputs and outputs, and the pending `PRK1` are zeroed
(`clear`) once used. Go cannot zero the internal state of
`crypto/mlkem.DecapsulationKey768` or of `cipher.AEAD` values; they are
dropped and left to the garbage collector. Key files are written 0600 in
0700 directories.

---

## Test coverage

- `pkg/e2e/e2e_test.go`: both sides derive the same keys; tampered transcript
  (each message 1 and 2 field); wrong identity (agent X25519 or ML-KEM, CLI
  key, CLI or agent name); CLI impersonation without its private key;
  replayed, reordered, dropped and cross-handshake records; every swapped
  header field; low-order points; single-use handshakes; `FuzzOpen`.
- `pkg/protocol`: `FuzzDecode`.
- `internal/agent/e2ev2_test.go`: agent v2 commands, replayed COMMAND,
  downgrade marker, v2-pinned token refusing v1, `require_e2e_v2`,
  cross-connection handshake, unsealed vs sealed cancel, pending store.
- `internal/agent/relay_e2e_test.go`: real agent and real tunnel sessions
  through a relay that routes like production. Covers v2, v1 CLI against v2
  agent, a relay stripping the handshake, and a relay tampering with,
  replaying, dropping or retyping replies.
- `pkg/tunnel/session_test.go`: v2 CLI against a v1 agent (fallback plus
  marker), and an incomplete v2 answer being an error.
- `cmd/muster-tunnel/pin_test.go`: v1 → v2 pin upgrade, downgrade refusal,
  ML-KEM key change, `--accept-new-key`, `--require-e2e-v2`.
