package config

import (
	"encoding/json"
	"strings"
)

// Allowlist sources (Allowlist.Source).
const (
	// AllowlistSourceDefaults: the versioned defaults of this agent build,
	// plus extra_commands, minus denied_commands. New defaults in later
	// agent versions are picked up automatically.
	AllowlistSourceDefaults = "defaults"
	// AllowlistSourceLegacy: an explicit allowed_commands list replaces the
	// defaults. Commands added in later agent versions are not allowed
	// until the list is edited or migrated (config migrate-allowlist).
	AllowlistSourceLegacy = "allowed_commands"
)

// Allowlist is the exec allowlist a config resolves to.
type Allowlist struct {
	// Commands is the effective list the executor matches against.
	Commands []string `json:"commands"`
	// Source is AllowlistSourceDefaults or AllowlistSourceLegacy.
	Source string `json:"source"`
	// Extra and Denied echo extra_commands / denied_commands (normalized).
	Extra  []string `json:"extra_commands,omitempty"`
	Denied []string `json:"denied_commands,omitempty"`
	// MissingDefaults lists the default entries a legacy allowed_commands
	// list does not allow (empty for AllowlistSourceDefaults).
	MissingDefaults []string `json:"missing_defaults,omitempty"`
}

// normalizeCommand collapses whitespace in an allowlist entry ("" if blank).
func normalizeCommand(c string) string {
	return strings.Join(strings.Fields(c), " ")
}

// normalizeCommands normalizes, drops blanks and removes duplicates,
// keeping the first occurrence's position.
func normalizeCommands(cmds []string) []string {
	out := make([]string, 0, len(cmds))
	seen := make(map[string]bool, len(cmds))
	for _, c := range cmds {
		c = normalizeCommand(c)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

// CommandCovers reports whether allowlist entry covers cmd: entry's words
// are a word-for-word prefix of cmd's ("muster hooks" covers "muster hooks
// verify"). This is the executor's matching rule applied to entries.
func CommandCovers(entry, cmd string) bool {
	ew, cw := strings.Fields(entry), strings.Fields(cmd)
	if len(ew) == 0 || len(ew) > len(cw) {
		return false
	}
	for i, w := range ew {
		if cw[i] != w {
			return false
		}
	}
	return true
}

func coveredByAny(entries []string, cmd string) bool {
	for _, e := range entries {
		if CommandCovers(e, cmd) {
			return true
		}
	}
	return false
}

// EffectiveAllowlist resolves the exec allowlist:
//
//   - no allowed_commands: defaults − denied_commands + extra_commands.
//     A denied entry removes every default entry it covers ("muster hooks"
//     removes both hooks entries). extra_commands are added afterwards, so
//     denying "muster deploy" and adding "muster deploy api" allows only
//     that service; an entry listed in both is denied.
//   - legacy allowed_commands (an explicit list, even an empty one): the
//     list replaces the defaults and is never widened silently, except that
//     a list allowing "muster logs" also gets "muster explain" (it reads the
//     same logs). extra_commands and denied_commands apply on top the same
//     way.
//
// The executor's hard restrictions (muster explain --fix / --log, shell
// metacharacters, …) apply to the result whatever it contains.
func (c *AgentConfig) EffectiveAllowlist() Allowlist {
	al := Allowlist{
		Source: AllowlistSourceDefaults,
		Extra:  normalizeCommands(c.ExtraCommands),
		Denied: normalizeCommands(c.DeniedCommands),
	}
	defaults := DefaultAllowedCommands()
	base := defaults
	if c.AllowedCommands != nil {
		al.Source = AllowlistSourceLegacy
		base = migrateAllowedCommands(normalizeCommands(c.AllowedCommands))
		for _, d := range defaults {
			if !coveredByAny(base, d) {
				al.MissingDefaults = append(al.MissingDefaults, d)
			}
		}
	}
	denied := make(map[string]bool, len(al.Denied))
	for _, d := range al.Denied {
		denied[d] = true
	}
	var cmds []string
	for _, b := range base {
		if !coveredByAny(al.Denied, b) {
			cmds = append(cmds, b)
		}
	}
	for _, e := range al.Extra {
		if !denied[e] {
			cmds = append(cmds, e)
		}
	}
	al.Commands = normalizeCommands(cmds)
	return al
}

// EffectiveCommands is EffectiveAllowlist().Commands.
func (c *AgentConfig) EffectiveCommands() []string {
	return c.EffectiveAllowlist().Commands
}

// LegacyAllowlistWarning returns the startup warning for a config whose
// explicit allowed_commands list leaves out default commands, or "" when
// there is nothing to warn about.
func (c *AgentConfig) LegacyAllowlistWarning() string {
	al := c.EffectiveAllowlist()
	if al.Source != AllowlistSourceLegacy || len(al.MissingDefaults) == 0 {
		return ""
	}
	return "allowed_commands in the agent config replaces the default allowlist, so these default commands are not allowed: " +
		strings.Join(al.MissingDefaults, ", ") +
		". Run 'muster-agent config migrate-allowlist' to keep your changes as extra_commands/denied_commands and pick up new defaults automatically."
}

// MigrateAllowlist converts a legacy allowed_commands list into
// extra_commands / denied_commands relative to the current defaults, so
// the effective allowlist is unchanged today and commands added in later
// agent versions become allowed. It reports whether anything changed.
func (c *AgentConfig) MigrateAllowlist() bool {
	if c.AllowedCommands == nil {
		return false
	}
	// Today's effective base, including the logs → explain migration, so
	// nothing the agent allows now is lost.
	legacy := migrateAllowedCommands(normalizeCommands(c.AllowedCommands))
	defaults := DefaultAllowedCommands()
	isDefault := make(map[string]bool, len(defaults))
	for _, d := range defaults {
		isDefault[d] = true
	}

	extra := normalizeCommands(c.ExtraCommands)
	for _, l := range legacy {
		if !isDefault[l] {
			extra = append(extra, l)
		}
	}
	denied := normalizeCommands(c.DeniedCommands)
	for _, d := range defaults {
		if !coveredByAny(legacy, d) {
			denied = append(denied, d)
		}
	}
	c.ExtraCommands = nilIfEmpty(normalizeCommands(extra))
	c.DeniedCommands = nilIfEmpty(normalizeCommands(denied))
	c.AllowedCommands = nil
	return true
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// MarshalJSON writes the config. An explicit empty allowed_commands list
// ("allow nothing") is kept as [] instead of being dropped by omitempty,
// which would turn it into the full default list on the next load.
func (c AgentConfig) MarshalJSON() ([]byte, error) {
	type plain AgentConfig
	if c.AllowedCommands == nil || len(c.AllowedCommands) > 0 {
		return json.Marshal(plain(c))
	}
	return json.Marshal(struct {
		plain
		AllowedCommands []string `json:"allowed_commands"`
	}{plain(c), []string{}})
}
