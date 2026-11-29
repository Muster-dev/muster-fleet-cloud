package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func loadJSON(t *testing.T, body string) *AgentConfig {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAgentConfigFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestEffectiveAllowlistDefaults(t *testing.T) {
	cfg := loadJSON(t, `{"relay":{"url":"wss://r","token":"t"}}`)
	al := cfg.EffectiveAllowlist()
	if al.Source != AllowlistSourceDefaults {
		t.Fatalf("source %q", al.Source)
	}
	if !reflect.DeepEqual(al.Commands, DefaultAllowedCommands()) {
		t.Fatalf("commands %v", al.Commands)
	}
	if cfg.LegacyAllowlistWarning() != "" {
		t.Fatal("warning for a defaults config")
	}
}

func TestEffectiveAllowlistExtraDenied(t *testing.T) {
	cfg := loadJSON(t, `{
		"extra_commands": ["muster  env list", "muster deploy api", "muster env list", "muster restart"],
		"denied_commands": ["muster hooks", "muster deploy", "muster restart", "  "]
	}`)
	al := cfg.EffectiveAllowlist()
	for _, gone := range []string{"muster hooks verify", "muster hooks status", "muster deploy", "muster restart"} {
		if has(al.Commands, gone) {
			t.Errorf("%q should be denied: %v", gone, al.Commands)
		}
	}
	for _, want := range []string{"muster env list", "muster deploy api", "muster status", "muster explain", "muster promote"} {
		if !has(al.Commands, want) {
			t.Errorf("%q missing: %v", want, al.Commands)
		}
	}
	n := 0
	for _, c := range al.Commands {
		if c == "muster env list" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("duplicate extra entries: %v", al.Commands)
	}
	if !reflect.DeepEqual(al.Denied, []string{"muster hooks", "muster deploy", "muster restart"}) {
		t.Errorf("denied %v", al.Denied)
	}
}

func TestLegacyAllowlistNotWidened(t *testing.T) {
	cfg := loadJSON(t, `{"allowed_commands":["muster deploy","muster status","muster logs"]}`)
	al := cfg.EffectiveAllowlist()
	if al.Source != AllowlistSourceLegacy {
		t.Fatalf("source %q", al.Source)
	}
	want := []string{"muster deploy", "muster status", "muster logs", "muster explain"}
	if !reflect.DeepEqual(al.Commands, want) {
		t.Fatalf("commands %v, want %v", al.Commands, want)
	}
	for _, m := range []string{"muster rollback", "muster rollout status", "muster promote", "muster abort"} {
		if !has(al.MissingDefaults, m) {
			t.Errorf("missing defaults %v lacks %q", al.MissingDefaults, m)
		}
	}
	if has(al.MissingDefaults, "muster explain") {
		t.Error("explain is allowed via logs, not missing")
	}
	w := cfg.LegacyAllowlistWarning()
	if !strings.Contains(w, "muster promote") || !strings.Contains(w, "migrate-allowlist") {
		t.Errorf("warning %q", w)
	}
}

func TestLegacyBroadEntryCoversDefaults(t *testing.T) {
	cfg := loadJSON(t, `{"allowed_commands":["muster"]}`)
	if al := cfg.EffectiveAllowlist(); len(al.MissingDefaults) != 0 {
		t.Fatalf("missing %v", al.MissingDefaults)
	}
	if cfg.LegacyAllowlistWarning() != "" {
		t.Fatal("unexpected warning")
	}
}

func TestEmptyLegacyListStaysEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"allowed_commands":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAgentConfigFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.EffectiveCommands(); len(got) != 0 {
		t.Fatalf("empty list widened to %v", got)
	}
	// A rewrite (enrollment, rename) must not drop the empty list.
	if err := SaveAgentConfigTo(path, cfg); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"allowed_commands": []`) {
		t.Fatalf("empty list dropped on save:\n%s", data)
	}
	cfg, _ = LoadAgentConfigFrom(path)
	if got := cfg.EffectiveCommands(); len(got) != 0 {
		t.Fatalf("empty list widened after save to %v", got)
	}
}

func TestNewConfigDoesNotPinDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := SaveAgentConfigTo(path, DefaultAgentConfig()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "allowed_commands") {
		t.Fatalf("new config pins the allowlist:\n%s", data)
	}
}

func TestMigrateAllowlist(t *testing.T) {
	cases := []struct {
		name       string
		legacy     string
		wantExtra  []string
		wantDenied []string
	}{
		{
			name:       "old join default",
			legacy:     `["muster deploy","muster status","muster rollback","muster logs","muster history","muster --version","muster hooks verify"]`,
			wantExtra:  nil,
			wantDenied: []string{"muster hooks status", "muster restart", "muster rollout status", "muster promote", "muster abort"},
		},
		{
			name:       "restricted with custom entries",
			legacy:     `["muster deploy api","muster status","muster env list"]`,
			wantExtra:  []string{"muster deploy api", "muster env list"},
			wantDenied: []string{"muster deploy", "muster rollback", "muster logs", "muster history", "muster --version", "muster hooks verify", "muster hooks status", "muster restart", "muster rollout status", "muster promote", "muster abort", "muster explain"},
		},
		{
			name:       "broad entry",
			legacy:     `["muster"]`,
			wantExtra:  []string{"muster"},
			wantDenied: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadJSON(t, `{"allowed_commands":`+tc.legacy+`}`)
			before := cfg.EffectiveAllowlist()
			if !cfg.MigrateAllowlist() {
				t.Fatal("nothing migrated")
			}
			if cfg.AllowedCommands != nil {
				t.Fatal("allowed_commands kept")
			}
			if !reflect.DeepEqual(cfg.ExtraCommands, tc.wantExtra) {
				t.Errorf("extra %v, want %v", cfg.ExtraCommands, tc.wantExtra)
			}
			if !reflect.DeepEqual(cfg.DeniedCommands, tc.wantDenied) {
				t.Errorf("denied %v, want %v", cfg.DeniedCommands, tc.wantDenied)
			}
			after := cfg.EffectiveAllowlist()
			if after.Source != AllowlistSourceDefaults {
				t.Errorf("source %q", after.Source)
			}
			// Same commands run before and after: every default is covered
			// by the old list exactly when it is covered by the new one.
			probes := append(DefaultAllowedCommands(), before.Commands...)
			probes = append(probes, "muster deploy web", "muster deploy api --force", "muster setup")
			for _, p := range probes {
				if coveredByAny(before.Commands, p) != coveredByAny(after.Commands, p) {
					t.Errorf("%q: allowed before=%v after=%v", p, coveredByAny(before.Commands, p), coveredByAny(after.Commands, p))
				}
			}
			if cfg.MigrateAllowlist() {
				t.Error("second migration changed something")
			}
		})
	}
}

func TestMigrateAllowlistWritesAtomic0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"relay":{"url":"wss://r","token":"mst_node_x"},"allowed_commands":["muster status"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAgentConfigFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MigrateAllowlist()
	if err := SaveAgentConfigTo(path, cfg); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Errorf("perms %o", st.Mode().Perm())
	}
	got, err := LoadAgentConfigFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Relay.Token != "mst_node_x" || got.AllowedCommands != nil || !has(got.DeniedCommands, "muster deploy") {
		t.Fatalf("reloaded %+v", got)
	}
	if got.EffectiveAllowlist().Source != AllowlistSourceDefaults {
		t.Fatal("still legacy after migration")
	}
}
