package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveAgentConfigAtomic0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	cfg := DefaultAgentConfig()
	cfg.Relay.Token = "mst_node_secret"
	if err := SaveAgentConfigTo(path, cfg); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("config perms %o, want 600", st.Mode().Perm())
	}
	dst, _ := os.Stat(filepath.Dir(path))
	if dst.Mode().Perm() != 0700 {
		t.Errorf("dir perms %o, want 700", dst.Mode().Perm())
	}
	got, err := LoadAgentConfigFrom(path)
	if err != nil || got.Relay.Token != "mst_node_secret" {
		t.Fatalf("reload: %+v %v", got, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}

func TestCLIConfigRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cloud.json")
	c, err := LoadCLIConfig(path)
	if err != nil || c.Token != "" {
		t.Fatalf("missing file: %+v %v", c, err)
	}
	if err := SaveCLIConfig(path, &CLIConfig{RelayURL: "wss://r", Token: "mst_cli_x"}); err != nil {
		t.Fatal(err)
	}
	c, _ = LoadCLIConfig(path)
	if c.Token != "mst_cli_x" {
		t.Fatalf("got %+v", c)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Errorf("perms %o", st.Mode().Perm())
	}
}

func TestDefaultAllowlistHasExplain(t *testing.T) {
	found := false
	for _, c := range DefaultAllowedCommands() {
		if c == ExplainCommand {
			found = true
		}
	}
	if !found {
		t.Fatal("muster explain missing from the default allowlist")
	}
}

func TestLoadMigratesExplain(t *testing.T) {
	cases := []struct {
		name string
		cmds string
		want bool
	}{
		{"old default with logs", `["muster deploy","muster status","muster logs"]`, true},
		{"already present", `["muster logs","muster explain"]`, true},
		{"no logs", `["muster deploy","muster status"]`, false},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "agent.json")
		if err := os.WriteFile(path, []byte(`{"allowed_commands":`+tc.cmds+`}`), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadAgentConfigFrom(path)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, c := range cfg.EffectiveCommands() {
			if c == ExplainCommand {
				n++
			}
		}
		if (n == 1) != tc.want || n > 1 {
			t.Errorf("%s: explain count %d, want present=%v (%v)", tc.name, n, tc.want, cfg.EffectiveCommands())
		}
	}
}
