package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/config"
)

func TestAllowlistAndMigrateCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	legacy := `{"relay":{"url":"wss://r","token":"mst_node_x"},"allowed_commands":["muster deploy","muster status","muster logs"]}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if rc := cmdAllowlist([]string{"--config", path}, &out, &errb); rc != 0 {
		t.Fatalf("allowlist rc %d: %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "legacy") || !strings.Contains(out.String(), "muster promote") {
		t.Fatalf("allowlist output:\n%s", out.String())
	}

	out.Reset()
	if rc := cmdConfig([]string{"migrate-allowlist", "--dry-run", "--config", path}, &out, &errb); rc != 0 {
		t.Fatalf("dry run rc %d: %s", rc, errb.String())
	}
	if data, _ := os.ReadFile(path); string(data) != legacy {
		t.Fatal("dry run wrote the config")
	}

	out.Reset()
	if rc := cmdConfig([]string{"migrate-allowlist", "--config", path}, &out, &errb); rc != 0 {
		t.Fatalf("migrate rc %d: %s", rc, errb.String())
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Errorf("perms %o", st.Mode().Perm())
	}
	cfg, err := config.LoadAgentConfigFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowedCommands != nil || cfg.Relay.Token != "mst_node_x" {
		t.Fatalf("migrated config %+v", cfg)
	}

	out.Reset()
	if rc := cmdAllowlist([]string{"--json", "--config", path}, &out, &errb); rc != 0 {
		t.Fatalf("allowlist --json rc %d", rc)
	}
	var got struct {
		Source   string   `json:"source"`
		Commands []string `json:"commands"`
		Denied   []string `json:"denied_commands"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got.Source != config.AllowlistSourceDefaults || len(got.Denied) == 0 {
		t.Fatalf("json %+v", got)
	}

	out.Reset()
	if rc := cmdConfig([]string{"migrate-allowlist", "--config", path}, &out, &errb); rc != 0 || !strings.Contains(out.String(), "Nothing to migrate") {
		t.Fatalf("second migrate rc %d: %s", rc, out.String())
	}
}
