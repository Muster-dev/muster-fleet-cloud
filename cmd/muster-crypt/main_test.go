package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "muster-crypt-test-*")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "muster-crypt")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type result struct {
	rc  int
	out map[string]any
	raw string
}

func run(t *testing.T, home string, env []string, stdin string, args ...string) result {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append([]string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}, env...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	err := cmd.Run()
	rc := 0
	if ee, ok := err.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	r := result{rc: rc, raw: stdout.String()}
	if err := json.Unmarshal(stdout.Bytes(), &r.out); err != nil {
		t.Fatalf("stdout is not JSON: %q", stdout.String())
	}
	return r
}

func TestCLIEndToEnd(t *testing.T) {
	home := t.TempDir()
	keyFile := filepath.Join(home, ".muster", "env-keys", "identity.key")
	r := run(t, home, nil, "", "keygen", "--out", keyFile)
	if r.rc != 0 {
		t.Fatalf("keygen: %s", r.raw)
	}
	if _, ok := r.out["secret"]; ok {
		t.Fatal("keygen printed the secret without --print-secret")
	}
	pub := r.out["public"].(string)

	file := filepath.Join(home, "proj", ".muster", "env", "local.secrets.json")
	req, _ := json.Marshal(map[string]any{"env": "local", "actor": "t", "recipients": []map[string]string{{"id": "dev:t", "public": pub}}})
	if r = run(t, home, nil, string(req), "init", "--file", file); r.rc != 0 {
		t.Fatalf("init: %s", r.raw)
	}

	// Default key lookup (~/.muster/env-keys/*.key).
	if r = run(t, home, nil, `{"set":{"API_TOKEN":"tok-123456789"},"actor":"t"}`, "set", "--file", file); r.rc != 0 {
		t.Fatalf("set: %s", r.raw)
	}
	if strings.Contains(r.raw, "tok-123456789") {
		t.Fatal("set echoed the secret")
	}
	disk, _ := os.ReadFile(file)
	if strings.Contains(string(disk), "tok-123456789") {
		t.Fatal("plaintext on disk")
	}
	r = run(t, home, nil, "", "decrypt", "--file", file, "--key", keyFile)
	if r.rc != 0 || r.out["values"].(map[string]any)["API_TOKEN"] != "tok-123456789" {
		t.Fatalf("decrypt: %s", r.raw)
	}
	if r = run(t, home, nil, "", "verify", "--file", file); r.rc != 0 || r.out["decrypted"] != true {
		t.Fatalf("verify: %s", r.raw)
	}

	// CI-style key in the environment.
	r = run(t, home, nil, "", "keygen", "--kind", "ci", "--print-secret")
	ciSecret, ciPub := r.out["secret"].(string), r.out["public"].(string)
	req, _ = json.Marshal(map[string]any{"recipients": []map[string]string{{"id": "dev:t", "public": pub}, {"id": "ci:gha", "public": ciPub}}})
	if r = run(t, home, nil, string(req), "recipients", "--file", file); r.rc != 0 || r.out["rotated"] != false {
		t.Fatalf("recipients add: %s", r.raw)
	}
	other := t.TempDir()
	if r = run(t, other, []string{"MUSTER_ENV_KEY=" + ciSecret}, "", "decrypt", "--file", file); r.rc != 0 {
		t.Fatalf("decrypt with MUSTER_ENV_KEY: %s", r.raw)
	}

	// No key → exit 3.
	if r = run(t, other, nil, "", "decrypt", "--file", file); r.rc != exitNoKey || r.out["code"] != "no_key" {
		t.Fatalf("want no_key: %d %s", r.rc, r.raw)
	}
	// Remove CI → rotation, CI key no longer opens it.
	req, _ = json.Marshal(map[string]any{"recipients": []map[string]string{{"id": "dev:t", "public": pub}}})
	if r = run(t, home, nil, string(req), "recipients", "--file", file); r.out["rotated"] != true {
		t.Fatalf("recipients remove: %s", r.raw)
	}
	if r = run(t, other, []string{"MUSTER_ENV_KEY=" + ciSecret}, "", "decrypt", "--file", file); r.rc != exitNoKey {
		t.Fatalf("removed CI key still decrypts: %s", r.raw)
	}

	// Tamper → exit 4.
	var f map[string]any
	disk, _ = os.ReadFile(file)
	json.Unmarshal(disk, &f)
	f["revision"] = 42.0
	b, _ := json.Marshal(f)
	os.WriteFile(file, b, 0o644)
	if r = run(t, home, nil, "", "decrypt", "--file", file); r.rc != exitIntegrity || r.out["code"] != "integrity" {
		t.Fatalf("want integrity: %d %s", r.rc, r.raw)
	}
	if r = run(t, home, nil, "", "verify", "--file", file, "--no-decrypt"); r.rc != 0 {
		t.Fatalf("structural verify: %s", r.raw)
	}

	// Secrets in argv are refused.
	if r = run(t, home, nil, "", "set", "--file", file, "API_TOKEN=x"); r.rc != exitUsage {
		t.Fatalf("argv value accepted: %s", r.raw)
	}
	// A world-readable key file is refused.
	os.Chmod(keyFile, 0o644)
	if r = run(t, home, nil, "", "pubkey", "--key", keyFile); r.rc == 0 {
		t.Fatal("world-readable key accepted")
	}
}
