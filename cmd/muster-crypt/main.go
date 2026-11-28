// Command muster-crypt is the crypto helper behind `muster env`.
//
// Contract (stable; muster's bash side depends on it):
//   - Requests that carry secrets come on stdin as JSON; results go to
//     stdout as one JSON object. Secret values and private keys are never
//     accepted in argv.
//   - Private keys come from --key FILE (repeatable, mode 0600 enforced) and
//     from $MUSTER_ENV_KEY (one or more mstsec1/mstrec1 keys). With neither,
//     every *.key file in ~/.muster/env-keys is tried.
//   - On failure: exit non-zero, {"ok":false,"error":"…","code":"…"} on
//     stdout and the message on stderr. Exit codes: 1 error, 2 usage,
//     3 no matching key, 4 integrity failure.
//
// See docs/envcrypt.md for every command's input and output.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Muster-dev/muster-fleet-cloud/pkg/envcrypt"
)

var version = "0.1.0"

const maxStdin = 4 << 20

const (
	exitErr       = 1
	exitUsage     = 2
	exitNoKey     = 3
	exitIntegrity = 4
)

type keyList []string

func (k *keyList) String() string     { return strings.Join(*k, ",") }
func (k *keyList) Set(v string) error { *k = append(*k, v); return nil }

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(exitUsage)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "version", "--version", "-v":
		out(map[string]any{"ok": true, "version": version, "format": envcrypt.FormatVersion, "suite": envcrypt.SuiteName})
		return
	case "help", "--help", "-h":
		usage()
		return
	case "keygen":
		err = cmdKeygen(args)
	case "pubkey":
		err = cmdPubkey(args)
	case "inspect-key":
		err = cmdInspectKey(args)
	case "init":
		err = cmdInit(args)
	case "set":
		err = cmdSet(args)
	case "decrypt":
		err = cmdDecrypt(args)
	case "verify":
		err = cmdVerify(args)
	case "recipients":
		err = cmdRecipients(args)
	default:
		err = usageErr("unknown command %q", cmd)
	}
	if err != nil {
		fail(err)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `muster-crypt `+version+` — encryption helper for muster env

  keygen      --out FILE [--kind dev|ci|recovery] [--print-secret] [--comment C]
  pubkey      [--key FILE]                       public key of your identity
  inspect-key                                    stdin {"public"} → fingerprint
  init        --file F                           stdin {"env","recipients":[{"id","public"}],"actor"}
  set         --file F [--key FILE]...           stdin {"set":{K:V},"unset":[K],"actor"}
  decrypt     --file F [--key FILE]... [--only K1,K2]
  verify      --file F [--key FILE]... [--no-decrypt]
  recipients  --file F [--key FILE]...           stdin {"recipients":[{"id","public"}],"rotate":bool,"actor"}

Secrets are read from stdin and never from arguments. Output is JSON.
`)
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func usageErr(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

func out(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, "muster-crypt: write:", err)
		os.Exit(exitErr)
	}
}

func fail(err error) {
	code, rc := "error", exitErr
	var ue usageError
	switch {
	case errors.As(err, &ue):
		code, rc = "usage", exitUsage
	case errors.Is(err, envcrypt.ErrNoRecipient):
		code, rc = "no_key", exitNoKey
	case errors.Is(err, envcrypt.ErrIntegrity):
		code, rc = "integrity", exitIntegrity
	}
	fmt.Fprintln(os.Stderr, "muster-crypt:", err)
	out(map[string]any{"ok": false, "error": err.Error(), "code": code})
	os.Exit(rc)
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usageErr("%s: %v", fs.Name(), err)
	}
	if fs.NArg() > 0 {
		return usageErr("%s: unexpected argument %q (secrets go on stdin)", fs.Name(), fs.Arg(0))
	}
	return nil
}

func readStdin(v any) error {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, maxStdin+1))
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) > maxStdin {
		return errors.New("stdin request too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return usageErr("invalid JSON request on stdin: %v", err)
	}
	return nil
}

func defaultKeyDir() string {
	if d := os.Getenv("MUSTER_ENV_KEY_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".muster", "env-keys")
}

// loadIdentities gathers identities from $MUSTER_ENV_KEY and --key files
// (or, with neither, ~/.muster/env-keys/*.key).
func loadIdentities(keys keyList) ([]*envcrypt.Identity, error) {
	var ids []*envcrypt.Identity
	if env := os.Getenv("MUSTER_ENV_KEY"); strings.TrimSpace(env) != "" {
		got, err := envcrypt.ParseIdentities(env)
		if err != nil {
			return nil, fmt.Errorf("MUSTER_ENV_KEY: %w", err)
		}
		ids = append(ids, got...)
	}
	paths := []string(keys)
	if len(paths) == 0 && len(ids) == 0 {
		if dir := defaultKeyDir(); dir != "" {
			matches, _ := filepath.Glob(filepath.Join(dir, "*.key"))
			sort.Strings(matches)
			paths = matches
		}
	}
	for _, p := range paths {
		got, err := envcrypt.LoadIdentityFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		ids = append(ids, got...)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: no muster env key found (run: muster env keygen, or set MUSTER_ENV_KEY)", envcrypt.ErrNoRecipient)
	}
	return ids, nil
}

type recipientIn struct {
	ID     string `json:"id"`
	Public string `json:"public"`
}

func parseRecipients(in []recipientIn) ([]envcrypt.NamedRecipient, error) {
	out := make([]envcrypt.NamedRecipient, 0, len(in))
	for _, r := range in {
		key, err := envcrypt.ParseRecipient(r.Public)
		if err != nil {
			return nil, fmt.Errorf("recipient %s: %w", r.ID, err)
		}
		out = append(out, envcrypt.NamedRecipient{ID: r.ID, Key: key})
	}
	return out, nil
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func readFile(path string) ([]byte, error) {
	if path == "" {
		return nil, usageErr("--file is required")
	}
	return os.ReadFile(path)
}

// writeAtomic replaces path with data (temp file in the same directory,
// fsync, rename). Secrets files hold only ciphertext and are committed, so
// they keep normal 0644 permissions.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func save(path string, s *envcrypt.Session) error {
	b, err := s.F.Marshal()
	if err != nil {
		return err
	}
	return writeAtomic(path, b, 0o644)
}

func cmdKeygen(args []string) error {
	fs := newFlags("keygen")
	outPath := fs.String("out", "", "key file to create (mode 0600)")
	kind := fs.String("kind", "dev", "dev|ci|recovery")
	printSecret := fs.Bool("print-secret", false, "also print the secret key (for CI and recovery keys)")
	comment := fs.String("comment", "", "comment stored in the key file")
	if err := parse(fs, args); err != nil {
		return err
	}
	switch *kind {
	case "dev", "ci", "recovery":
	default:
		return usageErr("keygen: --kind must be dev, ci or recovery")
	}
	if *outPath == "" && !*printSecret {
		return usageErr("keygen: give --out FILE, or --print-secret to print the key once")
	}
	id, err := envcrypt.GenerateIdentity()
	if err != nil {
		return err
	}
	if *kind == "recovery" {
		id = id.AsRecovery()
	}
	if *outPath != "" {
		c := ""
		if *comment != "" {
			c = " — " + strings.ReplaceAll(*comment, "\n", " ")
		}
		if err := envcrypt.WriteIdentityFile(*outPath, id, c); err != nil {
			return err
		}
	}
	r := id.Recipient()
	res := map[string]any{"ok": true, "public": r.String(), "fingerprint": r.Fingerprint(), "kind": *kind}
	if *outPath != "" {
		res["file"] = *outPath
	}
	if *printSecret {
		res["secret"] = id.String()
	}
	out(res)
	return nil
}

func cmdPubkey(args []string) error {
	fs := newFlags("pubkey")
	var keys keyList
	fs.Var(&keys, "key", "identity file")
	if err := parse(fs, args); err != nil {
		return err
	}
	ids, err := loadIdentities(keys)
	if err != nil {
		return err
	}
	list := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		r := id.Recipient()
		list = append(list, map[string]string{"public": r.String(), "fingerprint": r.Fingerprint()})
	}
	out(map[string]any{"ok": true, "public": list[0]["public"], "fingerprint": list[0]["fingerprint"], "keys": list})
	return nil
}

func cmdInspectKey(args []string) error {
	fs := newFlags("inspect-key")
	if err := parse(fs, args); err != nil {
		return err
	}
	var req struct {
		Public string `json:"public"`
	}
	if err := readStdin(&req); err != nil {
		return err
	}
	r, err := envcrypt.ParseRecipient(req.Public)
	if err != nil {
		return err
	}
	out(map[string]any{"ok": true, "public": r.String(), "fingerprint": r.Fingerprint(), "kind": envcrypt.KindHybrid})
	return nil
}

func cmdInit(args []string) error {
	fs := newFlags("init")
	file := fs.String("file", "", "secrets file to create")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *file == "" {
		return usageErr("init: --file is required")
	}
	if _, err := os.Stat(*file); err == nil {
		return fmt.Errorf("%s already exists", *file)
	}
	var req struct {
		Env        string        `json:"env"`
		Recipients []recipientIn `json:"recipients"`
		Actor      string        `json:"actor"`
	}
	if err := readStdin(&req); err != nil {
		return err
	}
	recips, err := parseRecipients(req.Recipients)
	if err != nil {
		return err
	}
	s, err := envcrypt.New(req.Env, recips)
	if err != nil {
		return err
	}
	defer s.Close()
	s.F.Meta.UpdatedAt, s.F.Meta.UpdatedBy = now(), req.Actor
	if err := save(*file, s); err != nil {
		return err
	}
	out(map[string]any{"ok": true, "env": s.F.Env, "revision": s.F.Revision, "recipients": recipientIDs(s.F)})
	return nil
}

func open(file string, keys keyList) (*envcrypt.Session, error) {
	data, err := readFile(file)
	if err != nil {
		return nil, err
	}
	ids, err := loadIdentities(keys)
	if err != nil {
		return nil, err
	}
	return envcrypt.Open(data, ids)
}

func cmdSet(args []string) error {
	fs := newFlags("set")
	file := fs.String("file", "", "secrets file")
	var keys keyList
	fs.Var(&keys, "key", "identity file")
	if err := parse(fs, args); err != nil {
		return err
	}
	var req struct {
		Set   map[string]string `json:"set"`
		Unset []string          `json:"unset"`
		Actor string            `json:"actor"`
	}
	if err := readStdin(&req); err != nil {
		return err
	}
	s, err := open(*file, keys)
	if err != nil {
		return err
	}
	defer s.Close()
	ch, err := s.Apply(req.Set, req.Unset, req.Actor, now())
	for k := range req.Set {
		req.Set[k] = ""
	}
	if err != nil {
		return err
	}
	if len(ch.Changed)+len(ch.Removed) > 0 {
		if err := save(*file, s); err != nil {
			return err
		}
	}
	fps := map[string]string{}
	for _, k := range ch.Changed {
		fps[k] = s.F.Meta.KeyFingerprints[k]
	}
	out(map[string]any{"ok": true, "env": s.F.Env, "revision": s.F.Revision, "changed": ch.Changed, "removed": ch.Removed, "fingerprints": fps})
	return nil
}

func cmdDecrypt(args []string) error {
	fs := newFlags("decrypt")
	file := fs.String("file", "", "secrets file")
	only := fs.String("only", "", "comma-separated key names")
	var keys keyList
	fs.Var(&keys, "key", "identity file")
	if err := parse(fs, args); err != nil {
		return err
	}
	s, err := open(*file, keys)
	if err != nil {
		return err
	}
	defer s.Close()
	vals, err := s.DecryptAll()
	if err != nil {
		return err
	}
	if *only != "" {
		want := map[string]bool{}
		for _, k := range strings.Split(*only, ",") {
			want[strings.TrimSpace(k)] = true
		}
		for k := range vals {
			if !want[k] {
				delete(vals, k)
			}
		}
	}
	out(map[string]any{"ok": true, "env": s.F.Env, "revision": s.F.Revision, "values": vals, "fingerprints": s.F.Meta.KeyFingerprints})
	return nil
}

func recipientIDs(f *envcrypt.File) []map[string]string {
	list := make([]map[string]string, 0, len(f.Meta.Recipients))
	for _, w := range f.Meta.Recipients {
		list = append(list, map[string]string{"id": w.ID, "fingerprint": w.PubkeyFP, "kind": w.Kind})
	}
	return list
}

func cmdVerify(args []string) error {
	fs := newFlags("verify")
	file := fs.String("file", "", "secrets file")
	noDecrypt := fs.Bool("no-decrypt", false, "structure only (no key needed)")
	var keys keyList
	fs.Var(&keys, "key", "identity file")
	if err := parse(fs, args); err != nil {
		return err
	}
	data, err := readFile(*file)
	if err != nil {
		return err
	}
	f, err := envcrypt.Parse(data)
	if err != nil {
		return fmt.Errorf("%w: %v", envcrypt.ErrIntegrity, err)
	}
	res := map[string]any{"ok": true, "env": f.Env, "revision": f.Revision, "keys": f.SortedKeys(), "recipients": recipientIDs(f), "decrypted": false}
	if !*noDecrypt {
		ids, err := loadIdentities(keys)
		if err != nil {
			return err
		}
		s, err := envcrypt.Open(data, ids)
		if err != nil {
			return err
		}
		defer s.Close()
		vals, err := s.DecryptAll()
		if err != nil {
			return err
		}
		for k := range vals {
			vals[k] = ""
		}
		res["decrypted"] = true
	}
	out(res)
	return nil
}

func cmdRecipients(args []string) error {
	fs := newFlags("recipients")
	file := fs.String("file", "", "secrets file")
	var keys keyList
	fs.Var(&keys, "key", "identity file")
	if err := parse(fs, args); err != nil {
		return err
	}
	var req struct {
		Recipients []recipientIn `json:"recipients"`
		Rotate     bool          `json:"rotate"`
		Actor      string        `json:"actor"`
	}
	if err := readStdin(&req); err != nil {
		return err
	}
	recips, err := parseRecipients(req.Recipients)
	if err != nil {
		return err
	}
	s, err := open(*file, keys)
	if err != nil {
		return err
	}
	defer s.Close()
	rc, err := s.SetRecipients(recips, req.Rotate, req.Actor, now())
	if err != nil {
		return err
	}
	if err := save(*file, s); err != nil {
		return err
	}
	out(map[string]any{"ok": true, "env": s.F.Env, "revision": s.F.Revision, "added": rc.Added, "removed": rc.Removed, "rotated": rc.Rotated, "recipients": recipientIDs(s.F)})
	return nil
}
