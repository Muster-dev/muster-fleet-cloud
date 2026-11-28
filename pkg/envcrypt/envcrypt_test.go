package envcrypt

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustID(t *testing.T) *Identity {
	t.Helper()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func named(id string, ident *Identity) NamedRecipient {
	return NamedRecipient{ID: id, Key: ident.Recipient()}
}

func roundTrip(t *testing.T, s *Session) []byte {
	t.Helper()
	b, err := s.F.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newWith(t *testing.T, env string, vals map[string]string, recips ...NamedRecipient) []byte {
	t.Helper()
	s, err := New(env, recips)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Apply(vals, nil, "test", "2026-11-28T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	return roundTrip(t, s)
}

func TestKeyEncoding(t *testing.T) {
	id := mustID(t)
	sec := id.String()
	if !strings.HasPrefix(sec, "mstsec1") {
		t.Fatalf("secret prefix: %s", sec[:10])
	}
	back, err := ParseIdentity(sec)
	if err != nil {
		t.Fatal(err)
	}
	if back.Recipient().Fingerprint() != id.Recipient().Fingerprint() {
		t.Fatal("identity round trip changed the key")
	}
	pub := id.Recipient().String()
	if !strings.HasPrefix(pub, "mstpub1") {
		t.Fatalf("public prefix: %s", pub[:10])
	}
	r, err := ParseRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	if r.Fingerprint() != id.Recipient().Fingerprint() {
		t.Fatal("recipient round trip changed the key")
	}
	rec := id.AsRecovery().String()
	if !strings.HasPrefix(rec, "mstrec1") {
		t.Fatal("recovery prefix")
	}
	if _, err := ParseIdentity(rec); err != nil {
		t.Fatal(err)
	}
	// A typo breaks the checksum.
	bad := []byte(pub)
	if bad[20] == 'q' {
		bad[20] = 'p'
	} else {
		bad[20] = 'q'
	}
	if _, err := ParseRecipient(string(bad)); err == nil {
		t.Fatal("mistyped key accepted")
	}
	if _, err := ParseRecipient(sec); err == nil {
		t.Fatal("secret key accepted as a public key")
	}
	if _, err := ParseIdentity(pub); err == nil {
		t.Fatal("public key accepted as a secret key")
	}
}

func TestRoundTrip(t *testing.T) {
	alice := mustID(t)
	data := newWith(t, "local", map[string]string{"DATABASE_URL": "postgres://u:p@h/db", "EMPTY": ""}, named("dev:alice", alice))
	if strings.Contains(string(data), "postgres://") {
		t.Fatal("plaintext in file")
	}
	s, err := Open(data, []*Identity{alice})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	vals, err := s.DecryptAll()
	if err != nil {
		t.Fatal(err)
	}
	if vals["DATABASE_URL"] != "postgres://u:p@h/db" || vals["EMPTY"] != "" {
		t.Fatalf("got %v", vals)
	}
	if s.F.Revision != 1 || s.F.Meta.UpdatedBy != "test" {
		t.Fatalf("revision %d by %q", s.F.Revision, s.F.Meta.UpdatedBy)
	}
	if fp := s.F.Meta.KeyFingerprints["DATABASE_URL"]; !strings.HasPrefix(fp, "hmac:") || len(fp) != 13 {
		t.Fatalf("fingerprint %q", fp)
	}
}

func TestApplyKeepsUnchangedCiphertext(t *testing.T) {
	alice := mustID(t)
	data := newWith(t, "local", map[string]string{"A": "one", "B": "two"}, named("dev:alice", alice))
	s, _ := Open(data, []*Identity{alice})
	before := s.F.Values["A"]
	ch, err := s.Apply(map[string]string{"A": "one", "B": "three"}, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.Changed) != 1 || ch.Changed[0] != "B" {
		t.Fatalf("changed %v", ch.Changed)
	}
	if s.F.Values["A"] != before {
		t.Fatal("unchanged value was re-encrypted")
	}
	ch, _ = s.Apply(nil, []string{"A", "NOPE"}, "", "")
	if len(ch.Removed) != 1 {
		t.Fatalf("removed %v", ch.Removed)
	}
	data = roundTrip(t, s)
	if _, err := Open(data, []*Identity{alice}); err != nil {
		t.Fatal(err)
	}
}

func TestWrongRecipient(t *testing.T) {
	alice, mallory := mustID(t), mustID(t)
	data := newWith(t, "local", map[string]string{"K": "v"}, named("dev:alice", alice))
	_, err := Open(data, []*Identity{mallory})
	if !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("want ErrNoRecipient, got %v", err)
	}
	// Mallory relabels her own wrap with alice's fingerprint: unwrap fails.
	var f File
	json.Unmarshal(data, &f)
	s2, _ := New("local", []NamedRecipient{named("dev:alice", mallory)})
	w := s2.F.Meta.Recipients[0]
	w.PubkeyFP = alice.Recipient().Fingerprint()
	f.Meta.Recipients = []WrappedKey{w}
	b, _ := f.Marshal()
	if _, err := Open(b, []*Identity{alice}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("want integrity error, got %v", err)
	}
}

func tamper(t *testing.T, data []byte, fn func(f *File)) []byte {
	t.Helper()
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	fn(&f)
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTamperDetection(t *testing.T) {
	alice := mustID(t)
	data := newWith(t, "production", map[string]string{"STRIPE_KEY": "sk_live_x", "BANNER": "hello", "OTHER": "o"}, named("dev:alice", alice))
	ids := []*Identity{alice}

	cases := map[string]func(f *File){
		"swap ciphertext between keys": func(f *File) {
			f.Values["BANNER"], f.Values["STRIPE_KEY"] = f.Values["STRIPE_KEY"], f.Values["BANNER"]
		},
		"delete a key": func(f *File) {
			delete(f.Values, "OTHER")
			delete(f.Meta.KeyFingerprints, "OTHER")
		},
		"add a key": func(f *File) {
			f.Values["NEW"] = f.Values["OTHER"]
			f.Meta.KeyFingerprints["NEW"] = f.Meta.KeyFingerprints["OTHER"]
		},
		"change a fingerprint": func(f *File) { f.Meta.KeyFingerprints["OTHER"] = "hmac:00000000" },
		"change revision":      func(f *File) { f.Revision = 99 },
		"flip ciphertext bit": func(f *File) {
			v := []byte(f.Values["OTHER"])
			i := len(v) - 3
			if v[i] == 'A' {
				v[i] = 'B'
			} else {
				v[i] = 'A'
			}
			f.Values["OTHER"] = string(v)
		},
		"change env": func(f *File) { f.Env = "staging" },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			b := tamper(t, data, fn)
			s, err := Open(b, ids)
			if err == nil {
				// MAC passed (should not); a value must still fail.
				_, err = s.DecryptAll()
			}
			if err == nil {
				t.Fatal("tampering not detected")
			}
		})
	}

	// Moving a ciphertext from another environment, MAC recomputed by an
	// attacker who has the target file's key: AAD still rejects it.
	staging := newWith(t, "staging", map[string]string{"BANNER": "hello"}, named("dev:alice", alice))
	sp, _ := Open(staging, ids)
	defer sp.Close()
	var sf File
	json.Unmarshal(data, &sf)
	sp.F.Values["BANNER"] = sf.Values["STRIPE_KEY"]
	sp.seal()
	if _, err := sp.Get("BANNER"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("cross-env ciphertext accepted: %v", err)
	}
}

func TestPlaintextRejected(t *testing.T) {
	alice := mustID(t)
	data := newWith(t, "local", map[string]string{"K": "v"}, named("dev:alice", alice))
	b := tamper(t, data, func(f *File) { f.Values["K"] = "hunter2" })
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatalf("plaintext accepted: %v", err)
	}
}

func TestRecipientsAddRemoveRotate(t *testing.T) {
	alice, bob, carol := mustID(t), mustID(t), mustID(t)
	data := newWith(t, "staging", map[string]string{"K": "secret-1"}, named("dev:alice", alice))

	// Add bob: existing ciphertext untouched, bob can open.
	s, _ := Open(data, []*Identity{alice})
	ctBefore := s.F.Values["K"]
	rc, err := s.SetRecipients([]NamedRecipient{named("dev:alice", alice), named("dev:bob", bob)}, false, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if rc.Rotated || len(rc.Added) != 1 || rc.Added[0] != "dev:bob" {
		t.Fatalf("add: %+v", rc)
	}
	if s.F.Values["K"] != ctBefore {
		t.Fatal("adding a recipient re-encrypted values")
	}
	data = roundTrip(t, s)
	sb, err := Open(data, []*Identity{bob})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := sb.Get("K"); string(v) != "secret-1" {
		t.Fatal("bob read wrong value")
	}
	oldFile := data

	// Remove bob: data key rotates, every value re-encrypted.
	s, _ = Open(data, []*Identity{alice})
	rc, err = s.SetRecipients([]NamedRecipient{named("dev:alice", alice), named("dev:carol", carol)}, false, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if !rc.Rotated || len(rc.Removed) != 1 || rc.Removed[0] != "dev:bob" {
		t.Fatalf("remove: %+v", rc)
	}
	if s.F.Values["K"] == ctBefore {
		t.Fatal("removal did not re-encrypt")
	}
	s.Apply(map[string]string{"K": "secret-2"}, nil, "", "")
	data = roundTrip(t, s)
	if _, err := Open(data, []*Identity{bob}); !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("removed recipient still opens new file: %v", err)
	}
	// Bob's cached old data key cannot decrypt the new value.
	sbOld, _ := Open(oldFile, []*Identity{bob})
	var nf File
	json.Unmarshal(data, &nf)
	sbOld.F.Values["K"] = nf.Values["K"]
	if _, err := sbOld.Get("K"); err == nil {
		t.Fatal("old data key decrypts value written after rotation")
	}
	if sc, err := Open(data, []*Identity{carol}); err != nil {
		t.Fatal(err)
	} else if v, _ := sc.Get("K"); string(v) != "secret-2" {
		t.Fatal("carol read wrong value")
	}

	// Explicit rekey keeps the plaintext.
	s, _ = Open(data, []*Identity{alice})
	before := s.F.Values["K"]
	rc, _ = s.SetRecipients([]NamedRecipient{named("dev:alice", alice), named("dev:carol", carol)}, true, "", "")
	if !rc.Rotated || s.F.Values["K"] == before {
		t.Fatal("rekey did not rotate")
	}
	if v, _ := s.Get("K"); string(v) != "secret-2" {
		t.Fatal("rekey changed the value")
	}
}

func TestRecoveryKeyOpens(t *testing.T) {
	alice, rec := mustID(t), mustID(t)
	recovery := rec.AsRecovery()
	data := newWith(t, "production", map[string]string{"K": "v"}, named("dev:alice", alice), named("recovery:org", recovery))
	parsed, err := ParseIdentity(recovery.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(data, []*Identity{parsed}); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys", "identity.key")
	id := mustID(t)
	if err := WriteIdentityFile(path, id, ""); err != nil {
		t.Fatal(err)
	}
	if err := WriteIdentityFile(path, id, ""); err == nil {
		t.Fatal("overwrote an existing key file")
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	ids, err := LoadIdentityFile(path)
	if err != nil || len(ids) != 1 {
		t.Fatalf("load: %v", err)
	}
	os.Chmod(path, 0o644)
	if _, err := LoadIdentityFile(path); err == nil {
		t.Fatal("loaded a world-readable key file")
	}
	pub, _ := os.ReadFile(filepath.Join(dir, "keys", "identity.pub"))
	if strings.TrimSpace(string(pub)) != id.Recipient().String() {
		t.Fatal("public key file mismatch")
	}
}

func TestValidation(t *testing.T) {
	alice := mustID(t)
	if _, err := New("Bad Env", []NamedRecipient{named("dev:a", alice)}); err == nil {
		t.Fatal("bad env accepted")
	}
	if _, err := New("local", nil); err == nil {
		t.Fatal("no recipients accepted")
	}
	if _, err := New("local", []NamedRecipient{named("dev|a", alice)}); err == nil {
		t.Fatal("bad recipient id accepted")
	}
	s, _ := New("local", []NamedRecipient{named("dev:a", alice)})
	if _, err := s.Apply(map[string]string{"bad-key": "v"}, nil, "", ""); err == nil {
		t.Fatal("bad key accepted")
	}
}

func FuzzOpen(f *testing.F) {
	alice, _ := GenerateIdentity()
	s, _ := New("local", []NamedRecipient{{ID: "dev:a", Key: alice.Recipient()}})
	s.Apply(map[string]string{"K": "v"}, nil, "", "")
	seed, _ := s.F.Marshal()
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Open(data, []*Identity{alice})
		if err == nil {
			s.DecryptAll()
		}
	})
}
