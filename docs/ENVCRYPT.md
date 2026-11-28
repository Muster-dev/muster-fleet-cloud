# muster env encryption (`pkg/envcrypt`, `muster-crypt`)

`muster env` keeps secrets in the project repo as `.muster/env/<env>.secrets.json`.
Pure bash cannot do this crypto safely, so the work is done by `muster-crypt`, a small static Go binary
built from this repo (`make crypt`, `make dist`). The `muster` bash CLI calls it. App code never does.

## File format (v1)

```json
{
  "version": 1,
  "env": "production",
  "revision": 7,
  "values": {
    "DATABASE_URL": "ENC[muster:v1,alg:xchacha20poly1305,iv:<b64 24B>,ct:<b64 ct||tag>]"
  },
  "_meta": {
    "updated_at": "2026-11-28T19:10:00Z",
    "updated_by": "ricky",
    "key_fingerprints": { "DATABASE_URL": "hmac:8a3f91c2" },
    "mac": "<b64 HMAC-SHA256>",
    "recipients": [
      { "id": "dev:ricky", "kind": "hybrid-x25519-mlkem768", "pubkey_fp": "9b12:4c8a:…",
        "eph": "<b64 32B>", "kem_ct": "<b64 1088B>", "wrapped_dek": "<b64 48B>" }
    ]
  }
}
```

Key names stay readable, so git diffs show which key changed. Values are encrypted one by one, and a `set`
re-encrypts only the values that changed.

## Construction

- **DEK:** each file has its own random 32-byte data key.
- **Values:** XChaCha20-Poly1305 under the DEK, with a random 24-byte nonce for every value.
  The AAD is `"muster-env-v1:val|" + env + "|" + key`. Moving a ciphertext to another key or environment
  makes decryption fail.
- **Subkeys:** `mac_key = HKDF-Expand(DEK, "muster-env-v1:mac", 32)` and
  `fp_key = HKDF-Expand(DEK, "muster-env-v1:fp", 32)`.
- **Fingerprints:** `"hmac:" + hex(HMAC-SHA256(fp_key, key || 0x00 || plaintext)[:4])`. Because the HMAC is
  keyed, a short secret can't be brute-forced from its fingerprint. Fingerprints change when the DEK rotates.
- **File MAC:** `HMAC-SHA256(mac_key, M)`, where M is length-prefixed (4-byte big-endian length before each field):
  - the label `"muster-env-v1:mac"`
  - the version, env, revision and number of keys
  - then, for each key in sorted order: key, ciphertext, fingerprint

  Adding, removing, reordering or editing any of these fails the MAC.
  Recipients are not covered by the MAC: a tampered entry only breaks that recipient's own unwrap,
  and adding a recipient needs the DEK.
- **DEK wrap (`hybrid-x25519-mlkem768`), per recipient (X25519 public key `R_x`, ML-KEM-768 key `R_ek`):**
  1. Generate an ephemeral X25519 key `e`.
     Compute `ss_ecdh = X25519(e, R_x)`; an all-zero result (low-order point) is rejected.
  2. Compute `(ss_pq, ct) = ML-KEM-768.Encaps(R_ek)`.
  3. `T = SHA-256(lp(SuiteName) || lp(e_pub) || lp(R_x) || lp(R_ek) || lp(ct))`, where
     `SuiteName = "muster-env-v1/X25519+MLKEM768/HKDF-SHA256/ChaCha20Poly1305"`.
  4. `kek = HKDF-Expand(HKDF-Extract(salt=T, ikm=ss_ecdh || ss_pq), "muster-env-v1:wrap", 32)`.
  5. `wrapped_dek = ChaCha20-Poly1305(kek, nonce=0^12, DEK, aad="muster-env-v1:dek|" + env + "|" + id)`.
     A fixed nonce is safe because the kek is new for every wrap.
  6. Ephemeral secrets, shared secrets and the kek are cleared after use.

  The labels are separate from E2E v2's (`muster-e2e-v2…`), so the same agent key could serve both protocols
  without the two yielding related secrets (Phase 2).

## Keys

- **Public key:** `mstpub1…` = Bech32(X25519 public || ML-KEM-768 encapsulation key), 1216 bytes.
- **Secret key:** `mstsec1…` = Bech32(X25519 private || ML-KEM-768 seed), 96 bytes.
- **Recovery key:** `mstrec1…` holds the same material as a secret key, under another prefix.
- **Bech32:** BIP-173 with no length limit, the way `age` does it. The checksum catches typos.
- **Fingerprint:** the first 16 bytes of SHA-256 over the raw public key, in grouped hex.
- **Key files:** text files (comment lines start with `#`) with mode 0600. `muster-crypt` refuses group- or
  world-readable key files. `keygen` never overwrites an existing file. The public key is written next to it as `.pub`.

## Adding, removing and rotating recipients

- **Adding** wraps the existing DEK to the new key. Ciphertexts don't change.
- **Removing** a recipient, or asking to rotate, generates a new DEK, re-encrypts every value and re-wraps it
  to the remaining recipients. A removed recipient can't read anything written afterwards.
  The values they could read before still need rotating at their source.

## `muster-crypt` CLI contract

These rules are stable:

- **Secrets:** secret values and private keys are never accepted in argv. Requests come as JSON on stdin,
  results go to stdout as one JSON object, and messages go to stderr.
- **Keys:** private keys come from `--key FILE` (repeatable) and `$MUSTER_ENV_KEY`, which holds one or more
  `mstsec1`/`mstrec1` keys separated by whitespace. With neither, every `*.key` in `$MUSTER_ENV_KEY_DIR`
  (default `~/.muster/env-keys`) is tried.
- **Errors:** on failure, `{"ok":false,"error":"…","code":"usage|no_key|integrity|error"}` with exit code
  2, 3, 4 or 1 respectively.

| Command | stdin | stdout (`ok:true` plus) |
|---|---|---|
| `version` | – | `version`, `format`, `suite` |
| `keygen --out F [--kind dev\|ci\|recovery] [--comment C]` | – | `public`, `fingerprint`, `kind`, `file` |
| `keygen --print-secret [--kind ci\|recovery]` | – | also `secret` (shown once, for CI or offline storage) |
| `pubkey [--key F]` | – | `public`, `fingerprint`, `keys[]` |
| `inspect-key` | `{"public"}` | `public`, `fingerprint`, `kind` |
| `init --file F` | `{"env","recipients":[{"id","public"}],"actor"}` | `env`, `revision`, `recipients[]` |
| `set --file F [--key K]…` | `{"set":{K:V},"unset":[K],"actor"}` | `env`, `revision`, `changed[]`, `removed[]`, `fingerprints{}` |
| `decrypt --file F [--key K]… [--only A,B]` | – | `env`, `revision`, `values{}`, `fingerprints{}` |
| `verify --file F [--key K]… [--no-decrypt]` | – | `env`, `revision`, `keys[]`, `recipients[]`, `decrypted` |
| `recipients --file F [--key K]…` | `{"recipients":[…],"rotate":bool,"actor"}` | `added[]`, `removed[]`, `rotated`, `recipients[]` |

Files are written atomically: a temp file in the same directory, then fsync, then rename.

## Not in v1 (yet)

- A classical `x25519` recipient kind (for age or ssh-ed25519 keys).
- A git merge driver for concurrent edits to one secrets file.
- Server recipients built from a `muster-agent`'s pinned identity keys (Phase 2).
- An OS keychain store for developer keys.
- A passphrase-encrypted key file.
