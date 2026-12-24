package main

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
)

// storeConfig writes a configuration with [store] dir and the given
// [store.key] lines.
func storeConfig(t *testing.T, base, key string) string {
	t.Helper()
	pw := filepath.Join(base, "bind_password")
	if err := os.WriteFile(pw, []byte("svc-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`
[upstream.ad]
servers = ["ldaps://dc1.example.org:636"]
bind_dn = "CN=svc,DC=example,DC=org"
bind_password_file = %q

[profile.app]
listen = ["127.0.0.1:1636"]
transport = "ldap+starttls"
upstream = "ad"
virtual_base = "ou=app,dc=aldap"
bases = ["OU=People,DC=example,DC=org"]
[profile.app.attrs]
allow = ["sAMAccountName", "mail"]

[store]
dir = %q
%s`, pw, filepath.Join(base, "store"), key)
	p := filepath.Join(base, "aldap.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func halfOf(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.ParseHalf(b)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// opens reports whether the two half files open the store in dir.
func opens(t *testing.T, dir, p1, p2 string) bool {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	return st.Unlock(halfOf(t, p1), halfOf(t, p2)) == nil
}

// TestStoreInit_Rekey covers TESTING.md 51 and 56: init creates the store
// and two half files without overwriting anything; rekey writes new files
// and only the new halves open the store.
func TestStoreInit_Rekey(t *testing.T) {
	base := t.TempDir()
	cfg := storeConfig(t, base, "")
	secrets := filepath.Join(base, "secrets")
	r := runApp(t, "", false, "store", "init", "--dir", secrets, "--config", cfg)
	if r.code != 3 {
		t.Fatalf("init without --yes: %+v", r)
	}
	r = runApp(t, "", false, "store", "init", "--dir", secrets, "--config", cfg, "--yes")
	if r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	p1, p2 := filepath.Join(secrets, "store_half1"), filepath.Join(secrets, "store_half2")
	for _, want := range []string{"created " + p1, "created " + p2, fmt.Sprintf("half1_file = %q", p1), fmt.Sprintf("half2_file = %q", p2), "separate safe place"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("init output lacks %q:\n%s", want, r.stdout)
		}
	}
	if mode(t, secrets) != 0o700 || mode(t, p1) != 0o600 || mode(t, p2) != 0o600 {
		t.Fatalf("modes %v %v %v", mode(t, secrets), mode(t, p1), mode(t, p2))
	}
	first, _ := os.ReadFile(p1)
	second, _ := os.ReadFile(p2)
	for _, half := range [][]byte{first, second} {
		if strings.Contains(r.stdout+r.stderr, strings.TrimSpace(string(half))) {
			t.Fatal("init printed a key half")
		}
	}
	r = runApp(t, "", false, "store", "init", "--dir", secrets, "--config", cfg, "--yes")
	if r.code != 1 || !strings.Contains(r.stderr, "exists") {
		t.Fatalf("second init: %+v", r)
	}
	if again, _ := os.ReadFile(p1); !bytes.Equal(first, again) {
		t.Fatal("init replaced a key file")
	}
	// The halves of another store directory are refused too.
	other := filepath.Join(base, "other")
	r = runApp(t, "", false, "store", "init", "--dir", other, "--config", cfg, "--yes")
	if r.code != 1 || !strings.Contains(r.stderr, "already") {
		t.Fatalf("init over an existing store: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(other, "store_half1")); !os.IsNotExist(err) {
		t.Fatalf("a refused init left a file: %v", err)
	}
	if r := runApp(t, "", false, "store", "init", "--config", cfg, "--yes"); r.code != 2 {
		t.Fatalf("init without --dir: %+v", r)
	}
	storeDir := filepath.Join(base, "store")
	if !opens(t, storeDir, p1, p2) {
		t.Fatal("the new halves do not open the store")
	}

	cfg = storeConfig(t, base, fmt.Sprintf("[store.key]\nhalf1_file = %q\nhalf2_file = %q\n", p1, p2))
	held, err := store.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	r = runApp(t, "", false, "store", "rekey", "--dir", secrets, "--config", cfg, "--yes")
	_ = held.Close()
	if r.code != 1 || !strings.Contains(r.stderr, "stop aldap first") {
		t.Fatalf("rekey of a store in use: %+v", r)
	}
	r = runApp(t, "", false, "store", "rekey", "--dir", secrets, "--config", cfg, "--yes")
	if r.code != 0 {
		t.Fatalf("rekey: %+v", r)
	}
	n1, n2 := filepath.Join(secrets, "store_half1-20261023T120000Z"), filepath.Join(secrets, "store_half2-20261023T120000Z")
	for _, want := range []string{"created " + n1, "created " + n2, "store re-keyed", fmt.Sprintf("half2_file = %q", n2)} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("rekey output lacks %q:\n%s", want, r.stdout)
		}
	}
	if mode(t, n1) != 0o600 || mode(t, n2) != 0o600 {
		t.Fatal("new key files are not 0600")
	}
	if opens(t, storeDir, p1, p2) || !opens(t, storeDir, n1, n2) {
		t.Fatal("rekey did not replace the key")
	}
	// The same second never overwrites the files just written.
	cfg = storeConfig(t, base, fmt.Sprintf("[store.key]\nhalf1_file = %q\nhalf2_file = %q\n", n1, n2))
	if r := runApp(t, "", false, "store", "rekey", "--dir", secrets, "--config", cfg, "--yes"); r.code != 1 || !strings.Contains(r.stderr, "never overwritten") {
		t.Fatalf("rekey over existing files: %+v", r)
	}
	if !opens(t, storeDir, n1, n2) {
		t.Fatal("a refused rekey changed the key")
	}
}

// TestStoreRekey_KeyholderHalf: with the second half in a Keyholder only
// the first half is new, and reading the old one costs one release.
func TestStoreRekey_KeyholderHalf(t *testing.T) {
	base := t.TempDir()
	secrets := filepath.Join(base, "secrets")
	if r := runApp(t, "", false, "store", "init", "--dir", secrets, "--config", storeConfig(t, base, ""), "--yes"); r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	p1, p2 := filepath.Join(secrets, "store_half1"), filepath.Join(secrets, "store_half2")
	half2Text, _ := os.ReadFile(p2)
	key := bytes.Repeat([]byte{7}, 32)
	keyFile := filepath.Join(secrets, "keyholder_key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := khtest.Start(t, "slot-01", key, half2Text)
	t.Cleanup(srv.Close)
	cfg := storeConfig(t, base, fmt.Sprintf("[store.key]\nhalf1_file = %q\n[store.key.keyholder]\nurl = %q\nid = \"slot-01\"\nkey_file = %q\nfingerprint = %q\n",
		p1, srv.URL(), keyFile, srv.FingerprintHex()))
	r := runApp(t, "", false, "store", "rekey", "--dir", secrets, "--config", cfg, "--yes")
	if r.code != 0 {
		t.Fatalf("rekey: %+v", r)
	}
	n1 := filepath.Join(secrets, "store_half1-20261023T120000Z")
	if strings.Contains(r.stdout, "half2_file") || srv.Releases() != 1 {
		t.Fatalf("rekey output or releases (%d):\n%s", srv.Releases(), r.stdout)
	}
	if _, err := os.Stat(filepath.Join(secrets, "store_half2-20261023T120000Z")); !os.IsNotExist(err) {
		t.Fatal("a second half file was written for a Keyholder half")
	}
	if !opens(t, filepath.Join(base, "store"), n1, p2) {
		t.Fatal("the new first half with the Keyholder half does not open the store")
	}
	srv.SetMode(khtest.Refuse)
	if r := runApp(t, "", false, "store", "rekey", "--dir", secrets, "--config", storeConfig(t, base, fmt.Sprintf(
		"[store.key]\nhalf1_file = %q\n[store.key.keyholder]\nurl = %q\nid = \"slot-01\"\nkey_file = %q\nfingerprint = %q\n",
		n1, srv.URL(), keyFile, srv.FingerprintHex())), "--yes"); r.code != 1 {
		t.Fatalf("rekey with a refusing Keyholder: %+v", r)
	}
}

// TestStoreKeyholderSlot: the slot key file and the Keyholder settings for
// the second half of the configuration.
func TestStoreKeyholderSlot(t *testing.T) {
	base := t.TempDir()
	secrets := filepath.Join(base, "secrets")
	if r := runApp(t, "", false, "store", "init", "--dir", secrets, "--config", storeConfig(t, base, ""), "--yes"); r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	p1, p2 := filepath.Join(secrets, "store_half1"), filepath.Join(secrets, "store_half2")
	cfg := storeConfig(t, base, fmt.Sprintf("[store.key]\nhalf1_file = %q\nhalf2_file = %q\n", p1, p2))
	kh := filepath.Join(base, "kh")
	r := runApp(t, "", false, "store", "keyholder-slot", "--dir", kh, "--config", cfg)
	if r.code != 0 {
		t.Fatalf("slot: %+v", r)
	}
	keyFile := filepath.Join(kh, "keyholder_key")
	id := regexp.MustCompile(`(?m)^KH_ID_n=([A-Za-z0-9]{16})$`).FindStringSubmatch(r.stdout)
	if id == nil {
		t.Fatalf("no slot id:\n%s", r.stdout)
	}
	for _, want := range []string{"KH_KEY_n_FILE=" + keyFile, "KH_SECRET_n_FILE=" + p2, fmt.Sprintf("id = %q", id[1]), fmt.Sprintf("key_file = %q", keyFile),
		"aldapctl reload", "remove " + p2} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("slot output lacks %q:\n%s", want, r.stdout)
		}
	}
	text, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text))); err != nil || len(raw) != 32 || mode(t, keyFile) != 0o600 {
		t.Fatalf("slot key: %d bytes, %v, %v", len(raw), err, mode(t, keyFile))
	}
	if strings.Contains(r.stdout+r.stderr, strings.TrimSpace(string(text))) {
		t.Fatal("the slot key was printed")
	}
	r2 := runApp(t, "", false, "store", "keyholder-slot", "--dir", kh, "--config", cfg)
	if r2.code != 1 || !strings.Contains(r2.stderr, "never overwritten") {
		t.Fatalf("second slot: %+v", r2)
	}
	if again, _ := os.ReadFile(keyFile); !bytes.Equal(text, again) {
		t.Fatal("the slot key was replaced")
	}
	ids := map[string]bool{}
	for range 50 {
		v, err := slotID()
		if err != nil || len(v) != keyholderIDLen || !regexp.MustCompile(`^[A-Za-z0-9]+$`).MatchString(v) {
			t.Fatalf("slot id %q, %v", v, err)
		}
		ids[v] = true
	}
	if len(ids) != 50 {
		t.Fatal("slot ids repeat")
	}
}

// storeAPI is a stand-in for the store and block endpoints.
type storeAPI struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []recorded
	backup []byte
	// mode is server.mode of GET /v1/store (default vault).
	mode string
}

func newStoreAPI(t *testing.T) *storeAPI {
	t.Helper()
	a := &storeAPI{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.reqs = append(a.reqs, recorded{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), string(body)})
		backup, mode := a.backup, a.mode
		a.mu.Unlock()
		if mode == "" {
			mode = "vault"
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/store":
			_, _ = io.WriteString(w, `{"mode":"`+mode+`","configured":true,"state":"locked","reason":"keyholder_refused","half2":"keyholder","schema":1,"blocks":2}`)
		case "POST /v1/store/unlock":
			_, _ = io.WriteString(w, `{"mode":"vault","configured":true,"state":"unlocked","half2":"keyholder","schema":1,"blocks":2}`)
		case "GET /v1/store/backup":
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(backup)
		case "POST /v1/store/backup":
			if mode == "recent" {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":"a copy was taken less than a minute ago: wait a minute","code":"backup_recent"}`)
				return
			}
			_, _ = io.WriteString(w, `{"file":"aldap-store-20261220T090000Z.tar","taken":"2026-12-20T09:00:00Z","bytes":4096}`)
		case "GET /v1/blocks":
			_, _ = io.WriteString(w, `[{"account":"alice.adams","key":"0000000000000000000000000000000a","upstream":"ad","reason":"left the\ncompany","by":"admin","source":"cli","created":"2026-10-23T11:00:00Z","until":null},
				{"account":"bob.brown","key":"0000000000000000000000000000000b","upstream":"ad","reason":"leave","by":"ops","source":"api","created":"2026-10-23T11:30:00Z","until":"2026-10-24T11:30:00Z"},
				{"account":"","key":"0000000000000000000000000000000c","upstream":"","reason":"","by":"insigno","source":"restore","created":"2026-10-23T11:40:00Z","until":null}]`)
		case "POST /v1/blocks":
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"account": req["account"], "key": "00", "reason": req["reason"], "by": "ipc", "source": "cli", "created": "2026-10-23T12:00:00Z", "until": req["until"]})
		default:
			if strings.HasPrefix(r.URL.Path, "/v1/blocks/") && r.Method == http.MethodDelete {
				if strings.Contains(r.URL.Path, "nobody") {
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"error":"not found","code":"not_found"}`)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *storeAPI) run(t *testing.T, args ...string) cliResult {
	t.Helper()
	return runApp(t, "", false, append([]string{"--url", a.srv.URL, "--token-file", tokenFile(t)}, args...)...)
}

func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestStoreBackup: the copy is written only complete, 0600, and never
// over an existing file without --force (TESTING.md 55).
func TestStoreBackup(t *testing.T) {
	a := newStoreAPI(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "vault.tar")
	if r := a.run(t, "store", "backup"); r.code != 2 {
		t.Fatalf("without --out: %+v", r)
	}
	good := tarOf(t, map[string]string{store.VaultFile: strings.Repeat("bolt data ", 1000)})
	cases := []struct {
		name string
		body []byte
		args []string
		code int
	}{
		{"no vault.db", tarOf(t, map[string]string{"other": "x"}), nil, 1},
		{"truncated", good[:4000], nil, 1},
		{"complete", good, nil, 0},
		{"exists", good, nil, 1},
		{"force", good, []string{"--force"}, 0},
	}
	for _, c := range cases {
		a.mu.Lock()
		a.backup = c.body
		a.mu.Unlock()
		r := a.run(t, append([]string{"store", "backup", "--out", out}, c.args...)...)
		if r.code != c.code {
			t.Fatalf("%s: %+v", c.name, r)
		}
		if _, err := os.Stat(out + ".partial"); !os.IsNotExist(err) {
			t.Fatalf("%s: the partial copy was left", c.name)
		}
		_, err := os.Stat(out)
		if exists := err == nil; exists != (c.name != "no vault.db" && c.name != "truncated") {
			t.Fatalf("%s: output exists = %v", c.name, exists)
		}
	}
	if mode(t, out) != 0o600 {
		t.Fatalf("backup mode %v", mode(t, out))
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, good) {
		t.Fatal("backup content differs")
	}
}

// TestStoreBackup_Standalone: in standalone mode a copy without
// directory.db is refused: it would not bring the own directory back.
func TestStoreBackup_Standalone(t *testing.T) {
	a := newStoreAPI(t)
	a.mode = "standalone"
	out := filepath.Join(t.TempDir(), "store.tar")
	a.backup = tarOf(t, map[string]string{store.VaultFile: "v", store.ReplicaFile: "r"})
	if r := a.run(t, "store", "backup", "--out", out); r.code != 1 || !strings.Contains(r.stderr, "holds no "+store.DirectoryFile) {
		t.Fatalf("without directory.db: %+v", r)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("a copy without directory.db was kept")
	}
	a.mu.Lock()
	a.backup = tarOf(t, map[string]string{store.VaultFile: "v", store.DirectoryFile: "d"})
	a.mu.Unlock()
	if r := a.run(t, "store", "backup", "--out", out); r.code != 0 {
		t.Fatalf("with directory.db: %+v", r)
	}
}

// TestStoreAndBlockCommands: store status/unlock, blocks, user block and
// user unblock talk to the API and print no key.
func TestStoreAndBlockCommands(t *testing.T) {
	a := newStoreAPI(t)
	r := a.run(t, "store", "status")
	if r.code != 0 || r.stdout != "mode vault  store: locked (keyholder_refused)  second half: keyholder  schema 1  blocks 2  administrators 0\nscheduled copies: off\n" {
		t.Fatalf("status: %+v", r)
	}
	if r := a.run(t, "store", "unlock"); r.code != 3 || !strings.Contains(r.stderr, "daily limit") {
		t.Fatalf("unlock without --yes: %+v", r)
	}
	if r := a.run(t, "store", "unlock", "--yes"); r.code != 0 || !strings.Contains(r.stdout, "store: unlocked") {
		t.Fatalf("unlock: %+v", r)
	}
	if r := a.run(t, "store", "backup-now"); r.code != 3 || !strings.Contains(r.stderr, "keep") {
		t.Fatalf("backup-now without --yes: %+v", r)
	}
	if r := a.run(t, "store", "backup-now", "--yes"); r.code != 0 || r.stdout != "copy aldap-store-20261220T090000Z.tar written, 4096 bytes\n" {
		t.Fatalf("backup-now: %+v", r)
	}
	a.mu.Lock()
	a.mode = "recent"
	a.mu.Unlock()
	if r := a.run(t, "store", "backup-now", "--yes"); r.code != 1 || !strings.Contains(r.stderr, "less than a minute") {
		t.Fatalf("backup-now a moment later: %+v", r)
	}
	a.mu.Lock()
	a.mode = ""
	a.mu.Unlock()
	r = a.run(t, "blocks")
	if r.code != 0 || !strings.Contains(r.stdout, "left the company") || !strings.Contains(r.stdout, "2026-10-24") || strings.Contains(r.stdout, "000000000a") {
		t.Fatalf("blocks: %+v", r)
	}
	// Without a name the key stands for the account.
	if !regexp.MustCompile(`(?m)^0+c +- .* insigno +restore +-$`).MatchString(r.stdout) {
		t.Errorf("a block that outlived a restore: %s", r.stdout)
	}
	if r := a.run(t, "user", "block", "alice.adams", "--yes"); r.code != 2 {
		t.Fatalf("block without --reason: %+v", r)
	}
	if r := a.run(t, "user", "block", "alice.adams", "--reason", "x", "--for", "-1h", "--yes"); r.code != 2 {
		t.Fatalf("block with a negative --for: %+v", r)
	}
	if r := a.run(t, "user", "block", `TEST\alice.adams`, "--reason", "left", "--yes"); r.code != 0 || r.stdout != "blocked TEST\\alice.adams\n" {
		t.Fatalf("block: %+v", r)
	}
	if r := a.run(t, "user", "block", "bob.brown", "--reason", "leave", "--for", "24h", "--yes"); r.code != 0 || !strings.Contains(r.stdout, "until") {
		t.Fatalf("timed block: %+v", r)
	}
	if r := a.run(t, "user", "unblock", "alice.adams/x", "--yes"); r.code != 0 {
		t.Fatalf("unblock: %+v", r)
	}
	if r := a.run(t, "user", "unblock", "nobody", "--yes"); r.code != 1 {
		t.Fatalf("unblock of an unknown account: %+v", r)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var posts, deletes []recorded
	for _, q := range a.reqs {
		switch q.method {
		case http.MethodPost:
			if q.path == "/v1/blocks" {
				posts = append(posts, q)
			}
		case http.MethodDelete:
			deletes = append(deletes, q)
		}
	}
	if len(posts) != 2 || !strings.Contains(posts[0].body, `"until":null`) || !strings.Contains(posts[1].body, `"until":"2026-10-24T12:00:00Z"`) {
		t.Fatalf("block requests: %+v", posts)
	}
	if len(deletes) != 2 || deletes[0].path != "/v1/blocks/alice.adams%2Fx" {
		t.Fatalf("unblock requests: %+v", deletes)
	}
}

// TestStoreStatus_CopiesOfTheFuture: copies named with a time to come are
// told apart from the last successful one.
func TestStoreStatus_CopiesOfTheFuture(t *testing.T) {
	var out bytes.Buffer
	writeStoreBackup(&out, &storeBackupView{Every: "24h", Keep: 7, Stale: true, Ahead: 2})
	if got := out.String(); !strings.Contains(got, "last successful: none yet") || !strings.Contains(got, "WARNING: 2 copies are named with a time after the clock of the server") {
		t.Errorf("%s", got)
	}
	out.Reset()
	writeStoreBackup(&out, &storeBackupView{Every: "24h", Keep: 7})
	if got := out.String(); strings.Contains(got, "WARNING") {
		t.Errorf("%s", got)
	}
}
