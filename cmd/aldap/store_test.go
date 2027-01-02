package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

// storeKeys is an initialized store with its key files.
type storeKeys struct {
	dir          string // store.dir
	half1, half2 string // key half files
	text1, text2 []byte // their content
	khKey        string // Keyholder slot key file
	khKeyText    []byte
}

func newStoreKeys(t *testing.T) *storeKeys {
	t.Helper()
	base := t.TempDir()
	k := &storeKeys{dir: filepath.Join(base, "store")}
	secrets := filepath.Join(base, "secrets")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	var raws [2][]byte
	for i, p := range []*string{&k.half1, &k.half2} {
		text, err := store.NewHalf()
		if err != nil {
			t.Fatal(err)
		}
		*p = filepath.Join(secrets, fmt.Sprintf("store_half%d", i+1))
		if err := os.WriteFile(*p, text, 0o600); err != nil {
			t.Fatal(err)
		}
		if raws[i], err = store.ParseHalf(text); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			k.text1 = text
		} else {
			k.text2 = text
		}
	}
	if err := store.Init(k.dir, raws[0], raws[1]); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x5a}, 32)
	k.khKeyText = []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	k.khKey = filepath.Join(secrets, "keyholder_key")
	if err := os.WriteFile(k.khKey, k.khKeyText, 0o600); err != nil {
		t.Fatal(err)
	}
	return k
}

// stdoutTOML writes the events to the standard output, which is off by
// default with [store]: many tests read them there.
const stdoutTOML = "\n[events.stdout]\nenabled = true\ndata_location = \"own\"\n"

// fileTOML is [store] with both halves in files.
func (k *storeKeys) fileTOML() string {
	return stdoutTOML + fmt.Sprintf("\n[store]\ndir = %q\n[store.key]\nhalf1_file = %q\nhalf2_file = %q\n", k.dir, k.half1, k.half2)
}

// keyholderTOML is [store] with the second half in a Keyholder.
func (k *storeKeys) keyholderTOML(srv *khtest.Server, timeout string) string {
	return stdoutTOML + fmt.Sprintf("\n[store]\ndir = %q\n[store.key]\nhalf1_file = %q\n[store.key.keyholder]\nurl = %q\nid = \"slot-01\"\nkey_file = %q\nfingerprint = %q\ntimeout = %q\n",
		k.dir, k.half1, srv.URL(), k.khKey, srv.FingerprintHex(), timeout)
}

// keyholder starts a stand-in Keyholder that releases the second half.
func (k *storeKeys) keyholder(t *testing.T) *khtest.Server {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(k.khKeyText)))
	if err != nil {
		t.Fatal(err)
	}
	srv := khtest.Start(t, "slot-01", key, k.text2)
	t.Cleanup(srv.Close)
	return srv
}

// block sets a block directly in a stopped store.
func (k *storeKeys) block(t *testing.T, b dirstate.Block) {
	t.Helper()
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	h1, _ := store.ParseHalf(k.text1)
	h2, _ := store.ParseHalf(k.text2)
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	bl := dirstate.New(st, dirstate.Options{Logger: slog.New(slog.DiscardHandler)})
	if err := bl.Load(); err != nil {
		t.Fatal(err)
	}
	if err := bl.Set(b); err != nil {
		t.Fatal(err)
	}
}

func (r *running) controller() *controller {
	return newController(r.path, true, daemonOptions{Secrets: secret.Default, State: r.d.state}, r.d)
}

// userBind binds over the ldaps profile (auth = upstream unless changed).
func (r *running) userBind(t *testing.T, name, pw string) error {
	t.Helper()
	c := r.ldaps(t)
	defer func() { _ = c.Close() }()
	return c.Bind(name, pw)
}

// plainBind binds over the StartTLS profile.
func (r *running) plainBind(t *testing.T, name, pw string) error {
	t.Helper()
	c := r.plain(t)
	defer func() { _ = c.Close() }()
	if err := c.StartTLS(r.tlsConfig(t)); err != nil {
		t.Fatalf("starttls: %v", err)
	}
	return c.Bind(name, pw)
}

// vaultMode runs the daemon of the test in server.mode = vault, without
// a list of breached passwords and with the lowest hash costs.
func vaultMode(t *testing.T) {
	t.Helper()
	t.Setenv("ALDAP_SERVER_MODE", "vault")
	t.Setenv("ALDAP_VAULT_POLICY_BREACHED_CHECK", "off")
	t.Setenv("ALDAP_VAULT_HASH_MEMORY", "19MiB")
	t.Setenv("ALDAP_VAULT_HASH_TIME", "2")
}

// copySynced reports whether the directory copy of a profile is in force.
func copySynced(ctl *controller, profile string) bool {
	for _, s := range ctl.Replicas() {
		if s.Profile == profile {
			return s.Synced
		}
	}
	return false
}

// rewrite changes the configuration file with edit.
func (r *running) rewrite(t *testing.T, edit func(string) string) {
	t.Helper()
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, []byte(edit(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
}

// reloadWith rewrites the configuration file with edit and reloads.
func (r *running) reloadWith(t *testing.T, edit func(string) string) {
	t.Helper()
	r.rewrite(t, edit)
	o := r.d.opts
	o.State = r.d.state
	next, err := reload(context.Background(), r.d, r.path, true, o, nil)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, r.logs.String())
	}
	r.d = next
	t.Cleanup(next.stop)
}

func ldapCode(err error) uint16 {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode
	}
	return 0
}

// storeEvents returns the store and block events of the log, each checked
// against docs/events.schema.json.
func storeEvents(t *testing.T, logs string) []map[string]any {
	t.Helper()
	s, err := schematest.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, `"schema":"aldap.event.v1"`) {
			continue
		}
		var doc map[string]any
		if json.Unmarshal([]byte(line), &doc) != nil {
			continue
		}
		switch doc["event"] {
		case "store_locked", "store_unlocked", "local_block_set", "local_block_removed", "bind_fail", "store_keys_migrated",
			"store_backup_done", "store_backup_failed", "store_backup_downloaded",
			"privacy_seal_failed", "privacy_log_mismatch", "log_mismatch", "log_records_lost":
			var v any
			_ = json.Unmarshal([]byte(line), &v)
			if errs := s.Validate(v); len(errs) > 0 {
				t.Errorf("event violates the schema: %v\n%s", errs, line)
			}
			out = append(out, doc)
		}
	}
	return out
}

func hasEvent(evs []map[string]any, kind, reason string) bool {
	for _, e := range evs {
		if e["event"] != kind {
			continue
		}
		if data, ok := e["data"].(map[string]any); ok && data["reason"] == reason {
			return true
		}
		if e["reason"] == reason {
			return true
		}
	}
	return false
}

// TestProxyModeNoStore (TESTING.md 50): without [store] the store is
// neither created nor opened, also across reloads; adding [store] needs a
// restart.
func TestProxyModeNoStore(t *testing.T) {
	calls := 0
	orig := openStore
	openStore = func(dir string) (*store.Store, error) {
		calls++
		return orig(dir)
	}
	t.Cleanup(func() { openStore = orig })
	r := startDaemon(t, "")
	if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	ctl := r.controller()
	if st := ctl.StoreStatus(); st.State != api.StoreNone || st.Configured || st.Mode != "proxy" {
		t.Fatalf("status = %+v", st)
	}
	if _, err := ctl.Blocks(); !errors.Is(err, api.ErrNoStore) {
		t.Fatalf("blocks = %v", err)
	}
	o := daemonOptions{LogOut: r.logs, EventsOut: r.logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test", State: r.d.state}
	next, err := reload(context.Background(), r.d, r.path, true, o, nil)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	t.Cleanup(next.stop)
	// Adding [store] on a reload is refused before the store is touched.
	k := newStoreKeys(t)
	body, _ := os.ReadFile(r.path)
	if err := os.WriteFile(r.path, append(body, k.fileTOML()...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reload(context.Background(), next, r.path, true, o, nil); err == nil || !strings.Contains(err.Error(), "needs a restart") {
		t.Fatalf("reload adding [store]: %v", err)
	}
	if calls != 0 || next.state.vault != nil {
		t.Fatalf("store opened %d times", calls)
	}
}

// TestStore_FileHalvesAndBlocks covers TESTING.md 52, 60 and 61 through
// the daemon: blocks hold across a restart, a second process fails, a
// block hides the account and expires.
func TestStore_FileHalvesAndBlocks(t *testing.T) {
	k := newStoreKeys(t)
	r := startDaemon(t, k.fileTOML())
	ctl := r.controller()
	if st := ctl.StoreStatus(); st.State != api.StoreUnlocked || st.Half2 != "file" {
		t.Fatalf("status = %+v", st)
	}
	ctx := context.Background()
	b, err := ctl.BlockSet(ctx, api.BlockRequest{Account: `TEST\alice.adams`, Reason: "left the company"}, "admin", api.BlockSourceCLI, "admin")
	if err != nil || b.Account != "alice.adams" || b.Upstream != "ad" || len(b.Key) != 32 {
		t.Fatalf("block = %+v, %v", b, err)
	}
	if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: "alice.adams@test.aldap", Reason: "again"}, "admin", "cli", "admin"); !errors.Is(err, api.ErrExists) {
		t.Fatalf("second block = %v", err)
	}
	for _, c := range []struct {
		name string
		want error
	}{{"nobody", api.ErrNotFound}, {"", api.ErrBadRequest}, {"cn=x,dc=nowhere", api.ErrNotFound}} {
		if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: c.name, Reason: "r"}, "admin", "cli", "admin"); !errors.Is(err, c.want) {
			t.Errorf("block %q = %v, want %v", c.name, err, c.want)
		}
	}
	// The directory has the account enabled; the block wins (61).
	if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("blocked bind: %v", err)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); err != nil {
		t.Fatalf("bob: %v", err)
	}
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	for _, e := range search(t, c, tUsersDN, "(objectClass=*)", "uid").Entries {
		if strings.Contains(e.DN, "alice") {
			t.Fatalf("blocked account in search: %s", e.DN)
		}
	}
	list, err := ctl.Blocks()
	if err != nil || len(list) != 1 || list[0].Reason != "left the company" || list[0].Source != "cli" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	// A restart keeps the block; a second process on the store fails.
	if _, err := loadDaemon(r.path, true, daemonOptions{LogOut: &safeBuffer{}, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"}); err == nil ||
		!errors.Is(err, store.ErrInUse) {
		t.Fatalf("second process: %v", err)
	}
	r.d.stop()
	r.d.state.close()
	r2 := restart(t, r)
	ctl = r2.controller()
	if list, err := ctl.Blocks(); err != nil || len(list) != 1 {
		t.Fatalf("after restart: %+v, %v", list, err)
	}
	if err := r2.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("blocked after restart: %v", err)
	}
	if err := ctl.BlockRemove(ctx, "alice.adams", "admin", "cli", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r2.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatalf("after unblock: %v", err)
	}
	if err := ctl.BlockRemove(ctx, "alice.adams", "admin", "cli", "admin"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("second remove: %v", err)
	}
	// A block with an end lets the account in once it has passed (61).
	until := time.Now().Add(1500 * time.Millisecond)
	if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: "alice.adams", Reason: "short", Until: &until}, "admin", "cli", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r2.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("timed block: %v", err)
	}
	time.Sleep(time.Until(until) + 100*time.Millisecond)
	if err := r2.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatalf("after the end of the block: %v", err)
	}
	r2.d.state.vault.sweep(time.Now().Add(time.Hour))
	// The event, not the log line written before it.
	waitFor(t, func() bool { return strings.Contains(r2.logs.String(), `"source":"expiry","until"`) })
	evs := storeEvents(t, r.logs.String()+r2.logs.String())
	for _, want := range []struct{ kind, reason string }{
		{"local_block_set", "left the company"}, {"local_block_removed", "left the company"}, {"local_block_removed", "short"}, {"bind_fail", "blocked_local"},
	} {
		if !hasEvent(evs, want.kind, want.reason) {
			t.Errorf("no %s %s event", want.kind, want.reason)
		}
	}
}

// restart builds and starts the configuration of r again (same ports).
func restart(t *testing.T, r *running) *running {
	t.Helper()
	logs := &safeBuffer{}
	// The ports are those of the first run. While the daemon is down the
	// kernel may lend one of them to a connection of another test process
	// for a moment: the start is repeated until the port is free again.
	var d *daemon
	for attempt := 0; ; attempt++ {
		var err error
		d, err = loadDaemon(r.path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"})
		if err != nil {
			t.Fatalf("restart: %v", err)
		}
		if err = d.start(context.Background()); err == nil {
			break
		}
		d.stop()
		d.state.close()
		if attempt >= 40 || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("start: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Cleanup(func() {
		d.stop()
		d.state.close()
	})
	r2 := *r
	r2.d, r2.logs = d, logs
	return &r2
}

// TestStore_KeyholderUnavailable is TESTING.md 57 and 58: a refusal is
// not retried and locks the store; an auth = "local" profile answers
// unavailable, an upstream profile works and the ALDAP blocks hold; store
// unlock opens the store.
func TestStore_KeyholderUnavailable(t *testing.T) {
	k := newStoreKeys(t)
	// The identifiers of the fixture are the same every time.
	key := (&running{dc: testdir.StartFixture(t)}).keyOf(t, "ad", bobDN)
	k.block(t, dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "on leave"})
	srv := k.keyholder(t)
	srv.SetMode(khtest.Refuse)
	vaultMode(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), "auth = \"local\"\ncache.mode = \"replica\"\n")
	ctl := r.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
	time.Sleep(200 * time.Millisecond)
	if n := srv.Requests(); n != 1 {
		t.Fatalf("a refusal was retried: %d requests", n)
	}
	if st := ctl.StoreStatus(); st.State != api.StoreLocked || st.Half2 != "keyholder" || st.Mode != "vault" || st.Blocks != 1 {
		t.Fatalf("status = %+v", st)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultUnavailable {
		t.Fatalf("local profile while locked: %v", err)
	}
	if err := r.plainBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatalf("upstream profile while locked: %v", err)
	}
	// The block of bob holds although its record cannot be read yet.
	if err := r.plainBind(t, "bob.brown@test.aldap", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("blocked account while locked: %v", err)
	}
	if _, err := ctl.Blocks(); !errors.Is(err, api.ErrStoreLocked) {
		t.Fatalf("list while locked: %v", err)
	}
	if _, err := ctl.StoreUnlock(context.Background()); !errors.Is(err, api.ErrUnavailable) {
		t.Fatalf("unlock refused: %v", err)
	}
	srv.SetMode(khtest.Release)
	st, err := ctl.StoreUnlock(context.Background())
	if err != nil || st.State != api.StoreUnlocked || st.Reason != "" {
		t.Fatalf("unlock: %+v, %v", st, err)
	}
	// An auth = "local" profile looks the name up in the directory copy
	// and never asks the upstream: the directory password is refused.
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("local profile without own password: %v", err)
	}
	if list, err := ctl.Blocks(); err != nil || len(list) != 1 || list[0].Reason != "on leave" {
		t.Fatalf("blocks after unlock: %+v, %v", list, err)
	}
	// The log sink writes the events after the answer: wait for each.
	for _, want := range []struct{ kind, reason string }{
		{"store_locked", "keyholder_refused"}, {"store_unlocked", "unlocked"}, {"bind_fail", "store_locked"}, {"bind_fail", "no_local_password"}, {"bind_fail", "blocked_local"},
	} {
		eventually(t, want.kind+" "+want.reason+" event", func() bool {
			return hasEvent(storeEvents(t, r.logs.String()), want.kind, want.reason)
		})
	}
}

// TestStore_KeyholderTransportRetry: no answer is retried with a pause
// until the Keyholder releases (TESTING.md 57).
func TestStore_KeyholderTransportRetry(t *testing.T) {
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	srv.SetMode(khtest.Drop)
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	v := &vaultState{secrets: secret.Default, now: time.Now, st: st, log: slog.New(slog.DiscardHandler), ev: events.SinkFunc(func(events.Event) {})}
	v.blocks, v.ended = dirstate.New(st, dirstate.Options{}), newEndedAccess(v, "")
	v.logins = dirstate.NewLogins(st, time.Now)
	v.cfg = config.Store{Dir: k.dir, Key: config.StoreKey{Half1File: k.half1, Keyholder: config.Keyholder{
		URL: srv.URL(), ID: "slot-01", KeyFile: k.khKey, Fingerprint: srv.FingerprintHex(), Timeout: config.Duration(time.Second),
	}}}
	if _, err := v.fetchAndUnlock(context.Background()); err == nil {
		t.Fatal("dropped connection unlocked the store")
	}
	srv.SetMode(khtest.Release)
	if _, err := v.fetchAndUnlock(context.Background()); err != nil || st.Locked() {
		t.Fatalf("release: %v", err)
	}
	if _, err := v.fetchAndUnlock(context.Background()); !errors.Is(err, errUnlocked) {
		t.Fatalf("after unlock: %v", err)
	}
}

// TestStore_ReloadSwitchesSecondHalf: the second half moves from a file
// to the Keyholder and back with a reload; a source that does not open the
// store is refused and the previous one stays in force.
func TestStore_ReloadSwitchesSecondHalf(t *testing.T) {
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	r := startDaemon(t, k.fileTOML())
	base, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	at := bytes.Index(base, []byte(k.fileTOML()))
	if at < 0 {
		t.Fatal("no [store] in the configuration")
	}
	head, tail := base[:at], base[at+len(k.fileTOML()):]
	o := daemonOptions{LogOut: r.logs, EventsOut: r.logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test", State: r.d.state}
	cur := r.d
	step := func(name, storeTOML string, ok bool, half2 string) {
		t.Helper()
		body := append(append(append([]byte(nil), head...), storeTOML...), tail...)
		if err := os.WriteFile(r.path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		next, err := reload(context.Background(), cur, r.path, true, o, nil)
		if (err == nil) != ok {
			t.Fatalf("%s: reload err = %v", name, err)
		}
		if next != cur {
			t.Cleanup(next.stop)
			cur = next
		}
		if got := r.d.state.vault.status().Half2; got != half2 {
			t.Fatalf("%s: half2 = %s, want %s", name, got, half2)
		}
		if err := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); err != nil {
			t.Fatalf("%s: bind: %v", name, err)
		}
	}
	step("to keyholder", k.keyholderTOML(srv, "2s"), true, "keyholder")
	if srv.Releases() != 1 {
		t.Fatalf("releases = %d", srv.Releases())
	}
	step("back to file", k.fileTOML(), true, "file")
	other, _ := store.NewHalf()
	srv.SetSecret(other)
	step("wrong keyholder half", k.keyholderTOML(srv, "2s"), false, "file")
	srv.SetMode(khtest.Refuse)
	step("keyholder refuses", k.keyholderTOML(srv, "3s"), false, "file")
	// store.dir and server.mode change only with a restart.
	step("other dir", strings.Replace(k.fileTOML(), k.dir, k.dir+"2", 1), false, "file")
	if st := r.d.state.vault.status(); st.State != api.StoreUnlocked {
		t.Fatalf("store = %+v", st)
	}
}

// TestNoSecretsInOutput_Store (TESTING.md 59): the key halves, the slot
// key and the released secret appear in no log line, event or API answer.
func TestNoSecretsInOutput_Store(t *testing.T) {
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	srv.SetMode(khtest.Refuse)
	r := startDaemon(t, k.keyholderTOML(srv, "2s"))
	ctl := r.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
	srv.SetMode(khtest.Release)
	if _, err := ctl.StoreUnlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _ = ctl.BlockSet(context.Background(), api.BlockRequest{Account: "alice.adams", Reason: "r"}, "admin", "cli", "admin")
	var out bytes.Buffer
	cfgTOML, err := ctl.ConfigTOML()
	if err != nil {
		t.Fatal(err)
	}
	out.Write(cfgTOML)
	st, _ := json.Marshal(ctl.StoreStatus())
	out.Write(st)
	blocks, _ := ctl.Blocks()
	bl, _ := json.Marshal(blocks)
	out.Write(bl)
	var backup bytes.Buffer
	if err := ctl.StoreBackup(context.Background(), &backup); err != nil {
		t.Fatal(err)
	}
	r.d.stop()
	out.WriteString(r.logs.String())
	h1, _ := store.ParseHalf(k.text1)
	h2, _ := store.ParseHalf(k.text2)
	markers := [][]byte{bytes.TrimSpace(k.text1), bytes.TrimSpace(k.text2), bytes.TrimSpace(k.khKeyText), h1, h2,
		[]byte(fmt.Sprintf("%x", h1)), []byte(fmt.Sprintf("%x", h2))}
	for i, m := range markers {
		if bytes.Contains(out.Bytes(), m) {
			t.Errorf("marker %d found in the output", i)
		}
		if bytes.Contains(backup.Bytes(), m) {
			t.Errorf("marker %d found in the backup", i)
		}
	}
}
