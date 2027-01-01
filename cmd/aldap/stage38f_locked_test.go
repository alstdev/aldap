package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/appstore"
	"aldap/internal/cfgstore"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// waitingCore is a core served by run whose second key half is in a
// Keyholder, over a store that holds values of the console.
type waitingCore struct {
	*running
	port int
	sock string
	srv  *khtest.Server
	sigs chan os.Signal
	// building is called when a new daemon reads its secrets: by then it
	// knows whether the store is locked.
	building atomic.Pointer[func()]
}

// serveWaiting keeps values of the console in a store whose halves are
// files, and then serves the same configuration with the second half in a
// Keyholder in the given mode. keep changes the store further, more is
// added to the configuration.
func serveWaiting(t *testing.T, mode khtest.Mode, values map[string]string, more string, keep func(v *vaultState)) *waitingCore {
	t.Helper()
	port := freePort(t)
	k := newStoreKeys(t)
	r := startDaemonApp(t, apiTable(port)+k.fileTOML(), "console = \"edit\"\n")
	v := r.d.state.vault
	set := make([]cfgstore.Value, 0, len(values))
	for key, text := range values {
		set = append(set, cfgstore.Value{Key: key, Value: text, Changed: time.Now().UTC(), By: "it"})
	}
	if err := v.cfgs.Apply("", set, nil); err != nil {
		t.Fatal(err)
	}
	if keep != nil {
		keep(v)
	}
	c := &waitingCore{running: r, port: port, srv: k.keyholder(t), sigs: make(chan os.Signal, 1)}
	c.srv.SetMode(mode)
	r.d.stop()
	r.d.state.close()

	body, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	next := bytes.Replace(body, []byte(k.fileTOML()), []byte(more+k.keyholderTOML(c.srv, "2s")), 1)
	if bytes.Equal(next, body) {
		t.Fatal("no [store] in the configuration")
	}
	if err := os.WriteFile(r.path, next, 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "z")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	c.sock = filepath.Join(dir, "s")
	t.Setenv("ALDAP_SERVER_IPC_SOCKET", c.sock)
	c.logs = &safeBuffer{}

	secrets := secret.Resolver{LookupEnv: func(name string) (string, bool) {
		if f := c.building.Swap(nil); f != nil {
			(*f)()
		}
		return os.LookupEnv(name)
	}}
	ready, done := make(chan struct{}), make(chan int, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		done <- serve(ctx, r.path, true, daemonOptions{LogOut: c.logs, EventsOut: io.Discard, Secrets: secrets, Argon2: fastArgon, NoPersistCerts: true, Hostname: "aldap-test", Ready: func() { close(ready) }}, c.sigs, &safeBuffer{})
	}()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-ready:
	case code := <-done:
		done <- code
		t.Fatalf("exit code %d\n%s", code, c.logs.String())
	case <-time.After(20 * time.Second):
		t.Fatal("not ready")
	}
	if mode != khtest.Release {
		waitFor(t, func() bool { return strings.Contains(c.ipc(t, http.MethodGet, "/v1/store", nil), "keyholder_") })
	}
	return c
}

func (c *waitingCore) ask(t *testing.T, client *http.Client, method, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(b)
}

// ipc asks over the socket, as aldapctl does.
func (c *waitingCore) ipc(t *testing.T, method, path string, out any) string {
	t.Helper()
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", c.sock)
	}}}
	status, s := c.ask(t, client, method, "http://ipc"+path, "")
	if status >= http.StatusBadRequest || status == 0 {
		t.Fatalf("%s %s: %d %s", method, path, status, s)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(s), out); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// api asks the API on a port of the loopback address with the token of the
// file and without a client certificate; 0 without an answer.
func (c *waitingCore) api(t *testing.T, port int) int {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: c.tlsConfig(t)}}
	status, _ := c.ask(t, client, http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(port)+"/v1/config", apiTestToken)
	return status
}

// reloads are the events config_reload so far.
func (c *waitingCore) reloads(t *testing.T) []events.Record {
	t.Helper()
	var all []events.Record
	c.ipc(t, http.MethodGet, "/v1/events?after=0&limit=10000", &all)
	return slices.DeleteFunc(all, func(r events.Record) bool { return r.Event != events.ConfigReload })
}

// opens lets the Keyholder release the half, asks for it as aldapctl store
// unlock does and waits until a reload with the values of the console is
// done.
func (c *waitingCore) opens(t *testing.T) {
	t.Helper()
	c.srv.SetMode(khtest.Release)
	if s := c.ipc(t, http.MethodPost, "/v1/store/unlock", nil); !strings.Contains(s, `"unlocked"`) {
		t.Fatal(s)
	}
	c.applied(t)
}

func (c *waitingCore) applied(t *testing.T) {
	t.Helper()
	waitUpTo(t, 20*time.Second, func() bool {
		l := c.reloads(t)
		return len(l) > 0 && l[len(l)-1].Data["ok"] == true
	})
}

// values are the values of the console and whether each applies.
func (c *waitingCore) values(t *testing.T) map[string]bool {
	t.Helper()
	var list []api.ConsoleValue
	c.ipc(t, http.MethodGet, "/v1/console/values", &list)
	out := map[string]bool{}
	for _, v := range list {
		out[v.Key] = v.Applies
	}
	return out
}

// TestStage38f_ValuesAfterUnlock: the values the console set are in force
// once the store opens, whichever they are and whether the Keyholder
// releases the half at once or after a while. Until then a token the
// console may have taken away does not open the API over the network.
func TestStage38f_ValuesAfterUnlock(t *testing.T) {
	values := map[string]string{"api.token": "[]", "profile.plain.filter": `"(sAMAccountName=alice.adams)"`, "profile.plain.user_bind.require_membership": "true"}
	inForce := func(t *testing.T, c *waitingCore) {
		t.Helper()
		if status := c.api(t, c.port); status != http.StatusUnauthorized {
			t.Errorf("the token the admin panel took away: %d", status)
		}
		if err := c.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
			t.Errorf("a person the filter lets in: %v", err)
		}
		if err := c.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
			t.Error("a person the filter keeps out signs in")
		}
		if v := c.values(t); len(v) != len(values) || slices.Contains(slices.Collect(maps.Values(v)), false) {
			t.Errorf("applies: %v", v)
		}
	}
	t.Run("at once", func(t *testing.T) {
		c := serveWaiting(t, khtest.Release, values, "", nil)
		c.applied(t)
		inForce(t, c)
	})
	t.Run("later", func(t *testing.T) {
		c := serveWaiting(t, khtest.Refuse, values, "", nil)
		if status := c.api(t, c.port); status != http.StatusUnauthorized {
			t.Errorf("while the store is locked, the token the admin panel may have taken away: %d", status)
		}
		l := c.reloads(t)
		if len(l) != 1 || l[0].Data["ok"] != false || l[0].Level != events.LevelMedium {
			t.Fatalf("events: %+v", l)
		}
		why := fmt.Sprint(l[0].Data["errors"])
		for key := range values {
			if !strings.Contains(why, key) {
				t.Errorf("the event does not name %s: %s", key, why)
			}
		}
		if !strings.Contains(why, "the store is locked") || strings.Contains(why, "alice") {
			t.Error(why)
		}
		c.opens(t)
		inForce(t, c)
	})
}

// TestStage38f_ValueWithoutToken: a value of the console that takes nothing
// from the API leaves it open while the store is locked, and applies after
// the unlock like the others.
func TestStage38f_ValueWithoutToken(t *testing.T) {
	c := serveWaiting(t, khtest.Refuse, map[string]string{"profile.app.title": `"Post"`}, "", nil)
	if status := c.api(t, c.port); status != http.StatusOK {
		t.Errorf("the API while the store is locked: %d", status)
	}
	if l := c.reloads(t); len(l) != 1 || !strings.Contains(fmt.Sprint(l[0].Data["errors"]), "profile.app.title") {
		t.Errorf("events: %+v", l)
	}
	c.opens(t)
	if s := c.ipc(t, http.MethodGet, "/v1/profiles", nil); !strings.Contains(s, `"Post"`) {
		t.Errorf("the title of the admin panel is not in force: %s", s)
	}
}

// TestStage38f_APIWaitsForTheStore: while the store is locked, a value of
// the console for the addresses or the protection of the API keeps it off
// the network; once the store opens, it opens with the values of both.
func TestStage38f_APIWaitsForTheStore(t *testing.T) {
	other := t.TempDir()
	if code := runGenCA([]string{"--dir", other}, io.Discard, io.Discard); code != 0 {
		t.Fatal("no CA")
	}
	moved := freePort(t)
	for _, tc := range []struct {
		name   string
		values map[string]string
		// port answers after the unlock with status; 0: no answer.
		port, status int
	}{
		{"client certificates", map[string]string{"api.client_auth": `"require"`, "api.client_ca": strconv.Quote(filepath.Join(other, "ca.crt"))}, 0, 0},
		{"switched off", map[string]string{"api.enabled": "false"}, 0, 0},
		{"other address", map[string]string{"api.listen": strconv.Quote(fmt.Sprintf("127.0.0.1:%d", moved))}, moved, http.StatusOK},
		{"metrics apart", map[string]string{"api.metrics.enabled": "true", "api.metrics.listen": strconv.Quote(fmt.Sprintf("127.0.0.1:%d", freePort(t)))}, -1, http.StatusOK},
		{"unusable CA", map[string]string{"api.client_auth": `"require"`, "api.client_ca": strconv.Quote(filepath.Join(other, "ca.key"))}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := serveWaiting(t, khtest.Refuse, tc.values, "", nil)
			closed := func(when string) {
				t.Helper()
				if conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(c.port)); err == nil {
					_ = conn.Close()
					t.Errorf("%s the address of the file is open", when)
				}
			}
			closed("while the store is locked")
			before := len(c.reloads(t))
			c.ipc(t, http.MethodPost, "/v1/reload", nil)
			closed("after a reload with the store locked")
			if l := c.reloads(t); len(l) != before+1 {
				t.Errorf("events: %+v", l)
			}
			c.srv.SetMode(khtest.Release)
			c.ipc(t, http.MethodPost, "/v1/store/unlock", nil)
			waitUpTo(t, 20*time.Second, func() bool { return len(c.reloads(t)) >= before+2 })
			switch {
			case tc.status == 0:
				if status := c.api(t, c.port); status != 0 {
					t.Errorf("after the unlock a caller without a certificate gets %d", status)
				}
			case tc.port < 0:
				if status := c.api(t, c.port); status != tc.status {
					t.Errorf("the address of the file after the unlock: %d", status)
				}
			default:
				closed("after the unlock")
				if status := c.api(t, tc.port); status != tc.status {
					t.Errorf("the address of the admin panel: %d", status)
				}
			}
			if tc.name == "client certificates" {
				waitFor(t, func() bool { return strings.Contains(c.logs.String(), `api listening`) })
			}
			if strings.Contains(c.logs.String(), "takes effect after a restart") {
				t.Error("the core asks for a restart")
			}
			// The next reload changes nothing.
			before = len(c.reloads(t))
			c.ipc(t, http.MethodPost, "/v1/reload", nil)
			if tc.status != 0 {
				port := tc.port
				if port < 0 {
					port = c.port
				}
				if status := c.api(t, port); status != tc.status {
					t.Errorf("the address after a reload: %d", status)
				}
				if l := c.reloads(t); len(l) != before+1 || l[before].Data["ok"] != true {
					t.Errorf("events of a reload with the API open: %+v", l[before:])
				}
			}
			if unusable := tc.name == "unusable CA"; unusable == !strings.Contains(c.logs.String(), "the API is not open on TCP: its certificate") {
				t.Errorf("the log:\n%s", c.logs.String())
			}
		})
	}
}

// TestStage38f_APIAddressTakenMeanwhile: an address that cannot be opened
// after the unlock is told by an event, the core goes on, and the next
// reload opens it.
func TestStage38f_APIAddressTakenMeanwhile(t *testing.T) {
	for _, taken := range []string{"api.listen", "api.metrics.listen"} {
		t.Run(taken, func(t *testing.T) { addressTaken(t, taken) })
	}
}

func addressTaken(t *testing.T, taken string) {
	t.Helper()
	// The console sets the one address, the taken one is of the file.
	port, other := freePort(t), freePort(t)
	var c *waitingCore
	if taken == "api.listen" {
		c = serveWaiting(t, khtest.Refuse, map[string]string{"api.metrics.enabled": "true", "api.metrics.listen": strconv.Quote(fmt.Sprintf("127.0.0.1:%d", other))}, "", nil)
		port = c.port
	} else {
		c = serveWaiting(t, khtest.Refuse, map[string]string{"api.listen": strconv.Quote(fmt.Sprintf("127.0.0.1:%d", other))}, fmt.Sprintf("[api.metrics]\nenabled = true\nlisten = \"127.0.0.1:%d\"\n", port), nil)
		c.port = other
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c.opens(t)
	if !slices.ContainsFunc(c.reloads(t), func(r events.Record) bool {
		return r.Data["ok"] == false && r.Level == events.LevelHigh && strings.Contains(fmt.Sprint(r.Data["errors"]), "the API is not open on TCP: "+taken+":")
	}) {
		t.Errorf("events: %+v", c.reloads(t))
	}
	if conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", "127.0.0.1:"+strconv.Itoa(other)); err == nil {
		_ = conn.Close()
		t.Error("one address of two is open")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	c.ipc(t, http.MethodPost, "/v1/reload", nil)
	if status := c.api(t, c.port); status != http.StatusOK {
		t.Errorf("the API after the next reload: %d", status)
	}
}

// TestStage38f_ReadOnlyHoldsNothing: values the file does not let apply keep
// nothing back while the store is locked. Once the file lets them, they do,
// also for an API already open.
func TestStage38f_ReadOnlyHoldsNothing(t *testing.T) {
	c := serveWaiting(t, khtest.Refuse, map[string]string{"api.client_auth": `"require"`, "profile.app.title": `"Post"`}, "[web.admin]\nconsole_read_only = true\n", nil)
	if status := c.api(t, c.port); status != http.StatusOK {
		t.Errorf("the API of the file: %d", status)
	}
	if l := c.reloads(t); len(l) != 0 {
		t.Errorf("events: %+v", l)
	}
	body, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.path, bytes.Replace(body, []byte("console_read_only = true"), []byte("console_read_only = false"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	c.sigs <- syscall.SIGHUP
	c.applied(t)
	if status := c.api(t, c.port); status != http.StatusUnauthorized {
		t.Errorf("the API with a value of the admin panel for its protection: %d", status)
	}
}

// TestStage38f_UnlockDuringAReload: the store opens while a reload builds a
// daemon that found it locked, and the daemon before it waited for nothing:
// the values are in force without anybody asking again.
func TestStage38f_UnlockDuringAReload(t *testing.T) {
	c := serveWaiting(t, khtest.Refuse, map[string]string{"profile.app.title": `"Post"`}, "[web.admin]\nconsole_read_only = true\n", nil)
	body, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.path, bytes.Replace(body, []byte("console_read_only = true"), []byte("console_read_only = false"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	opened := make(chan struct{})
	open := func() {
		defer close(opened)
		c.srv.SetMode(khtest.Release)
		if s := c.ipc(t, http.MethodPost, "/v1/store/unlock", nil); !strings.Contains(s, `"unlocked"`) {
			t.Error(s)
		}
	}
	c.building.Store(&open)
	c.sigs <- syscall.SIGHUP
	<-opened
	waitUpTo(t, 20*time.Second, func() bool { return c.values(t)["profile.app.title"] })
	if l := c.reloads(t); len(l) == 0 || l[0].Data["ok"] != false || !strings.Contains(fmt.Sprint(l[0].Data["errors"]), "the store is locked") {
		t.Errorf("the daemon did not find the store locked: %+v", l)
	}
}

// TestStage38f_RefusedAfterUnlock: when the configuration cannot be loaded
// again after the unlock, the values of the console are not in force, the
// list of them says so, and the API stays off the network.
func TestStage38f_RefusedAfterUnlock(t *testing.T) {
	c := serveWaiting(t, khtest.Refuse, map[string]string{"api.client_auth": `"require"`, "profile.app.title": `"Post"`}, "", nil)
	body, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.path, append([]byte("nonsense = 1\n"), body...), 0o600); err != nil {
		t.Fatal(err)
	}
	c.srv.SetMode(khtest.Release)
	c.ipc(t, http.MethodPost, "/v1/store/unlock", nil)
	waitFor(t, func() bool { return len(c.reloads(t)) >= 2 })
	if v := c.values(t); len(v) != 2 || v["api.client_auth"] || v["profile.app.title"] {
		t.Errorf("applies: %v", v)
	}
	if status := c.api(t, c.port); status != 0 {
		t.Errorf("the API: %d", status)
	}
	// One refusal, not a row of them.
	time.Sleep(300 * time.Millisecond)
	if l := c.reloads(t); len(l) != 2 {
		t.Errorf("events: %+v", l)
	}
}

// TestStage38f_HeldBack: what a locked store tells of the values of the
// console, and what the file gives the API meanwhile.
func TestStage38f_HeldBack(t *testing.T) {
	k := newStoreKeys(t)
	r := startDaemonApp(t, apiTable(freePort(t))+k.fileTOML(), "console = \"edit\"\n")
	v := r.d.state.vault
	many := make([]cfgstore.Value, 0, maxShown+3)
	for _, key := range config.ConsoleKeys() {
		if key.Class == config.KeyLevel3 && strings.HasPrefix(key.Pattern, "ratelimit.") && len(many) < cap(many) {
			many = append(many, cfgstore.Value{Key: key.Pattern, Value: "1"})
		}
	}
	if len(many) != cap(many) {
		t.Fatalf("%d keys of [ratelimit]", len(many))
	}
	title := "Post"
	if err := v.apps.SetEdit("app", appstore.Edit{Title: &title}, "it"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gone", "plain"} {
		if err := v.apps.SetEdit(name, appstore.Edit{Title: &title}, "it"); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"app", "made"} { // app: created there before the file had it
		if _, err := v.apps.Create(appstore.App{Name: name, Title: title, Listen: "127.0.0.1:6640", Base: "ou=staff,dc=test,dc=aldap", BindDN: "cn=" + name, Attrs: []string{"uid"}}, "it"); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.cfgs.Apply("", append(many, cfgstore.Value{Key: "profile.gone.title", Value: `"x"`}), nil); err != nil {
		t.Fatal(err)
	}
	r.d.stop()
	r.d.state.close()

	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	lv := &vaultState{st: st, cfgs: cfgstore.New(st), apps: appstore.New(st, appstore.Options{})}
	file := *r.d.fileConfig()
	file.Profiles = maps.Clone(file.Profiles)
	plain := *file.Profiles["plain"] // what the console holds for a key the file does not give applies
	plain.Console = config.ConsoleRead
	file.Profiles["plain"] = &plain
	_, apps, err := heldNames(&file, lv)
	if slices.Sort(apps); err != nil || !slices.Equal(apps, []string{"profile.app", "profile.plain"}) {
		t.Errorf("applications that wait: %v %v", apps, err)
	}
	file.Web.Admin.ConsoleApps = true // the change of a profile the file no longer has stays out
	_, apps, err = heldNames(&file, lv)
	if slices.Sort(apps); err != nil || !slices.Equal(apps, []string{"profile.app", "profile.made", "profile.plain"}) {
		t.Errorf("applications that wait with those of the admin panel: %v %v", apps, err)
	}
	cfg, cs := heldBack(r.d.fileConfig(), lv, r.d.log)
	if !cs.waits || cs.waitsAPI || cfg != r.d.fileConfig() {
		t.Errorf("%+v", cs)
	}
	if !strings.HasSuffix(cs.invalid, "and 5 more") || strings.Contains(cs.invalid, "gone") {
		t.Error(cs.invalid)
	}
	if cs.applies("profile.app.title") {
		t.Error("a value of a locked store applies")
	}
	// A store whose names cannot be read may hold anything.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	cfg, cs = heldBack(r.d.fileConfig(), lv, r.d.log)
	if !cs.waits || !cs.waitsAPI || len(cfg.API.Tokens) != 0 || len(r.d.fileConfig().API.Tokens) == 0 {
		t.Errorf("names unreadable: %+v, %d tokens", cs, len(cfg.API.Tokens))
	}
	state := runtimeState{vault: lv}
	if cfg, _ = startConsole(r.d.fileConfig(), &state, daemonOptions{}, r.d.log); len(apiAddresses(cfg)) != 0 || len(apiAddresses(r.d.fileConfig())) == 0 {
		t.Errorf("the start of the API with names unreadable: %v", apiAddresses(cfg))
	}
}

// TestStage38f_OpenAtTheWatch: a store that opened between the build of a
// daemon and the start of its controller has its values applied as well.
func TestStage38f_OpenAtTheWatch(t *testing.T) {
	r := startDaemonApp(t, newStoreKeys(t).fileTOML(), "")
	for _, waits := range []bool{true, false} {
		d := &daemon{cfg: r.d.cfg, state: r.d.state, log: r.d.log, console: consoleState{file: r.d.console.file, waits: waits}}
		c := newController(r.path, true, daemonOptions{Secrets: secret.Default, State: d.state}, d)
		select {
		case req := <-c.reqs:
			req.done <- nil
			if !waits {
				t.Error("a reload with nothing waiting")
			}
		case <-time.After(map[bool]time.Duration{true: 10 * time.Second, false: 200 * time.Millisecond}[waits]):
			if waits {
				t.Error("no reload")
			}
		}
	}
}

// TestStage38f_OpenAddressesNoted: the core knows which addresses of the API
// it holds itself, also after they opened late: a change that keeps one is
// not refused because it is in use.
func TestStage38f_OpenAddressesNoted(t *testing.T) {
	r := startDaemonApp(t, apiTable(freePort(t))+newStoreKeys(t).fileTOML(), "console = \"edit\"\n")
	t.Setenv("ALDAP_SERVER_IPC_SOCKET", "")
	waits := &daemon{cfg: withoutAPI(r.d.cfg), state: r.d.state, log: r.d.log, events: r.d.events, opts: r.d.opts, apiAuth: r.d.apiAuth, console: consoleState{file: r.d.console.file, waitsAPI: true}}
	c := r.controller()
	rt, err := startAPI(t.Context(), waits, c, &webRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.stop()
	check := func() []config.Issue {
		return c.checkAddresses(r.d, r.d.cfg, map[string]string{"api.listen": strconv.Quote(r.d.cfg.API.Listen)})
	}
	if got := check(); len(got) != 0 {
		t.Errorf("an address nobody holds: %v", got)
	}
	rt.openWaiting(t.Context(), r.d)
	if waits.state.apiWaits.Load() {
		t.Fatal("the API did not open")
	}
	if got := check(); len(got) != 0 {
		t.Errorf("the address the core holds: %v", got)
	}
}

// TestStage38f_LockedNotice: the console says that its values wait for the
// store.
func TestStage38f_LockedNotice(t *testing.T) {
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	r := startDaemonApp(t, k.fileTOML(), "console = \"edit\"\n")
	if err := r.d.state.vault.cfgs.Apply("", []cfgstore.Value{{Key: "profile.app.title", Value: `"Post"`}}, nil); err != nil {
		t.Fatal(err)
	}
	if n := r.controller().Console().Notice; n != nil {
		t.Fatalf("store open: %+v", n)
	}
	r.d.stop()
	r.d.state.close()
	srv.SetMode(khtest.Refuse)
	r2 := startDaemonApp(t, k.keyholderTOML(srv, "2s"), "console = \"edit\"\n")
	n := r2.controller().Console().Notice
	if n == nil || len(n.Items) != 1 || n.Items[0].Kind != webapi.UnappliedLocked {
		t.Errorf("%+v", n)
	}
}
