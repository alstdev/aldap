package main

// This file: what the console may change with a permission of the kind
// session and what only a change confirmed on the server does (SPEC §33.3,
// §33.5): files, addresses, events, the return to the file and the end of
// keeping passwords.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// levelRun is a panel with the IPC socket and an emergency administrator.
type levelRun struct {
	*panelRun
	sock http.Handler
	em   webapi.Login
}

func startLevels(t *testing.T, mode, extra, appExtra string) *levelRun {
	t.Helper()
	p := startPanelApp(t, mode, extra, appExtra)
	p.serveReloads(t)
	l := &levelRun{panelRun: p, sock: ipcOf(t, p.r, p.ctl)}
	l.em = p.rescue(t)
	return l
}

// save puts the keys into the draft and returns it.
func (l *levelRun) save(t *testing.T, kv ...string) api.DraftView {
	t.Helper()
	var d api.DraftView
	for i := 0; i < len(kv); i += 2 {
		status, raw := l.do(t, http.MethodPut, "draft", l.em, api.DraftValue{Key: kv[i], Value: kv[i+1]}, &d)
		want(t, "save "+kv[i], status, raw, http.StatusOK, "")
	}
	return d
}

// ask makes the request of the kind change for the draft and returns what
// the person on the server sees.
func (l *levelRun) ask(t *testing.T, d api.DraftView) api.ServerRequest {
	t.Helper()
	status, raw, ask := l.askChange(t, l.em, d.Digest)
	want(t, "ask", status, raw, http.StatusOK, "")
	var shown api.ServerRequest
	status, raw = ipcCall(t, l.sock, http.MethodGet, "/v1/requests/"+ask.Code, nil, &shown)
	want(t, "show", status, raw, http.StatusOK, "")
	if shown.Diff == nil {
		t.Fatalf("the request has no difference: %s", raw)
	}
	return shown
}

// approve applies the keys with a change confirmed on the server.
func (l *levelRun) approve(t *testing.T, kv ...string) {
	t.Helper()
	rq := l.ask(t, l.save(t, kv...))
	status, raw := ipcCall(t, l.sock, http.MethodPost, "/v1/requests/"+rq.Code+"/approve", api.ApproveRequest{}, nil)
	want(t, "approve", status, raw, http.StatusOK, "")
}

// again stops the core and starts it with the same store.
func (l *levelRun) again(t *testing.T) *running {
	t.Helper()
	l.stopWeb()
	if cur := l.ctl.cur.Load(); cur != nil {
		cur.stop()
	}
	l.r.d.stop()
	l.r.d.state.close()
	return restart(t, l.r)
}

// TestAudit38_ConsoleFiles: the console gives the recording and the events
// only files of their own. A key that names a file is critical, and a file
// that holds something else is refused in the draft.
func TestAudit38_ConsoleFiles(t *testing.T) {
	l := startLevels(t, "vault", "", "")
	l.permitFor(t, l.sock, l.em)
	text, err := os.ReadFile(l.r.path)
	if err != nil {
		t.Fatal(err)
	}
	half := regexp.MustCompile(`half1_file\s*=\s*"([^"]+)"`).FindStringSubmatch(string(text))[1]
	dir := regexp.MustCompile(`(?m)^\[store\]\s*\ndir\s*=\s*"([^"]+)"`).FindStringSubmatch(string(text))[1]
	other := filepath.Join(t.TempDir(), "notes")
	if err := os.WriteFile(other, []byte("some text\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(l.r.path, link); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"configuration": l.r.path, "link to the configuration": link, "half of the key": half,
		"store": filepath.Join(dir, store.VaultFile), "another file": other}
	for name, path := range files {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, kv := range [][]string{{"profile.app.record.file", strconv.Quote(path)}, {"events.file.path", strconv.Quote(path), "events.file.enabled", "true"}} {
			d := l.save(t, kv...)
			if !d.Critical || len(d.Errors) == 0 {
				t.Errorf("%s as %s: critical %v, errors %v", name, kv[0], d.Critical, d.Errors)
			}
			for _, is := range d.Errors {
				if strings.Contains(is.Msg, "some text") || strings.Contains(is.Msg, "bind_password") {
					t.Errorf("%s: the answer has the content of the file: %s", name, is.Msg)
				}
			}
			status, raw, _ := l.askChange(t, l.em, d.Digest)
			want(t, "ask", status, raw, http.StatusConflict, "draft_invalid")
			status, raw = l.do(t, http.MethodDelete, "draft", l.em, nil, nil)
			want(t, "delete", status, raw, http.StatusNoContent, "")
		}
		if name == "store" {
			continue // the service writes it all the time
		}
		if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
			t.Errorf("%s changed: %v", name, err)
		}
	}
	// A new file of its own works.
	l.approve(t, "profile.app.record.file", strconv.Quote(filepath.Join(t.TempDir(), "rec.jsonl")),
		"events.file.path", strconv.Quote(filepath.Join(t.TempDir(), "events.jsonl")), "events.file.enabled", "true")
}

// TestAudit38_StoreFileNames: the checks of the configuration know every
// file of the store and its copies by name.
func TestAudit38_StoreFileNames(t *testing.T) {
	if !slices.Equal(config.StoreFiles, []string{store.VaultFile, store.ReplicaFile, store.DirectoryFile}) || config.StoreCopyPrefix != store.BackupPrefix {
		t.Errorf("config: %v and %s", config.StoreFiles, config.StoreCopyPrefix)
	}
}

// TestAudit38_ResetOfCriticalKey: the return of a critical key to the
// value of the file is a critical change as well: the draft carries it and
// the server confirms it. A key that is not critical returns at once.
func TestAudit38_ResetOfCriticalKey(t *testing.T) {
	l := startLevels(t, "proxy", "", "[profile.app.proxy_protocol]\ntrusted_cidrs = [\"203.0.113.0/24\"]\n")
	const key, plain = "profile.app.proxy_protocol.trusted_cidrs", "server.shutdown_timeout"
	l.approve(t, key, `[]`, plain, `"7s"`)
	l.permitFor(t, l.sock, l.em)
	if k := l.configKey(t, l.em, key); !k.Empty || k.Origin != config.OriginConsole {
		t.Fatalf("value of the admin panel: %+v", k)
	}
	status, raw := l.do(t, http.MethodPost, "config/reset", l.em, webapi.ValueReset{Key: key}, nil)
	want(t, "reset of a critical key", status, raw, http.StatusConflict, "change_required")
	if k := l.configKey(t, l.em, key); !k.Empty || k.Origin != config.OriginConsole {
		t.Errorf("the refused reset changed the key: %+v", k)
	}
	status, raw = l.do(t, http.MethodPost, "config/reset", l.em, webapi.ValueReset{Key: "server.max_connections"}, nil)
	want(t, "reset without a value", status, raw, http.StatusNotFound, "not_found")
	status, raw = l.do(t, http.MethodPost, "config/reset", l.em, webapi.ValueReset{Key: plain}, nil)
	want(t, "reset", status, raw, http.StatusNoContent, "")
	var d api.DraftView
	status, raw = l.do(t, http.MethodPut, "draft", l.em, api.DraftValue{Key: key, Remove: true}, &d)
	want(t, "return in the draft", status, raw, http.StatusOK, "")
	rq := l.ask(t, d)
	if c := rq.Diff.Changes; len(c) != 1 || !c[0].Remove || len(c[0].Items) != 1 || c[0].Items[0].Item != `"203.0.113.0/24"` || c[0].Items[0].State != config.DiffAdded || rq.Diff.Critical != 1 {
		t.Errorf("difference: %+v", rq.Diff)
	}
	status, raw = ipcCall(t, l.sock, http.MethodPost, "/v1/requests/"+rq.Code+"/approve", api.ApproveRequest{}, nil)
	want(t, "approve", status, raw, http.StatusOK, "")
	if k := l.configKey(t, l.em, key); k.Empty || k.Origin != config.OriginFile {
		t.Errorf("after the confirmed return: %+v", k)
	}
}

// TestAudit38_SecretInsideList: the difference a person confirms names
// every secret inside an array of tables that is set, replaced or removed,
// without its value.
func TestAudit38_SecretInsideList(t *testing.T) {
	const old, next = "old-token-0123456789abcdef0123456789", "new-token-0123456789abcdef0123456789"
	l := startLevels(t, "proxy", "", fmt.Sprintf("[api]\nenabled = true\nlisten = \"127.0.0.1:%d\"\n[[api.token]]\nname = \"mon\"\ntoken = %q\nscopes = [\"admin\"]\n[[api.token]]\nname = \"gone\"\ntoken = \"gone-token-0123456789abcdef0123456789\"\nscopes = [\"status:read\"]\n", freePort(t), old))
	rq := l.ask(t, l.save(t, "api.token", fmt.Sprintf(`[{"name":"mon","token":%q,"scopes":["admin"]},{"name":"fresh","token":%q,"scopes":["status:read"]}]`, next, next+"-2")))
	if len(rq.Diff.Changes) != 1 || rq.Diff.Critical != 1 {
		t.Fatalf("difference: %+v", rq.Diff)
	}
	got := map[string]string{}
	for _, it := range rq.Diff.Changes[0].Items {
		for _, k := range it.Keys {
			if k.Key == "token" {
				got[it.Item+" "+it.State] = k.Secret
			}
			if strings.Contains(k.From+k.To, "token-0123") {
				t.Errorf("the difference shows a secret: %+v", k)
			}
		}
	}
	if len(got) != 3 || got["mon changed"] != config.DiffReplaced || got["fresh added"] != config.DiffSet || got["gone removed"] != config.DiffRemoved {
		t.Errorf("secrets: %v of %+v", got, rq.Diff.Changes[0].Items)
	}
}

// TestAudit38_ListenAddress: an address of the API the core cannot open is
// refused in the draft; one that became taken afterwards does not stop the
// next start: the values of the console for it are left out, an event
// says so, and the configuration file serves.
func TestAudit38_ListenAddress(t *testing.T) {
	taken, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	l := startLevels(t, "proxy", "", "")
	l.permitFor(t, l.sock, l.em)
	token := `[{"name":"mon","token":"` + strings.Repeat("api-token-", 5) + `","scopes":["status:read"]}]`
	d := l.save(t, "api.enabled", "true", "api.listen", strconv.Quote(taken.Addr().String()), "api.token", token)
	if len(d.Errors) == 0 || !strings.Contains(d.Errors[0].Msg, "api.listen") {
		t.Fatalf("a taken address: %v", d.Errors)
	}
	free := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l.approve(t, "api.listen", strconv.Quote(free), "server.shutdown_timeout", `"7s"`)
	busy, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", free)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	r2 := l.again(t)
	if r2.d.cfg.API.Enabled || len(r2.d.console.reasons()) != 1 {
		t.Errorf("api.enabled %v, reported %q", r2.d.cfg.API.Enabled, r2.d.console.reasons())
	}
	if time.Duration(r2.d.cfg.Server.ShutdownTimeout) != 7*time.Second {
		t.Errorf("the other values of the admin panel are left out too: %v", r2.d.cfg.Server.ShutdownTimeout)
	}
	reported := slices.ContainsFunc(r2.d.state.bus.Last(100), func(e events.Record) bool {
		return e.Event == events.ConfigReload && e.Data["ok"] == false
	})
	if !reported {
		t.Error("no event config_reload with ok = false")
	}
	rt := &apiRuntime{listen: apiListenOf(r2.d.cfg)}
	rt.srv = api.New(apiOptions(r2.d, r2.controller(), nil))
	r2.d.cfg.Server.IPCSocket = filepath.Join(t.TempDir(), "s")
	defer rt.srv.Shutdown(context.Background())
	if err := rt.open(context.Background(), r2.d); err != nil {
		t.Errorf("the API does not start: %v", err)
	}
}

// TestAudit38_EventSettings: what the console sets for the events applies,
// also after a restart, and no filter hides the trace of a change.
func TestAudit38_EventSettings(t *testing.T) {
	salt := filepath.Join(t.TempDir(), "salt")
	if err := os.WriteFile(salt, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := startLevels(t, "proxy", "", "[events]\nsalt_file = \""+salt+"\"\n")
	named := func(d *daemon) string {
		return d.state.bus.Wrap(events.Event{Event: events.BindFail, Account: "alice.adams"}).Account
	}
	l.approve(t, "events.hash_accounts", "true", "events.exclude", `["config_changed","admin_action","server_request"]`)
	if a := named(l.ctl.daemon()); a != "" {
		t.Errorf("after the change an event names the account %q", a)
	}
	l.approve(t, "ids.honeytoken.enabled", "false")
	eventually(t, "the events of both changes", func() bool {
		return len(l.events(events.ConfigChanged, nil)) == 2 && len(l.events(events.ServerRequest, nil)) >= 4
	})
	if a := named(l.again(t).d); a != "" {
		t.Errorf("after a restart an event names the account %q", a)
	}
}

// TestAudit38_LinksWithoutTokens: links that may carry a token show their
// scheme and host only: on the page of the configuration and in the
// diagnostics.
func TestAudit38_LinksWithoutTokens(t *testing.T) {
	const word = "T0KEN-of-the-link"
	l := startLevels(t, "vault", "", "[[notify.channel]]\nname = \"chat\"\ntype = \"webhook\"\nurl = \"https://127.0.0.1:9/services/"+word+"\"\nmin_level = \"high\"\n")
	cfg := *l.ctl.daemon().cfg
	cfg.Vault.Policy.BreachedURLs = []string{"https://lists.example.org/top.txt?token=" + word}
	seen := 0
	for _, k := range cfg.ViewAll() {
		if strings.Contains(k.Value, word) {
			t.Errorf("page of the configuration: %s = %s", k.Key, k.Value)
		}
		if strings.Contains(k.Value, "https://lists.example.org/") || strings.Contains(k.Value, "https://127.0.0.1:9/") {
			seen++
		}
	}
	if seen != 2 {
		t.Errorf("%d links show their host, want 2", seen)
	}
	b, err := l.ctl.Diagnostics(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range b.Files {
		for line := range strings.SplitSeq(string(f.Data), "\n") {
			if strings.Contains(line, word) {
				t.Errorf("diagnostics %s: %s", f.Name, strings.TrimSpace(line))
			}
		}
	}
}

// TestAudit38_CaptureUntil is SPEC §42.8: a later end of keeping passwords
// is a critical change; an earlier one and the end now apply at once.
func TestAudit38_CaptureUntil(t *testing.T) {
	p, _ := audit38Own(t)
	p.serveReloads(t)
	l := &levelRun{panelRun: p, sock: ipcOf(t, p.r, p.ctl)}
	l.em = p.rescue(t)
	const key = "migration.capture_until"
	now := vaultClock().UTC().Truncate(time.Second)
	later, sooner := now.AddDate(0, 0, 40), now.AddDate(0, 0, 5)
	set := func(until time.Time, code string) {
		t.Helper()
		wantStatus := http.StatusOK
		if code != "" {
			wantStatus = http.StatusConflict
		}
		status, raw := p.do(t, http.MethodPut, "dir/import/capture", l.em, webapi.CaptureRequest{Until: &until}, nil)
		want(t, "end "+until.Format(time.DateOnly), status, raw, wantStatus, code)
	}
	inForce := func() time.Time { return captureEnd(p.ctl.daemon().cfg, p.r.d.state.vault) }
	set(later, "change_required")
	// The same rule for aldapctl.
	status, raw := ipcCall(t, l.sock, http.MethodPut, "/v1/dir/import/capture", map[string]any{"until": later}, nil)
	want(t, "aldapctl", status, raw, http.StatusConflict, "change_required")
	l.approve(t, key, strconv.Quote(later.Format(time.RFC3339)))
	if got := inForce(); !got.Equal(later) {
		t.Fatalf("in force after the confirmed change: %v, want %v", got, later)
	}
	set(sooner, "")
	set(sooner.AddDate(0, 0, 1), "change_required")
	set(now.Add(-time.Minute), "")
	if inForce().After(now) {
		t.Fatalf("still kept until %v", inForce())
	}
	// The return to the configuration is later than the end now.
	status, raw = p.do(t, http.MethodDelete, "dir/import/capture", l.em, nil, nil)
	want(t, "return to a later end", status, raw, http.StatusConflict, "change_required")
	// A draft shows the end in force and, once confirmed, replaces it.
	rq := l.ask(t, l.save(t, key, strconv.Quote(sooner.Format(time.RFC3339))))
	if c := rq.Diff.Changes[0]; !c.Critical || !strings.Contains(c.From, now.Add(-time.Minute).Format("2006-01-02T15:04")) {
		t.Errorf("difference: %+v", c)
	}
	status, raw = ipcCall(t, l.sock, http.MethodPost, "/v1/requests/"+rq.Code+"/approve", api.ApproveRequest{}, nil)
	want(t, "approve", status, raw, http.StatusOK, "")
	if got := inForce(); !got.Equal(sooner) {
		t.Errorf("in force: %v, want %v", got, sooner)
	}
	// The log of the values has the end the change replaced.
	list, _, err := p.r.d.state.vault.values.log.List(changes.Query{Field: key, Limit: 1})
	if err != nil || len(list) != 1 || !strings.Contains(list[0].From, now.Add(-time.Minute).Format("2006-01-02T15:04")) || !strings.Contains(list[0].To, sooner.Format("2006-01-02T15:04")) {
		t.Errorf("the log of the values: %+v, %v", list, err)
	}
}
