//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
	"aldap/internal/signin"
	"aldap/internal/testdir"
	"aldap/internal/webapi"
)

// ownPlace is the place every recipient of the test configuration has.
const ownPlace = "data_location = \"own\"\n"

// appPlace replaces the place of the application "app" in a configuration.
func appPlace(place string) func(string) string {
	return func(s string) string {
		i := strings.Index(s, "[profile.app]\n") + len("[profile.app]\n")
		rest := s[i:]
		for strings.HasPrefix(rest, "data_location") || strings.HasPrefix(rest, "transfer_basis") {
			_, rest, _ = strings.Cut(rest, "\n")
		}
		return s[:i] + place + rest
	}
}

// blocked are the events of the kind about the recipient.
func (p *panelRun) blocked(kind, name string) []events.Record {
	return p.events(kind, func(e events.Record) bool { return e.Data["name"] == name })
}

// nth waits for the n-th event of the kind about the recipient, the last one
// so far.
func (p *panelRun) nth(t *testing.T, kind, name string, n int) events.Record {
	t.Helper()
	eventually(t, fmt.Sprintf("%s number %d", kind, n), func() bool { return len(p.blocked(kind, name)) >= n })
	in := p.blocked(kind, name)
	if len(in) != n {
		t.Fatalf("%d events %s about %s, want %d", len(in), kind, name, n)
	}
	return in[n-1]
}

// closedAlert is the alert about the recipients that get no data.
func (p *panelRun) closedAlert() *api.Alert {
	for _, a := range p.ctl.Alerts() {
		if a.Cause == api.AlertRecipients {
			return &a
		}
	}
	return nil
}

// recipient is what the console and the CLI show about one of them.
func (l *levelRun) recipient(t *testing.T, kind, name string) api.Recipient {
	t.Helper()
	var web, ipc api.Recipients
	status, raw := l.do(t, http.MethodGet, "privacy/recipients", l.em, nil, &web)
	want(t, "recipients of the admin panel", status, raw, http.StatusOK, "")
	status, raw = ipcCall(t, l.sock, http.MethodGet, "/v1/privacy/recipients", nil, &ipc)
	want(t, "recipients of the CLI", status, raw, http.StatusOK, "")
	is := func(r api.Recipient) bool { return r.Kind == kind && r.Name == name }
	i, j := slices.IndexFunc(web.Items, is), slices.IndexFunc(ipc.Items, is)
	if i < 0 || j < 0 || web.Items[i] != ipc.Items[j] {
		t.Fatalf("%s %s: the admin panel %+v, the CLI %+v", kind, name, web.Items, ipc.Items)
	}
	return web.Items[i]
}

// TestRecipients_ClosedApp is TESTING.md 597 and 601 on a real core: when a
// reload takes the place of an application away, only that application
// closes; the history, the event, the log, the alert and the list name the
// cause; when the place is back, everything is gone without a restart.
func TestRecipients_ClosedApp(t *testing.T) {
	l := startLevels(t, "vault", "", "")
	const name, pw = "alice.adams", "Own-password-of-alice-1"
	l.r.setOwnPassword(t, name, pw)
	if err := l.r.userBind(t, name, pw); err != nil {
		t.Fatalf("an application with a place: %v", err)
	}
	if l.closedAlert() != nil || len(l.events(events.RecipientBlocked, nil)) != 0 {
		t.Fatal("an alert before anything is closed")
	}
	l.reloadFile(t, appPlace(""))
	binds := l.r.dc.Calls().UserBinds()
	for _, x := range []struct{ name, pw string }{{name, pw}, {name, "wrong"}, {"nobody", "x"}, {tClientDN, clientPassword}} {
		if err := l.r.userBind(t, x.name, x.pw); ldapCode(err) != ldap.LDAPResultInvalidCredentials || strings.Contains(err.Error(), "place") {
			t.Errorf("bind of %s in a closed application: %v", x.name, err)
		}
	}
	if err := l.r.plainBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Errorf("the other application is closed too: %v", err)
	}
	if n := l.r.dc.Calls().UserBinds() - binds; n != 1 {
		t.Errorf("the directory saw %d sign-ins, only that of the other application is one", n)
	}
	eventually(t, "the cause in the sign-in history", func() bool {
		return slices.ContainsFunc(historyOf(t, l.ctl, signin.Query{Accounts: []string{name}}), func(e events.Record) bool {
			return e.Event == events.BindBlocked && e.Reason == "recipient_closed"
		})
	})
	e := l.nth(t, events.RecipientBlocked, "app", 1)
	if e.Level != events.LevelHigh || e.Data["reason"] != config.PlaceMissing || e.Data["key"] != "profile.app.data_location" || e.Data["refused"] != float64(0) {
		t.Errorf("the event %+v", e)
	}
	const line = "a recipient gets no data of people"
	if n := strings.Count(l.r.logs.String(), line); n != 1 {
		t.Errorf("%d lines in the log of the server", n)
	}
	// Another change of the file: the log tells again, the event does not.
	l.reloadFile(t, func(s string) string { return s + "\n" })
	l.r.d.state.bus.Flush()
	if n, m := strings.Count(l.r.logs.String(), line), len(l.blocked(events.RecipientBlocked, "app")); n != 2 || m != 1 {
		t.Errorf("after a reload that changes nothing: %d lines and %d events", n, m)
	}
	a := l.closedAlert()
	if a == nil || a.Accounts != 1 || !slices.Equal(a.Names, []string{"app"}) || a.Since.IsZero() {
		t.Fatalf("the alert %+v", a)
	}
	if r := l.recipient(t, config.RecipientApp, "app"); r.Problem != config.PlaceMissing || r.Refused != 4 || r.Key != "profile.app.data_location" {
		t.Errorf("the recipient %+v", r)
	}

	// The log repeats it once an hour with the number of refusals, the event
	// only while there are some.
	d := l.ctl.daemon()
	now := time.Now()
	for _, x := range []struct {
		after         time.Duration
		lines, events int
	}{{30 * time.Minute, 2, 1}, {61 * time.Minute, 3, 2}, {62 * time.Minute, 3, 2}, {122 * time.Minute, 4, 2}} {
		d.repeatRecipients(now.Add(x.after))
		l.r.d.state.bus.Flush()
		if n, m := strings.Count(l.r.logs.String(), line), len(l.blocked(events.RecipientBlocked, "app")); n != x.lines || m != x.events {
			t.Errorf("after %s: %d lines and %d events, want %d and %d", x.after, n, m, x.lines, x.events)
		}
	}
	if e := l.nth(t, events.RecipientBlocked, "app", 2); e.Data["refused"] != float64(4) {
		t.Errorf("the repeated event %+v", e)
	}

	l.reloadFile(t, appPlace("data_location = \"DE\"\n"))
	if err := l.r.userBind(t, name, pw); err != nil {
		t.Errorf("the application with a place again: %v", err)
	}
	if a := l.closedAlert(); a != nil {
		t.Errorf("the alert stays: %+v", a)
	}
	if r := l.recipient(t, config.RecipientApp, "app"); r.Problem != "" || r.Refused != 0 || r.Location != "DE" {
		t.Errorf("the recipient %+v", r)
	}
	// Two changes of the place, both of the file: nobody is named.
	l.nth(t, events.RecipientChanged, "app", 2)
	for _, e := range l.blocked(events.RecipientChanged, "app") {
		if e.Data["by"] != nil {
			t.Errorf("a change of the file names somebody: %+v", e)
		}
	}
	// Closed once more: it is told again and counts from the beginning.
	l.reloadFile(t, appPlace("data_location = \"BY\"\ntransfer_basis = \"contract 7\"\n"))
	if e := l.nth(t, events.RecipientBlocked, "app", 3); e.Data["reason"] != config.PlaceRefused {
		t.Errorf("the event %+v", e)
	}
	if r := l.recipient(t, config.RecipientApp, "app"); r.Problem != config.PlaceRefused || r.Refused != 0 {
		t.Errorf("the recipient %+v", r)
	}
}

// TestRecipients_AfterUpdate is TESTING.md 599: the core of an installation
// without the new settings starts, tells who is closed and serves the rest.
func TestRecipients_AfterUpdate(t *testing.T) {
	l := startLevels(t, "vault", "", "")
	const name, pw = "alice.adams", "Own-password-of-alice-1"
	l.r.setOwnPassword(t, name, pw)
	l.reloadFile(t, appPlace("data_location = \"US\"\n"))
	r := l.again(t)
	if err := r.userBind(t, name, pw); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("a closed application after the start: %v", err)
	}
	if err := r.plainBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Errorf("the other application: %v", err)
	}
	waitEvents(t, r, "the closed application", events.RecipientBlocked, func(e events.Record) bool {
		return e.Data["name"] == "app" && e.Data["reason"] == config.PlaceNoBasis && e.Data["key"] == "profile.app.transfer_basis"
	})
	if !strings.Contains(r.logs.String(), `"kind":"app","name":"app","key":"profile.app.transfer_basis"`) {
		t.Error("the log of the server does not name the recipient and the key")
	}
}

// TestRecipients_Served: aldap run closes an application and opens it again
// on SIGHUP after a change of the file, and tells of the change.
func TestRecipients_Served(t *testing.T) {
	vaultMode(t)
	dc := testdir.StartFixture(t)
	path, port, _ := daemonConfig(t, dc, filepath.Join(t.TempDir(), "ca"), newStoreKeys(t).fileTOML())
	logs, stdout := &safeBuffer{}, &safeBuffer{}
	sigs, done := make(chan os.Signal, 1), make(chan int, 1)
	ctx, cancel := context.WithCancel(context.Background())
	opts := daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, NoPersistCerts: true}
	go func() { done <- serve(ctx, path, true, opts, sigs, stdout) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") })
	r := &running{dc: dc, logs: logs, ldapsAddr: "127.0.0.1:" + strconv.Itoa(port), path: path}
	p := &panelRun{r: r}
	for i, place := range []string{"", ownPlace} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(appPlace(place)(string(b))), 0o600); err != nil {
			t.Fatal(err)
		}
		sigs <- syscall.SIGHUP
		eventually(t, "the change "+strconv.Itoa(i+1), func() bool { return len(p.blocked(events.RecipientChanged, "app")) == i+1 })
	}
	if n := len(p.blocked(events.RecipientBlocked, "app")); n != 1 {
		t.Errorf("%d events about the closed application", n)
	}
}

// receiver is a webhook that keeps what it was sent.
func receiver(t *testing.T) (url string, got func() string) {
	t.Helper()
	var buf safeBuffer
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(&buf, r.Body) }))
	t.Cleanup(srv.Close)
	return srv.URL, buf.String
}

// TestRecipients_Receivers is TESTING.md 598: a webhook, the log server, the
// standard output and a token without a place get nothing, not even a
// connection; those with a place and a token that reads no data work.
func TestRecipients_Receivers(t *testing.T) {
	openURL, open := receiver(t)
	closedURL, closed := receiver(t)
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var logConns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			logConns.Add(1)
			_ = c.Close()
		}
	}()
	noPlace := func(token string) string { return strings.Replace(token, ownPlace, "", 1) }
	s := startSystems(t, "vault", "", trustedToken(t, "open", `"events:read"`, ""), noPlace(trustedToken(t, "shut", `"events:read", "status:read"`, "")),
		noPlace(trustedToken(t, "admin", `"admin"`, "")), noPlace(trustedToken(t, "monitor", `"status:read"`, "")),
		fmt.Sprintf("[events.syslog]\nenabled = true\nnetwork = \"tcp\"\naddress = %q\nallow_plaintext = true\n[[events.webhook]]\nname = \"good\"\nurl = %q\nbatch_interval = \"10ms\"\n%s[[events.webhook]]\nname = \"bad\"\nurl = %q\nbatch_interval = \"10ms\"\n",
			ln.Addr().String(), openURL, ownPlace, closedURL))
	s.r.d.state.bus.Emit(events.Event{Event: events.UpstreamDown, Level: events.LevelMedium, Data: map[string]any{"server": "ldaps://dc1:636"}})
	eventually(t, "the event at the open receiver", func() bool { return strings.Contains(open(), `"upstream_down"`) })
	s.r.d.state.bus.Flush()
	if got := closed(); got != "" || logConns.Load() != 0 {
		t.Errorf("the closed webhook got %q, the log server %d connections", got, logConns.Load())
	}
	for _, tc := range []struct {
		token, method, path string
		want                int
	}{
		{"open", http.MethodGet, "events", http.StatusOK},
		{"shut", http.MethodGet, "events", http.StatusForbidden},
		{"shut", http.MethodGet, "status", http.StatusForbidden},
		{"admin", http.MethodGet, "locks", http.StatusForbidden},
		{"admin", http.MethodGet, "privacy/recipients", http.StatusForbidden},
		{"monitor", http.MethodGet, "status", http.StatusOK},
	} {
		if status, body := s.as(t, tc.token, tc.method, tc.path, nil, nil); status != tc.want || strings.Contains(body, "upstream_down") != (tc.token == "open") {
			t.Errorf("%s %s with the token %s: %d %.200s", tc.method, tc.path, tc.token, status, body)
		}
	}
	a := s.closedAlert()
	if a == nil || a.Accounts != 4 || !slices.Equal(a.Names, []string{"syslog", "bad", "shut", "admin"}) {
		t.Errorf("the alert %+v", a)
	}
	eventually(t, "the events about them", func() bool { return len(s.events(events.RecipientBlocked, nil)) == 4 })
}

// TestRecipients_NewNeedsPlace is TESTING.md 599: neither the console, the
// CLI nor the API saves a recipient without a place, or takes the place of
// one away; the emergency administrator is named in the event of a change.
func TestRecipients_NewNeedsPlace(t *testing.T) {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l := startLevels(t, "vault", everyGroup+fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr), "console = \"edit\"\n")
	bare := helpdeskRequest(addr)
	bare.DataLocation = ""
	abroad := helpdeskRequest(addr)
	abroad.DataLocation = "US"
	refused := helpdeskRequest(addr)
	refused.DataLocation, refused.TransferBasis = "RU", "contract 7"
	for _, tc := range []struct {
		name  string
		req   webapi.AppRequest
		field string
	}{{"no place", bare, "data_location"}, {"no ground", abroad, "transfer_basis"}, {"a country that is refused", refused, "data_location"}} {
		status, raw := l.do(t, http.MethodPost, "apps", l.em, tc.req, nil)
		want(t, "console, "+tc.name, status, raw, http.StatusBadRequest, "bad_request")
		if !strings.Contains(raw, `"field":"`+tc.field+`"`) {
			t.Errorf("console, %s: the field is not named: %s", tc.name, raw)
		}
		status, raw = ipcCall(t, l.sock, http.MethodPost, "/v1/profiles", tc.req, nil)
		if status != http.StatusBadRequest || !strings.Contains(raw, tc.field) {
			t.Errorf("CLI, %s: %d %s", tc.name, status, raw)
		}
	}
	good := abroad
	good.TransferBasis = "contract 7"
	status, raw := l.do(t, http.MethodPost, "apps", l.em, good, nil)
	want(t, "create", status, raw, http.StatusCreated, "")
	if r := l.recipient(t, config.RecipientApp, "helpdesk"); r.Problem != "" || r.Location != "US" || r.Basis != "contract 7" || !r.Console || !r.Form {
		t.Errorf("the recipient %+v", r)
	}
	if e := l.nth(t, events.RecipientChanged, "helpdesk", 1); e.Data["by"] != tRescueUser || e.Data["kind"] != config.RecipientApp {
		t.Errorf("the event %+v", e)
	}

	empty, us := "", "US"
	for name, patch := range map[string]api.AppPatch{"the place taken away": {DataLocation: &empty}, "the ground taken away": {TransferBasis: &empty}} {
		if status, raw := ipcCall(t, l.sock, http.MethodPatch, "/v1/profiles/helpdesk", patch, nil); status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	// The place of an application of the file: another one is taken, one
	// without its ground is not.
	if status, raw := ipcCall(t, l.sock, http.MethodPatch, "/v1/profiles/app", api.AppPatch{DataLocation: &us}, nil); status != http.StatusBadRequest {
		t.Errorf("a country without its ground: %d %s", status, raw)
	}

	// The settings: a draft with a receiver of events or a token without a
	// place names the key and cannot be applied.
	for key, value := range map[string]string{
		"events.webhook": `[{"name":"siem","url":"https://siem.example.org/in"}]`,
		"api.token":      `[{"name":"panel","token":"` + strings.Repeat("api-token-", 5) + `","scopes":["events:read"]}]`,
	} {
		l.permitFor(t, l.sock, l.em)
		d := l.save(t, key, value)
		if !slices.ContainsFunc(d.Errors, func(i config.Issue) bool { return i.Path == key+"[0].data_location" }) {
			t.Errorf("%s without a place: errors %+v", key, d.Errors)
		}
		if status, raw, _ := l.askChange(t, l.em, d.Digest); status/100 == 2 {
			t.Errorf("%s without a place is applied: %s", key, raw)
		}
	}
	if l.closedAlert() != nil {
		t.Error("something is closed")
	}
}

// checked runs aldap check and reads its answer.
func checked(t *testing.T, path string, args ...string) (int, checkResult) {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(append([]string{"check", "--config", path, "--json"}, args...), &out, &errs)
	var res checkResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("check: %v\n%s%s", err, out.String(), errs.String())
	}
	return code, res
}

// aboutPlaces are the findings about the recipients as "path: text".
func aboutPlaces(in []config.Issue) []string {
	var out []string
	for _, i := range in {
		if strings.HasSuffix(i.Path, ".data_location") || strings.HasSuffix(i.Path, ".transfer_basis") || strings.Contains(i.Msg, "set in the admin panel") {
			out = append(out, i.Path+": "+i.Msg)
		}
	}
	return out
}

// serveSocket opens the IPC socket of the running core with h.
func serveSocket(t *testing.T, path string, h http.Handler) (stop func()) {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	var wg sync.WaitGroup
	wg.Go(func() { _ = srv.Serve(ln) })
	stop = sync.OnceFunc(func() { _ = srv.Close(); wg.Wait() })
	t.Cleanup(stop)
	return stop
}

// TestRecipients_Check is TESTING.md 599 for aldap check: a recipient
// without a place is an error with its key and exit code 1, also one that
// only the console of the running core has; the health check of a container
// warns; without an answer of the core the check says what it did not see.
func TestRecipients_Check(t *testing.T) {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l := startLevels(t, "vault", everyGroup+fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr), "console = \"edit\"\n")
	status, raw := l.do(t, http.MethodPost, "apps", l.em, helpdeskRequest(addr), nil)
	want(t, "create", status, raw, http.StatusCreated, "")
	path, sock := l.r.path, l.ctl.daemon().cfg.Server.IPCSocket

	code, res := checked(t, path)
	if w := aboutPlaces(res.Warnings); code != 0 || len(aboutPlaces(res.Errors)) != 0 || len(w) != 1 || !strings.Contains(w[0], "were not checked") {
		t.Errorf("no core answers: exit %d, errors %q, warnings %q", code, aboutPlaces(res.Errors), w)
	}
	stop := serveSocket(t, sock, l.sock)
	if code, res = checked(t, path); code != 0 || len(aboutPlaces(res.Errors)) != 0 || len(aboutPlaces(res.Warnings)) != 0 {
		t.Errorf("everybody has a place: exit %d, %+v", code, res)
	}

	l.reloadFile(t, appPlace(""))
	code, res = checked(t, path)
	if e := aboutPlaces(res.Errors); code != 1 || res.OK || len(e) != 1 || !strings.HasPrefix(e[0], "profile.app.data_location: ") {
		t.Errorf("no place in the file: exit %d, errors %q", code, e)
	}
	if code, res = checked(t, path, "--quick"); code != 0 || len(aboutPlaces(res.Errors)) != 0 || len(aboutPlaces(res.Warnings)) != 1 {
		t.Errorf("the health check: exit %d, errors %q, warnings %q", code, aboutPlaces(res.Errors), aboutPlaces(res.Warnings))
	}
	// The console sets the place of an application of the file.
	own := config.PlaceOwn
	if status, raw := ipcCall(t, l.sock, http.MethodPatch, "/v1/profiles/app", api.AppPatch{DataLocation: &own}, nil); status != http.StatusNoContent {
		t.Fatalf("the place of the admin panel: %d %s", status, raw)
	}
	if code, res = checked(t, path); code != 0 || len(aboutPlaces(res.Errors)) != 0 {
		t.Errorf("the admin panel gives the place: exit %d, errors %q", code, aboutPlaces(res.Errors))
	}
	if r := l.recipient(t, config.RecipientApp, "app"); r.Problem != "" || !r.Console {
		t.Errorf("the recipient %+v", r)
	}
	if status, raw := ipcCall(t, l.sock, http.MethodGet, "/v1/config/changes?key=profile.app.data_location", nil, nil); status != http.StatusOK || !strings.Contains(raw, `"to":"\"own\""`) {
		t.Errorf("the log of values: %d %s", status, raw)
	}
	stop()

	// A core of an earlier version has no places at all: every application
	// of its console is named.
	old := http.NewServeMux()
	old.HandleFunc("GET /v1/config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/toml")
		_, _ = io.WriteString(w, "[profile.app]\n[profile.plain]\n")
	})
	old.HandleFunc("GET /v1/profiles", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[{"name":"app"},{"name":"helpdesk"},{"name":"plain"}]`)
	})
	old.HandleFunc("GET /v1/console/values", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[{"key":"events.webhook","value":`+strconv.Quote(`[{"name":"siem","url":"https://siem.example.org/in"}]`)+`,"applies":true}]`)
	})
	stop = serveSocket(t, sock, old)
	code, res = checked(t, path)
	e := aboutPlaces(res.Errors)
	if code != 1 || len(e) != 3 || !strings.HasPrefix(e[0], "profile.app.") || !strings.HasPrefix(e[1], "events.webhook[0].data_location: ") ||
		!strings.HasPrefix(e[2], "profile.helpdesk.data_location: ") || !strings.Contains(e[2], "aldapctl app set --data-location") {
		t.Errorf("a core of an earlier version: exit %d, errors %q", code, e)
	}
	stop()

	// The store is locked: what the console has is not known.
	locked := http.NewServeMux()
	locked.HandleFunc("GET /v1/privacy/recipients", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"items":[],"unread":true}`) })
	locked.HandleFunc("GET /v1/console/values", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `[]`) })
	serveSocket(t, sock, locked)
	code, res = checked(t, path)
	if w := aboutPlaces(res.Warnings); code != 1 || len(w) != 1 || !strings.Contains(w[0], "were not checked") {
		t.Errorf("the store is locked: exit %d, warnings %q", code, w)
	}
}

// TestRecipients_Proxy is TESTING.md 602: in proxy without the personal data
// section everything without a place works as before; aldap check warns.
func TestRecipients_Proxy(t *testing.T) {
	url, got := receiver(t)
	r := startDaemonApp(t, fmt.Sprintf("[[events.webhook]]\nname = \"siem\"\nurl = %q\nbatch_interval = \"10ms\"\n", url), "")
	r.d.stop()
	r.d.state.close()
	p := &panelRun{r: r}
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, []byte(appPlace("")(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := restart(t, r)
	if err := r2.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Errorf("an application without a place: %v", err)
	}
	eventually(t, "the event at the receiver", func() bool { return strings.Contains(got(), `"bind_ok"`) })
	p.r, p.ctl = r2, r2.controller()
	if a := p.closedAlert(); a != nil || strings.Contains(r2.logs.String(), "gets no data of people") {
		t.Errorf("proxy tells of closed recipients: %+v", a)
	}
	if _, err := p.ctl.Recipients(context.Background()); err == nil {
		t.Error("proxy has a list of recipients")
	}
	code, res := checked(t, r.path)
	if w := aboutPlaces(res.Warnings); code != 0 || len(aboutPlaces(res.Errors)) != 0 || len(w) != 3 {
		t.Errorf("check in proxy: exit %d, errors %q, warnings %q", code, aboutPlaces(res.Errors), w)
	}
}
