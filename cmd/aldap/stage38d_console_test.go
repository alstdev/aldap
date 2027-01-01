package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/cfgstore"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/webapi"
)

const apiTestToken = "api-token-0123456789abcdef0123456789abcdef"

// apiTable is an [api] of the file on port with the built-in CA.
func apiTable(port int) string {
	return fmt.Sprintf("[api]\nenabled = true\nlisten = \"127.0.0.1:%d\"\ntls.builtin = true\n[[api.token]]\nname = \"mon\"\ntoken = %q\nscopes = [\"admin\"]\n", port, apiTestToken)
}

// takePort takes an address until the test ends.
func takePort(t *testing.T, addr string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

// openAPI opens the API of a started core as run does and returns the
// error that would end the start.
func openAPI(t *testing.T, r *running) error {
	t.Helper()
	r.d.cfg.Server.IPCSocket = filepath.Join(t.TempDir(), "s")
	rt := &apiRuntime{listen: apiListenOf(r.d.cfg)}
	rt.srv = api.New(apiOptions(r.d, r.controller(), nil))
	ctx, cancel := context.WithCancel(context.Background())
	rt.cancel = cancel
	t.Cleanup(rt.stop)
	return rt.open(ctx, r.d)
}

// opens reports whether something answers at addr.
func opens(addr string) bool {
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// failedReload returns the errors of the last event config_reload that
// failed.
func failedReload(r *running) []string {
	var out []string
	for _, e := range r.d.state.bus.Last(200) {
		if e.Event == events.ConfigReload && e.Data["ok"] == false {
			out, _ = e.Data["errors"].([]string)
		}
	}
	return out
}

// kinds are the kinds of the values that do not apply.
func kinds(t *testing.T, r *running) []string {
	t.Helper()
	items, err := r.controller().unapplied(r.d)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it.Detail == "" {
			t.Errorf("%s without a reason", it.Kind)
		}
		out = append(out, it.Kind)
	}
	return out
}

// TestStage38d_LinksOfDraft: a link that may hold a token shows its host
// only, on the page of the key, in the draft and in the list of the values.
// A table left as it was keeps its whole link by its name, and a shortened
// link that belongs to no table is refused.
func TestStage38d_LinksOfDraft(t *testing.T) {
	const word, next = "T0KEN-of-the-link", "T0KEN-typed-anew"
	l := startLevels(t, "proxy", "", "[[notify.channel]]\nname = \"chat\"\ntype = \"webhook\"\nurl = \"https://127.0.0.1:9/services/"+word+"\"\nmin_level = \"high\"\n")
	l.permitFor(t, l.sock, l.em)
	hidden := func(what, raw string, words ...string) {
		t.Helper()
		for _, w := range words {
			if strings.Contains(raw, w) {
				t.Errorf("%s shows the token of a link: %s", what, raw)
			}
		}
	}
	var key api.KeyInfo
	status, raw := l.do(t, http.MethodGet, "config/key?key=notify.channel", l.em, nil, &key)
	want(t, "key", status, raw, http.StatusOK, "")
	hidden("the page of the key", raw, word)
	if !strings.Contains(key.Value, `"https://127.0.0.1:9/…"`) {
		t.Fatalf("the value of the key: %s", key.Value)
	}
	channel := func(name, link, level string) string {
		return fmt.Sprintf(`{"name":%q,"type":"webhook","url":%q,"min_level":%q,"parse_mode":"MarkdownV2","api_base":"https://api.telegram.org","smtp_port":587,"tls":"starttls","method":"POST","timeout":"10s","retry":{"max":1,"backoff":"1s","max_backoff":"1s"}}`, name, link, level)
	}
	const short = "https://127.0.0.1:9/…"
	stored := func() string {
		t.Helper()
		dr, ok, err := l.r.d.state.vault.cfgs.Draft(l.draftNow(t, l.em).Account)
		if err != nil || !ok {
			t.Fatalf("no draft: %v", err)
		}
		return dr.Values["notify.channel"]
	}

	// The level changes, a second channel comes with a link of its own.
	d := l.save(t, "notify.channel", "["+channel("chat", short, "medium")+","+channel("second", "https://127.0.0.1:9/hooks/"+next, "high")+"]")
	if len(d.Errors) != 0 {
		t.Fatalf("a table left with its link: %v", d.Errors)
	}
	if got := stored(); !strings.Contains(got, word) || !strings.Contains(got, next) {
		t.Errorf("the draft lost a link: %s", got)
	}
	status, raw = l.do(t, http.MethodGet, "draft", l.em, nil, nil)
	want(t, "draft", status, raw, http.StatusOK, "")
	hidden("the draft", raw, word, next)

	// The link typed into the draft stays as well, in another order.
	d = l.save(t, "notify.channel", "["+channel("second", short, "low")+","+channel("chat", short, "medium")+"]")
	if len(d.Errors) != 0 {
		t.Fatalf("the draft saved again: %v", d.Errors)
	}
	var kept []struct{ Name, URL string }
	if err := json.Unmarshal([]byte(stored()), &kept); err != nil || len(kept) != 2 || !strings.HasSuffix(kept[0].URL, next) || !strings.HasSuffix(kept[1].URL, word) {
		t.Errorf("links by name: %+v, %v", kept, err)
	}

	// Another name or another host has no link to keep.
	for name, value := range map[string]string{"another name": channel("other", short, "high"), "another host": channel("chat", "https://192.0.2.9/…", "high")} {
		d = l.save(t, "notify.channel", "["+value+"]")
		if len(d.Errors) != 1 || !strings.Contains(d.Errors[0].Msg, "shortened link") {
			t.Errorf("%s: %v", name, d.Errors)
		}
	}

	l.approve(t, "notify.channel", "["+channel("chat", short, "medium")+"]")
	if got := l.ctl.daemon().cfg.Notify.Channels[0].URL; !strings.HasSuffix(got, word) {
		t.Errorf("the link in force: %s", got)
	}
	vals, err := l.ctl.ConsoleValues()
	if err != nil || len(vals) != 1 || !strings.Contains(vals[0].Value, short) {
		t.Fatalf("values of the admin panel: %+v, %v", vals, err)
	}
	hidden("the list of the values", vals[0].Value, word)
}

// TestStage38d_CertificateOfTheAPI: the draft refuses a certificate and a
// CA of the clients the start could not read, and checking it creates
// nothing on the server.
func TestStage38d_CertificateOfTheAPI(t *testing.T) {
	l := startLevels(t, "proxy", "", apiTable(freePort(t)))
	l.permitFor(t, l.sock, l.em)
	for name, kv := range map[string][]string{
		"client_ca":   {"api.client_auth", `"require"`, "api.client_ca", `"/nonexistent/api-client-ca.pem"`},
		"certificate": {"api.tls.builtin", "false", "api.tls.cert", `"/nonexistent/api.crt"`, "api.tls.key", `"/nonexistent/api.key"`},
	} {
		d := l.save(t, kv...)
		if !slices.ContainsFunc(d.Errors, func(is config.Issue) bool { return strings.Contains(is.Msg, "/nonexistent/api") }) {
			t.Errorf("%s: %v", name, d.Errors)
		}
		status, raw := l.do(t, http.MethodDelete, "draft", l.em, nil, nil)
		want(t, "delete", status, raw, http.StatusNoContent, "")
	}
	dir := filepath.Join(t.TempDir(), "made", "by", "a-draft")
	d := l.save(t, "tls.ca_dir", strconv.Quote(dir), "tls.auto_init", "true", "api.listen", strconv.Quote(fmt.Sprintf("127.0.0.1:%d", freePort(t))))
	if len(d.Errors) != 0 {
		t.Errorf("a CA the start creates: %v", d.Errors)
	}
	if _, err := os.Stat(filepath.Dir(dir)); err == nil {
		t.Error("the check of a draft wrote to the disk of the server")
	}
}

// TestStage38d_ListenerOfThisProcess: an address of the API that overlaps
// with one this process has open is taken by nobody else.
func TestStage38d_ListenerOfThisProcess(t *testing.T) {
	port := freePort(t)
	l := startLevels(t, "proxy", "", apiTable(port))
	takePort(t, fmt.Sprintf("127.0.0.1:%d", port)) // the API of this process
	l.ctl.apiOpen.Store(l.r.d.cfg)
	l.permitFor(t, l.sock, l.em)
	if d := l.save(t, "api.listen", fmt.Sprintf(`"0.0.0.0:%d"`, port)); len(d.Errors) > 0 {
		t.Errorf("every address of the server on the port of the API: %v", d.Errors)
	}
	other := freePort(t)
	takePort(t, fmt.Sprintf("127.0.0.1:%d", other))
	if d := l.save(t, "api.listen", fmt.Sprintf(`"127.0.0.1:%d"`, other)); len(d.Errors) != 1 || !strings.Contains(d.Errors[0].Msg, "api.listen") {
		t.Errorf("a port of another process: %v", d.Errors)
	}
}

func TestSameListener(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"127.0.0.1:443", "127.0.0.1:443", true},
		{"127.0.0.1:443", "0.0.0.0:443", true},
		{"[::]:443", "127.0.0.1:443", true},
		{":443", "192.0.2.1:443", true},
		{"localhost:443", "127.0.0.1:443", true},
		{"[::1]:443", "localhost:443", true},
		{"[2001:db8::1]:443", "[2001:db8:0::1]:443", true},
		{"127.0.0.1:443", "0.0.0.0:444", false},
		{"192.0.2.1:443", "192.0.2.2:443", false},
		{"localhost:443", "192.0.2.1:443", false},
		{"[::1]:443", "127.0.0.1:443", false},
		{"no address", "no address", true},
	} {
		if sameListener(tc.a, tc.b) != tc.same || sameListener(tc.b, tc.a) != tc.same {
			t.Errorf("%s and %s: want %v", tc.a, tc.b, tc.same)
		}
	}
}

// TestStage38d_StartWithTakenAddress: an address of the API that cannot be
// opened at the start is left out alone. The API of the file opens with the
// certificates of the clients the console asks for, and a sink left out at
// the same start is named too.
func TestStage38d_StartWithTakenAddress(t *testing.T) {
	listen, metrics := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	l := startLevels(t, "proxy", "", apiTable(n))
	l.approve(t, "api.client_auth", `"require"`, "api.client_ca", strconv.Quote(filepath.Join(l.r.caDir, "ca.crt")),
		"api.metrics.enabled", "true", "api.metrics.listen", strconv.Quote(metrics), "server.shutdown_timeout", `"7s"`)
	// A channel kept from before the permission of SPEC §42.9.
	plain := cfgstore.Value{Key: "notify.channel", Changed: time.Now().UTC(), By: "it",
		Value: `[{"name":"duty","type":"email","smtp_host":"192.0.2.25","from":"insigno@example.org","to":["duty@example.org"],"tls":"none","events":["attack_start"],"smtp_port":587,"min_level":"high","parse_mode":"MarkdownV2","api_base":"https://api.telegram.org","method":"POST","timeout":"10s","retry":{"max":1,"backoff":"1s","max_backoff":"1s"}}]`}
	if err := l.r.d.state.vault.cfgs.Apply("", []cfgstore.Value{plain}, nil); err != nil {
		t.Fatal(err)
	}
	takePort(t, metrics)
	r2 := l.again(t)
	if a := r2.d.cfg.API; !a.Enabled || a.Listen != listen || a.ClientAuth != "require" || a.Metrics.Listen == metrics {
		t.Errorf("the API of the start: enabled %v, listen %s, client_auth %s, metrics %q", a.Enabled, a.Listen, a.ClientAuth, a.Metrics.Listen)
	}
	if got := kinds(t, r2); !slices.Equal(got, []string{webapi.UnappliedPlaintext, webapi.UnappliedAPIAddress}) && !slices.Equal(got, []string{webapi.UnappliedAPIAddress, webapi.UnappliedPlaintext}) {
		t.Errorf("not applied: %v", got)
	}
	for key, applies := range map[string]bool{"server.shutdown_timeout": true, "api.client_auth": true, "api.client_ca": true, "api.metrics.listen": false, "notify.channel": false} {
		if r2.d.console.applies(key) != applies {
			t.Errorf("%s applies: %v, want %v", key, !applies, applies)
		}
	}
	reasons := failedReload(r2)
	if len(reasons) != 2 || !strings.Contains(strings.Join(reasons, "\n"), "api.metrics.listen") || !strings.Contains(strings.Join(reasons, "\n"), "allow_plaintext") {
		t.Errorf("the event names %q", reasons)
	}
	if err := openAPI(t, r2); err != nil {
		t.Fatalf("the start of the core ends: %v", err)
	}
	if !opens(listen) {
		t.Error("the API of the file does not listen")
	}

	// A reload changes nothing of it: the listeners open at a start only.
	next, st := reloadConsole(r2.d.fileConfig(), r2.d.state, r2.d.opts, r2.d.log)
	if next.API.Metrics.Listen == metrics || len(st.reasons()) != 2 {
		t.Errorf("after a reload: metrics %q, %q", next.API.Metrics.Listen, st.reasons())
	}
	// Another address is a new value: it waits for the next start.
	free := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	if err := r2.d.state.vault.cfgs.Apply("", []cfgstore.Value{{Key: "api.metrics.listen", Value: strconv.Quote(free), Changed: time.Now().UTC(), By: "it"}}, nil); err != nil {
		t.Fatal(err)
	}
	if next, st = reloadConsole(r2.d.fileConfig(), r2.d.state, r2.d.opts, r2.d.log); next.API.Metrics.Listen != free || len(st.reasons()) != 1 {
		t.Errorf("another address: metrics %q, %q", next.API.Metrics.Listen, st.reasons())
	}
}

// TestStage38d_StartWithoutProtection: when the files of the protection the
// console set are gone, the API does not open on TCP, neither with the
// settings of the file; the core, the IPC socket and LDAP start.
func TestStage38d_StartWithoutProtection(t *testing.T) {
	port := freePort(t)
	listen := fmt.Sprintf("127.0.0.1:%d", port)
	l := startLevels(t, "proxy", "", apiTable(port))
	ca := filepath.Join(t.TempDir(), "clients.pem")
	pem, err := os.ReadFile(filepath.Join(l.r.caDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	metrics := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l.approve(t, "api.client_auth", `"require"`, "api.client_ca", strconv.Quote(ca), "server.shutdown_timeout", `"7s"`,
		"api.metrics.enabled", "true", "api.metrics.listen", strconv.Quote(metrics))
	if err := os.Rename(ca, ca+".gone"); err != nil {
		t.Fatal(err)
	}
	r2 := l.again(t)
	if err := openAPI(t, r2); err != nil {
		t.Fatalf("the start of the core ends: %v", err)
	}
	if opens(listen) || opens(metrics) {
		t.Error("the API is open without the certificates of the clients")
	}
	if got := kinds(t, r2); !slices.Equal(got, []string{webapi.UnappliedAPIClosed}) {
		t.Errorf("not applied: %v", got)
	}
	if got := failedReload(r2); len(got) != 1 || !strings.Contains(got[0], "not open on TCP") || !strings.Contains(got[0], ca) {
		t.Errorf("the event names %q", got)
	}
	if got := time.Duration(r2.d.cfg.Server.ShutdownTimeout); got != 7*time.Second {
		t.Errorf("another value of the admin panel is left out too: %v", got)
	}
	if next, _ := reloadConsole(r2.d.fileConfig(), r2.d.state, r2.d.opts, r2.d.log); next.API.Enabled {
		t.Error("a reload says that the API is open")
	}
}

// TestStage38d_StartWithBothTaken: every address of the console that cannot
// be opened is left out with its own reason. An address of the file is not:
// the start ends as it does with the file alone.
func TestStage38d_StartWithBothTaken(t *testing.T) {
	port := freePort(t)
	file := fmt.Sprintf("127.0.0.1:%d", port)
	l := startLevels(t, "proxy", "", apiTable(port))
	listen, metrics := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l.approve(t, "api.listen", strconv.Quote(listen), "api.metrics.enabled", "true", "api.metrics.listen", strconv.Quote(metrics))
	takePort(t, listen)
	takePort(t, metrics)
	r2 := l.again(t)
	if got := kinds(t, r2); !slices.Equal(got, []string{webapi.UnappliedAPIAddress, webapi.UnappliedAPIAddress}) {
		t.Errorf("not applied: %v", got)
	}
	got := strings.Join(failedReload(r2), "\n")
	if !strings.Contains(got, "api.listen: ") || !strings.Contains(got, "api.metrics.listen: ") {
		t.Errorf("the event names %q", got)
	}
	if a := r2.d.cfg.API; !a.Enabled || a.Listen != file {
		t.Errorf("the API of the start: enabled %v, listen %s, want %s", a.Enabled, a.Listen, file)
	}
	if err := openAPI(t, r2); err != nil {
		t.Fatalf("the start of the core ends: %v", err)
	}

	// The address of the file is taken, and the console sets another one.
	if err := r2.d.state.vault.cfgs.Apply("", nil, []string{"api.listen"}); err != nil {
		t.Fatal(err)
	}
	r2.d.stop()
	r2.d.state.close()
	r3 := restart(t, r2)
	if got := kinds(t, r3); !slices.Equal(got, []string{webapi.UnappliedAPIAddress}) {
		t.Errorf("not applied with the address of the file taken: %v", got)
	}
	if err := openAPI(t, r3); err == nil {
		t.Error("the core starts without the address of the file")
	}
}

// TestStage38d_StartKeepsProtectionOrCloses: the address of the file does
// not go with the TLS of the console, so that the API stays closed instead
// of taking the settings of the file alone.
func TestStage38d_StartKeepsProtectionOrCloses(t *testing.T) {
	file := fmt.Sprintf("0.0.0.0:%d", freePort(t))
	l := startLevels(t, "proxy", "", strings.Replace(apiTable(1), "127.0.0.1:1", file, 1))
	busy := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l.approve(t, "api.listen", strconv.Quote(busy), "api.tls.builtin", "false", "server.shutdown_timeout", `"7s"`)
	takePort(t, busy)
	r2 := l.again(t)
	if err := openAPI(t, r2); err != nil {
		t.Fatalf("the start of the core ends: %v", err)
	}
	if got := kinds(t, r2); r2.d.cfg.API.Enabled || !slices.Equal(got, []string{webapi.UnappliedAPIClosed}) || time.Duration(r2.d.cfg.Server.ShutdownTimeout) != 7*time.Second {
		t.Errorf("api.enabled %v, not applied %v, shutdown_timeout %v", r2.d.cfg.API.Enabled, got, r2.d.cfg.Server.ShutdownTimeout)
	}
}
