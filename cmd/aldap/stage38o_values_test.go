package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/appstore"
	"aldap/internal/cfgstore"
	"aldap/internal/config"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// The keys set in two places (SPEC §32.11, §33.9): which place decides, and
// where it is told.

const (
	keyLockMax   = "ratelimit.ip.max_failures"
	keyMinLength = "vault.policy.min_length"
	keyHistory   = "vault.policy.history"
	keyAppTitle  = "profile.app.title"
	keyAppSecond = "profile.app.second_factor"
	keyAppEnd    = "profile.app.transition_until"
)

// twoPlaces runs a daemon whose file gives a key of level 3, one of a group,
// the title of app and the end of its transition period, with values of the
// admin panel for each of them and for two keys the file does not give.
func twoPlaces(t *testing.T) *levelRun {
	t.Helper()
	l := startLevels(t, "vault", "[ratelimit.ip]\nmax_failures = 50\n[vault.policy]\nmin_length = 16\n", "title = \"From the file\"\ntransition_until = \"2035-01-01T00:00:00Z\"\n")
	v := l.r.d.state.vault
	minLen, history, title, second := 30, 7, "From the admin panel", false
	for i, err := range []error{
		v.pw.SetPolicyOverride(vault.PolicyOverride{MinLength: &minLen, History: &history}),
		v.apps.SetEdit("app", appstore.Edit{Title: &title, SecondFactor: &second}, "it"),
		v.pw.SetTransition("app", time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC)),
		v.cfgs.Apply("", []cfgstore.Value{{Key: keyLockMax, Value: "60", By: "it"}}, nil),
	} {
		if err != nil {
			t.Fatalf("value %d: %v", i, err)
		}
	}
	l.reloadFile(t, func(s string) string { return s })
	return l
}

func (l *levelRun) values(t *testing.T) map[string]api.ConsoleValue {
	t.Helper()
	var list []api.ConsoleValue
	status, raw := ipcCall(t, l.sock, http.MethodGet, "/v1/console/values", nil, &list)
	want(t, "values of the admin panel", status, raw, http.StatusOK, "")
	out := map[string]api.ConsoleValue{}
	for _, v := range list {
		out[v.Key] = v
	}
	if len(out) != len(list) {
		t.Fatalf("a key is listed twice: %s", raw)
	}
	return out
}

// TestStage38o_ConsoleValues: the list has every value of the admin panel,
// whichever part of it set the value, says whether it applies and what else
// gives the key; the overview names the keys it decides over the file.
func TestStage38o_ConsoleValues(t *testing.T) {
	l := twoPlaces(t)
	got := l.values(t)
	for key, w := range map[string]api.ConsoleValue{
		keyLockMax:   {Value: "60", Applies: true, Level3: true, Given: config.OriginFile},
		keyMinLength: {Value: "30", Given: config.OriginFile},
		keyHistory:   {Value: "7", Applies: true},
		keyAppTitle:  {Value: `"From the admin panel"`, Given: config.OriginFile},
		keyAppSecond: {Value: "false", Applies: true},
		keyAppEnd:    {Value: `"2034-01-01T00:00:00Z"`, Given: config.OriginFile},
	} {
		g := got[key]
		if g.Value != w.Value || g.Applies != w.Applies || g.Level3 != w.Level3 || g.Given != w.Given {
			t.Errorf("%s: %+v, want %+v", key, g, w)
		}
		delete(got, key)
	}
	if len(got) != 0 {
		t.Errorf("more values: %+v", got)
	}
	overview := func(em webapi.Login) []string {
		var ov webapi.Overview
		status, raw := l.do(t, http.MethodGet, "overview", em, nil, &ov)
		want(t, "overview", status, raw, http.StatusOK, "")
		return ov.Twice
	}
	if twice := overview(l.em); !slices.Equal(twice, []string{keyLockMax}) {
		t.Errorf("the overview names %v", twice)
	}
	// With the permissions the admin panel decides the others too.
	l.reloadFile(t, func(s string) string {
		s = strings.Replace(s, "[web.admin]\n", "[web.admin]\n"+consoleEdit, 1)
		return strings.Replace(s, "[profile.app]\n", "[profile.app]\nconsole = \"edit\"\n", 1)
	})
	if twice := overview(l.em); !slices.Equal(twice, []string{keyAppTitle, keyAppEnd, keyLockMax, keyMinLength}) {
		t.Errorf("with the permissions the overview names %v", twice)
	}
}

// TestStage38o_ApplyConfig: a new file answers with the keys whose new value
// does not apply, because the admin panel decides them, and with no other.
func TestStage38o_ApplyConfig(t *testing.T) {
	l := twoPlaces(t)
	put := func(edit func(string) string) []string {
		t.Helper()
		b, err := os.ReadFile(l.r.path)
		if err != nil {
			t.Fatal(err)
		}
		res, err := l.ctl.ApplyConfig(context.Background(), []byte(edit(string(b))))
		if err != nil {
			t.Fatal(err)
		}
		return res.Overridden
	}
	if got := put(func(s string) string { return strings.Replace(s, "min_length = 16", "min_length = 17", 1) }); len(got) != 0 {
		t.Errorf("a key the file decides: %v", got)
	}
	if got := put(func(s string) string { return strings.Replace(s, "max_failures = 50", "max_failures = 70", 1) }); !slices.Equal(got, []string{keyLockMax}) {
		t.Errorf("a key the admin panel decides: %v", got)
	}
	if got := l.ctl.daemon().cfg.Ratelimit.IP.MaxFailures; got != 60 {
		t.Errorf("in force: %d", got)
	}
	if got := put(func(s string) string { return s + "\n" }); len(got) != 0 {
		t.Errorf("nothing changed: %v", got)
	}
}

// TestStage38o_Level3Environment: a variable of the environment decides a key
// of level 3 too: the value applied earlier is kept and named, and a new one
// is refused.
func TestStage38o_Level3Environment(t *testing.T) {
	t.Setenv("ALDAP_RATELIMIT_IP_MAX_FAILURES", "40")
	l := twoPlaces(t)
	if got := l.ctl.daemon().cfg.Ratelimit.IP.MaxFailures; got != 40 {
		t.Errorf("in force: %d", got)
	}
	if v := l.values(t)[keyLockMax]; v.Applies || v.Given != config.OriginEnvironment || v.Value != "60" {
		t.Errorf("listed as %+v", v)
	}
	status, raw := l.do(t, http.MethodPut, "draft", l.em, api.DraftValue{Key: keyLockMax, Value: "70"}, nil)
	want(t, "a new value", status, raw, http.StatusBadRequest, "")
}

// TestStage38o_ReadOnlyNotice: with console_read_only nothing of the admin
// panel applies, so the notice names the permission and not the places.
func TestStage38o_ReadOnlyNotice(t *testing.T) {
	l := twoPlaces(t)
	twice := func() (n int) {
		if ci := l.ctl.Console(); ci.Notice != nil {
			for _, i := range ci.Notice.Items {
				if i.Kind == webapi.UnappliedTwice {
					n++
				}
			}
		}
		return n
	}
	if twice() != 1 {
		t.Errorf("before: %+v", l.ctl.Console().Notice)
	}
	l.reloadFile(t, func(s string) string {
		return strings.Replace(s, "[web.admin]\n", "[web.admin]\nconsole_read_only = true\n", 1)
	})
	if ci := l.ctl.Console(); twice() != 0 || ci.Notice == nil {
		t.Errorf("with console_read_only: %+v", ci.Notice)
	}
}

// TestStage38o_ResetValues: console reset returns a key of any part of the
// admin panel, and --all every one.
func TestStage38o_ResetValues(t *testing.T) {
	l := twoPlaces(t)
	v := l.r.d.state.vault
	reset := func(req api.ResetRequest) []string {
		t.Helper()
		var res api.ResetResult
		status, raw := ipcCall(t, l.sock, http.MethodPost, "/v1/console/values/reset", req, &res)
		want(t, "reset", status, raw, http.StatusOK, "")
		return res.Keys
	}
	if got := reset(api.ResetRequest{Keys: []string{keyHistory, keyAppTitle}}); len(got) != 2 {
		t.Errorf("returned %v", got)
	}
	left := l.values(t)
	if _, ok := left[keyHistory]; ok || len(left) != 4 {
		t.Errorf("after two keys: %v", sortedKeys(left))
	}
	if pol, err := v.pw.Policy(); err != nil || pol.History == 7 || pol.MinLength != 16 {
		t.Errorf("the policy in force: %+v %v", pol, err)
	}
	status, raw := ipcCall(t, l.sock, http.MethodPost, "/v1/console/values/reset", api.ResetRequest{Keys: []string{keyHistory}}, nil)
	want(t, "a key without a value", status, raw, http.StatusNotFound, "not_found")
	if got := reset(api.ResetRequest{All: true}); !slices.Equal(got, []string{keyAppSecond, keyAppEnd, keyLockMax, keyMinLength}) {
		t.Errorf("every key: %v", got)
	}
	if left := l.values(t); len(left) != 0 {
		t.Errorf("after every key: %v", sortedKeys(left))
	}
	if got := l.ctl.daemon().cfg.Ratelimit.IP.MaxFailures; got != 50 {
		t.Errorf("the value of the file: %d", got)
	}
}

// TestStage38o_TransitionConfirmed: an end of the transition period that a
// person on the server confirmed takes the place of the one set on the page
// of the application.
func TestStage38o_TransitionConfirmed(t *testing.T) {
	l := twoPlaces(t)
	l.permitFor(t, l.sock, l.em)
	l.approve(t, keyAppEnd, `"2036-01-01T00:00:00Z"`)
	if got := l.ctl.daemon().cfg.Profiles["app"].Transition(); got.Year() != 2036 {
		t.Errorf("the end in force: %v", got)
	}
	if _, ok, err := l.r.d.state.vault.pw.TransitionOverride("app"); ok || err != nil {
		t.Errorf("the earlier end stayed: %t %v", ok, err)
	}
}

// TestEditFields_Complete: every value of appstore.Edit has its key, so that
// none of them applies, or is left out, without a look at the file.
func TestEditFields_Complete(t *testing.T) {
	t.Parallel()
	text, flag, age := "x", true, int64(60)
	e := appstore.Edit{Title: &text, Group: &text, SecondFactor: &flag, Password: &text, AppPassword: &text, AppPasswordMaxAgeS: &age,
		InactiveAfter: &text, InactiveWarning: &text, InactiveRestore: &text, DataLocation: &text, TransferBasis: &text}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "changed")
	delete(fields, "changed_by")
	list := editFields("app", e, nil)
	if len(list) != len(fields) {
		t.Errorf("%d keys for %d values", len(list), len(fields))
	}
	cfg := config.Default()
	cfg.Profiles = map[string]*config.Profile{"app": config.DefaultProfile()}
	for _, f := range list {
		if f.text == "" {
			t.Errorf("%s has no text", f.key)
		}
		if _, err := cfg.LookupKey(f.key); err != nil {
			t.Errorf("%s: %v", f.key, err)
		}
		only := editOnly("app", e, func(key string) bool { return key == f.key })
		n := 0
		for _, g := range editFields("app", only, nil) {
			if g.text != "" {
				n++
			}
		}
		if n != 1 || only.Empty() {
			t.Errorf("%s alone keeps %d values", f.key, n)
		}
	}
	if none := editOnly("app", e, func(string) bool { return false }); !none.Empty() {
		t.Errorf("left: %+v", none)
	}
}

// TestCheckTwice: aldap check names the keys that the file it checks and the
// admin panel of the running server give two values, and which one applies.
func TestCheckTwice(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := new(net.ListenConfig).Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	values := []api.ConsoleValue{
		{Key: keyLockMax, Value: "60", Applies: true, Level3: true}, {Key: keyMinLength, Value: "30"}, {Key: keyHistory, Value: "7", Applies: true},
		{Key: "vault.policy.max_length", Value: "100"}, {Key: "profile.app.title", Value: `"Other"`},
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(values)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	load := func(extra string) *config.Config {
		t.Helper()
		text := "[server]\nmode = \"vault\"\nipc_socket = \"" + sock + "\"\n" + extra +
			"[store]\ndir = \"/var/lib/aldap\"\n[ratelimit.ip]\nmax_failures = 50\n[vault.policy]\nmin_length = 16\nmax_length = 100\n[profile.app]\ntitle = \"App\"\n"
		cfg, err := config.Loader{ReadFile: func(string) ([]byte, error) { return []byte(text), nil }, Environ: func() []string { return nil }}.Load("aldap.toml", true)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	check := func(cfg *config.Config, quick bool) string {
		var res checkResult
		checkTwice(cfg, quick, &res)
		out := make([]string, 0, len(res.Warnings))
		for _, w := range res.Warnings {
			out = append(out, w.Msg)
		}
		return strings.Join(out, "\n")
	}
	got := check(load(""), false)
	if !strings.Contains(got, "the admin panel decides: "+keyLockMax+";") || !strings.Contains(got, "not the ones of the admin panel: "+keyMinLength+", profile.app.title") ||
		strings.Contains(got, keyHistory) || strings.Contains(got, "max_length") {
		t.Errorf("the warnings:\n%s", got)
	}
	got = check(load("[web.admin]\nconsole_edit = [\"policy\"]\n"), false)
	if !strings.Contains(got, "the admin panel decides: "+keyLockMax+", "+keyMinLength+";") || !strings.Contains(got, "not the ones of the admin panel: profile.app.title") {
		t.Errorf("with the permission:\n%s", got)
	}
	if got := check(load("[web.admin]\nconsole_read_only = true\n"), false); strings.Contains(got, "the admin panel decides") {
		t.Errorf("with console_read_only:\n%s", got)
	}
	if got := check(load(""), true); got != "" {
		t.Errorf("the quick check asked the server:\n%s", got)
	}
	_ = srv.Close()
	if got := check(load(""), false); !strings.Contains(got, "were not checked") {
		t.Errorf("without a server:\n%s", got)
	}
}

// TestCheckMembership: aldap check names the applications that take the
// default of require_membership, and only those the key matters for.
func TestCheckMembership(t *testing.T) {
	t.Parallel()
	profile := func(name, body string) string { return "[profile." + name + "]\nlisten = [\":1\"]\n" + body }
	text := profile("silent", "") + profile("also", "filter = \"(cn=x)\"\n") + profile("own", "auth = \"local\"\n") + profile("trap", "mode = \"honeypot\"\n") +
		profile("closed", "[profile.closed.user_bind]\nallow = false\n") + profile("written", "[profile.written.user_bind]\nrequire_membership = true\n") +
		profile("open", "[profile.open.user_bind]\nrequire_membership = false\n")
	cfg, err := config.Loader{ReadFile: func(string) ([]byte, error) { return []byte(text), nil }, Environ: func() []string { return nil }}.Load("aldap.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Profiles["silent"].UserBind.RequireMembership || cfg.Profiles["open"].UserBind.RequireMembership {
		t.Error("the default is not true, or a written false is lost")
	}
	var res checkResult
	checkMembership(cfg, &res)
	if len(res.Warnings) != 1 || !strings.HasPrefix(res.Warnings[0].Msg, "not written for also, silent: ") {
		t.Errorf("warnings: %+v", res.Warnings)
	}
}
