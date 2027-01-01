package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/breached"
	"aldap/internal/config"
	"aldap/internal/events/schematest"
	"aldap/internal/tlsutil"
	"aldap/internal/vault"
)

// breachedToken is the secret part of the test links (SPEC §31.8: a link
// never reaches the log, the events, the errors or the API).
const breachedToken = "S3CR3T-link-token-Zr8Kq2Wm5Xv9"

// breachedListPassword is in the test list and meets the default policy.
const breachedListPassword = "S3CR3T-Breached-Passphrase-26"

// listServer serves a list of breached passwords over TLS with a test CA;
// mode "redirect" redirects to http, which is refused.
type listServer struct {
	*httptest.Server
	caFile string
	hits   atomic.Int32
	mode   atomic.Value
}

func newListServer(t *testing.T) *listServer {
	t.Helper()
	ca, err := tlsutil.NewCA(tlsutil.ECDSAP256, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(tlsutil.ParseSANs("127.0.0.1"), tlsutil.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s := &listServer{caFile: filepath.Join(t.TempDir(), "list-ca.pem")}
	s.mode.Store("ok")
	if err := os.WriteFile(s.caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if s.mode.Load() == "redirect" {
			http.Redirect(w, r, "http://127.0.0.1/l.txt?token="+breachedToken, http.StatusFound)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, "another-breached-phrase-1\n"+breachedListPassword+"\n")
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *listServer) link() string { return s.URL + "/lists/l.txt?token=" + breachedToken }

// startBreached starts the core in vault mode with the list of s.
func startBreached(t *testing.T, s *listServer) (*running, *controller) {
	t.Helper()
	// startLocal without vaultMode: the check stays on, served by the link.
	t.Setenv("ALDAP_SERVER_MODE", "vault")
	t.Setenv("ALDAP_VAULT_HASH_MEMORY", "19MiB")
	t.Setenv("ALDAP_VAULT_HASH_TIME", "2")
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML()+fmt.Sprintf("[vault.policy]\nbreached_urls = [%q]\nbreached_ca_file = %q\nbreached_allow_private = true\n",
		s.link(), s.caFile), localApp)
	ctl := r.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	return r, ctl
}

func breachedEvents(t *testing.T, logs, kind string) []map[string]any {
	t.Helper()
	s, err := schematest.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, `"schema":"aldap.event.v1"`) || !strings.Contains(line, `"event":"`+kind+`"`) {
			continue
		}
		var doc map[string]any
		if json.Unmarshal([]byte(line), &doc) != nil || doc["event"] != kind {
			continue
		}
		var v any
		_ = json.Unmarshal([]byte(line), &v)
		if errs := s.Validate(v); len(errs) > 0 {
			t.Errorf("%s does not match the schema: %v", kind, errs)
		}
		data, _ := doc["data"].(map[string]any)
		out = append(out, data)
	}
	return out
}

// TestBreached_Daemon: the core downloads the list at start, a password of
// the list is refused, the events and the API name the host only, and a
// download on request is conditional (SPEC §31.8).
func TestBreached_Daemon(t *testing.T) {
	s := newListServer(t)
	r, ctl := startBreached(t, s)
	waitFor(t, func() bool {
		st := ctl.BreachedStatus()
		return len(st.Sources) == 1 && st.Sources[0].LastSuccess != nil && st.Entries == 2
	})
	st := ctl.BreachedStatus()
	if src := st.Sources[0]; src.Host != "127.0.0.1" || src.Index != 1 || src.Entries != 2 || src.Error != "" || st.Stale || st.Off || st.File != nil {
		t.Fatalf("status = %+v", st)
	}
	ctx := context.Background()
	l, err := ctl.UserLinkAs(ctx, "alice.adams", "admin", config.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	a := r.ownAccount(t, "alice.adams")
	var pe *vault.PolicyError
	if err := r.d.state.vault.pw.SetPasswordByLink(ctx, &a, l.Code, []byte(breachedListPassword)); !errors.As(err, &pe) || !strings.Contains(fmt.Sprint(pe.Rules), "breached") {
		t.Fatalf("a password of the list: %v", err)
	}
	waitFor(t, func() bool { return len(breachedEvents(t, r.logs.String(), "breached_list_updated")) == 1 })
	if ev := breachedEvents(t, r.logs.String(), "breached_list_updated")[0]; ev["source_host"] != "127.0.0.1" || ev["entries"] != float64(2) {
		t.Errorf("event = %v", ev)
	}
	// On request: the server confirms the copy, nothing changes, no event.
	hits := s.hits.Load()
	if err := ctl.BreachedUpdate(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return s.hits.Load() > hits && !ctl.BreachedStatus().Updating })
	if n := len(breachedEvents(t, r.logs.String(), "breached_list_updated")); n != 1 {
		t.Errorf("%d events after a 304", n)
	}
	// A refused download keeps the list and sends breached_list_failed.
	s.mode.Store("redirect")
	if err := ctl.BreachedUpdate(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(breachedEvents(t, r.logs.String(), "breached_list_failed")) == 1 })
	if ev := breachedEvents(t, r.logs.String(), "breached_list_failed")[0]; ev["source_host"] != "127.0.0.1" || ev["reason"] != "redirect" {
		t.Errorf("event = %v", ev)
	}
	if st := ctl.BreachedStatus(); st.Entries != 2 || st.Sources[0].Error != "redirect" {
		t.Errorf("after a failure: %+v", st)
	}
}

// TestBreached_DamagedCopy: a stored list damaged while the core was
// stopped is told at the start, and «download now» brings the whole list,
// although the server says that it did not change.
func TestBreached_DamagedCopy(t *testing.T) {
	s := newListServer(t)
	r, ctl := startBreached(t, s)
	waitFor(t, func() bool { return ctl.BreachedStatus().Entries == 2 })
	r.d.stop()
	r.d.state.close()
	copies, err := filepath.Glob(filepath.Join(r.d.cfg.Store.Dir, breachedDir, "*.txt"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("copies %q %v", copies, err)
	}
	if err := os.WriteFile(copies[0], []byte("damaged\x00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := restart(t, r)
	ctl = r2.controller()
	waitFor(t, func() bool { return len(breachedEvents(t, r2.logs.String(), "breached_list_failed")) == 1 })
	if ev := breachedEvents(t, r2.logs.String(), "breached_list_failed")[0]; ev["reason"] != breached.ReasonDamaged {
		t.Errorf("event = %v", ev)
	}
	if st := ctl.BreachedStatus(); st.Entries != 0 || st.Sources[0].Error != breached.ReasonDamaged {
		t.Errorf("status = %+v", st)
	}
	if err := ctl.BreachedUpdate(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return ctl.BreachedStatus().Entries == 2 })
}

// TestNoSecretsInOutput_BreachedLinks: the token of a link reaches no log
// line, event, API answer or setting (SPEC §31.8).
func TestNoSecretsInOutput_BreachedLinks(t *testing.T) {
	s := newListServer(t)
	r, ctl := startBreached(t, s)
	waitFor(t, func() bool { return ctl.BreachedStatus().Entries == 2 })
	s.mode.Store("redirect")
	if err := ctl.BreachedUpdate(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(breachedEvents(t, r.logs.String(), "breached_list_failed")) == 1 })
	var out strings.Builder
	raw, _ := json.Marshal(ctl.BreachedStatus())
	out.Write(raw)
	settings, err := ctl.Settings()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(settings)
	out.Write(raw)
	if !strings.Contains(string(raw), `https://`+strings.TrimPrefix(s.URL, "https://")+`/…`) {
		t.Errorf("the settings do not show the link by its host: %s", raw)
	}
	files, _ := os.ReadDir(filepath.Join(r.d.cfg.Store.Dir, breachedDir))
	for _, f := range files {
		out.WriteString(f.Name())
		b, _ := os.ReadFile(filepath.Join(r.d.cfg.Store.Dir, breachedDir, f.Name()))
		out.Write(b)
	}
	r.d.stop()
	out.WriteString(r.logs.String())
	for _, marker := range []string{breachedToken, "/lists/l.txt"} {
		if strings.Contains(out.String(), marker) {
			t.Errorf("the output holds %q", marker)
		}
	}
	if !strings.Contains(out.String(), `"event":"breached_list_failed"`) {
		t.Error("the scenario did not run: no failure event")
	}
}

// TestBreached_ShownLinks: a link is shown by its host; a line left in
// that form keeps the link in force at its position.
func TestBreached_ShownLinks(t *testing.T) {
	t.Parallel()
	a := "https://lists.example.org/a.txt?token=" + breachedToken
	b := "https://user:pw@[2001:db8::1]:8443/b.txt"
	if got := shownLinks([]string{a, b, "::"}); got[0] != "https://lists.example.org/…" || got[1] != "https://[2001:db8::1]:8443/…" || got[2] != "https://…" {
		t.Errorf("shown = %v", got)
	}
	c := "https://other.example.org/c.txt"
	got := restoreLinks([]string{"https://lists.example.org/…", c, "https://[2001:db8::1]:8443/…"}, []string{a, b})
	if got[0] != a || got[1] != c || got[2] != "https://[2001:db8::1]:8443/…" {
		t.Errorf("restored = %v", got)
	}
	// A line matches the first base with a link at its position: the links
	// in force, then the others (the file while the store keeps its own).
	file := []string{c, b}
	if got := restoreLinks([]string{"https://other.example.org/…", "https://lists.example.org/…"}, []string{a}, file); got[0] != c || got[1] != "https://lists.example.org/…" {
		t.Errorf("restored from the second base = %v", got)
	}
	if got := restoreLinks([]string{"https://[2001:db8::1]:8443/…"}, []string{b}, []string{a}); got[0] != b {
		t.Errorf("the first base not preferred: %v", got)
	}
	text := fmt.Sprintf("[server]\nmode = \"vault\"\n[vault.policy]\nbreached_urls = [%q, %q]\n", c, b)
	cfg, err := config.Loader{ReadFile: func(string) ([]byte, error) { return []byte(text), nil }, Environ: func() []string { return nil }}.Load("aldap.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	stored := vault.PolicyOverride{BreachedURLs: &[]string{a}}
	if got := linkBases(cfg, vault.PolicyOverride{}); len(got) != 1 || got[0][0] != c {
		t.Errorf("bases without stored links = %v", got)
	}
	if got := linkBases(cfg, stored); len(got) != 2 || got[0][0] != c || got[1][0] != a {
		t.Errorf("bases while the admin panel may not change the policy = %v", got)
	}
	cfg.Web.Admin.ConsoleEdit = []string{config.GroupPolicy}
	if got := linkBases(cfg, stored); len(got) != 2 || got[0][0] != a || got[1][0] != c {
		t.Errorf("bases while the admin panel may change the policy = %v", got)
	}
	o := vault.PolicyOverride{BreachedURLs: &[]string{a}}
	if s := shownOverride(o); (*s.BreachedURLs)[0] != "https://lists.example.org/…" || (*o.BreachedURLs)[0] != a {
		t.Errorf("shownOverride changed the stored value or kept the link: %v", *s.BreachedURLs)
	}
}

// TestBreached_CheckSettings: the values the console keeps are checked
// with the file in force.
func TestBreached_CheckSettings(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Vault.Policy.BreachedFile = "/etc/aldap/breached.txt"
	links := func(l ...string) *[]string { return &l }
	refresh := func(s int64) *int64 { return &s }
	neg := -1
	for name, c := range map[string]struct {
		o    vault.PolicyOverride
		want string
	}{
		"nothing":     {vault.PolicyOverride{}, ""},
		"ok":          {vault.PolicyOverride{BreachedURLs: links("https://lists.example.org/a.txt")}, ""},
		"http":        {vault.PolicyOverride{BreachedURLs: links("http://lists.example.org/a.txt")}, "breached_urls[0]"},
		"internal":    {vault.PolicyOverride{BreachedURLs: links("https://10.0.0.1/a.txt")}, "internal"},
		"short":       {vault.PolicyOverride{BreachedRefresh: refresh(60)}, "breached_refresh"},
		"negative":    {vault.PolicyOverride{BreachedMaxEntries: &neg}, "breached_max_entries"},
		"empty, file": {vault.PolicyOverride{BreachedURLs: links()}, ""},
		// A line left in the shown form that matched no link in force.
		"shortened":   {vault.PolicyOverride{BreachedURLs: links("https://lists.example.org/a.txt", "https://lists.example.org/…")}, "breached_urls[1]: a shortened link"},
		"shortened 2": {vault.PolicyOverride{BreachedURLs: links("https://…")}, "breached_urls[0]: a shortened link"},
	} {
		err := checkBreachedSettings(cfg, c.o, vault.PolicyOverride{})
		if (c.want == "") != (err == nil) || (err != nil && (!strings.Contains(err.Error(), c.want) || !errors.Is(err, api.ErrBadRequest))) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "lists.example.org") {
			t.Errorf("%s: the error quotes the link: %v", name, err)
		}
	}
	noFile := config.Default()
	if err := checkBreachedSettings(noFile, vault.PolicyOverride{BreachedURLs: links()}, vault.PolicyOverride{}); err == nil {
		t.Error("no list at all is accepted")
	}
	off := config.Default()
	off.Vault.Policy.BreachedCheck = "off"
	if err := checkBreachedSettings(off, vault.PolicyOverride{BreachedURLs: links("https://lists.example.org/a.txt")}, vault.PolicyOverride{}); err == nil {
		t.Error("links with breached_check = \"off\" are accepted")
	}
	// Stored values sent back unchanged with the check off: the other
	// settings can still be saved; a change is refused.
	stored := vault.PolicyOverride{BreachedURLs: links("https://lists.example.org/a.txt"), BreachedRefresh: refresh(7200)}
	same := vault.PolicyOverride{BreachedURLs: links("https://lists.example.org/a.txt"), BreachedRefresh: refresh(7200)}
	if err := checkBreachedSettings(off, same, stored); err != nil {
		t.Errorf("unchanged values with the check off: %v", err)
	}
	same.BreachedRefresh = refresh(10800)
	if err := checkBreachedSettings(off, same, stored); !errors.Is(err, api.ErrBadRequest) {
		t.Errorf("a change with the check off: %v", err)
	}
}

// TestBreached_NoVault: outside vault and standalone the controller
// reports the lists off instead of reaching a missing state.
func TestBreached_NoVault(t *testing.T) {
	r := startDaemon(t, "")
	ctl := r.controller()
	if st := ctl.BreachedStatus(); !st.Off || st.Sources == nil {
		t.Errorf("status = %+v", st)
	}
	if err := ctl.BreachedUpdate(); !errors.Is(err, api.ErrNotVault) {
		t.Errorf("update: %v", err)
	}
}

// TestBreached_StaleCheck: aldap check warns about a list that is missing
// or older than twice breached_refresh, by host.
func TestBreached_StaleCheck(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Server.Mode = "vault"
	cfg.Store.Dir = t.TempDir()
	cfg.Vault.Policy.BreachedURLs = []string{"https://lists.example.org/a.txt?token=" + breachedToken}
	if got := staleBreached(cfg, time.Now()); len(got) != 0 {
		t.Errorf("without the directory of copies: %v", got)
	}
	if err := os.MkdirAll(filepath.Join(cfg.Store.Dir, breachedDir), 0o700); err != nil {
		t.Fatal(err)
	}
	got := staleBreached(cfg, time.Now())
	if len(got) != 1 || got[0].Path != "vault.policy.breached_urls" || !strings.Contains(got[0].Msg, "lists.example.org") || strings.Contains(got[0].Msg, breachedToken) {
		t.Errorf("warnings = %+v", got)
	}
	cfg.Server.Mode = "proxy"
	if got := staleBreached(cfg, time.Now()); len(got) != 0 {
		t.Errorf("proxy mode: %v", got)
	}
}
