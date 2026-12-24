package main

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/privacy"
	"aldap/internal/vault"
)

// cliSettings is the settings panel behind the real API of the tests:
// it keeps the request and checks a value the way the controller does.
type cliSettings struct {
	mu     sync.Mutex
	stored api.SettingsRequest
	last   *api.SettingsRequest
	// password is [web.portal] password; "" = no choice, as outside vault.
	password string
	// noPolicy leaves out the policy, as in proxy with a user page.
	noPolicy bool
	// noDirectory leaves out the name of the password of the directory, as
	// in standalone.
	noDirectory bool
	// names are the accounts of the directory copy.
	names []string
}

func (f *cliSettings) Settings() (api.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.view(), nil
}

func (f *cliSettings) view() api.Settings {
	pol := vault.DefaultPolicy()
	page := vault.Page{Generator: vault.Generator{Kind: "words", Words: 4, Length: 20}, Password: f.password, Style: "plain", Color: "blue", Background: "soft",
		DirectoryPasswordName: "work", UsernameHint: config.UsernameHintComputer}
	if f.noDirectory {
		page.DirectoryPasswordName = ""
	}
	out := api.Settings{Mode: "vault", Link: api.LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 259200},
		Policy: &api.PolicySettings{Configured: pol, Effective: pol}, Page: &api.PageSettings{Configured: page, Effective: page}}
	if f.noPolicy {
		out.Mode, out.Policy = "proxy", nil
	} else if o := f.stored.Policy; o != nil {
		out.Policy.Stored, out.Policy.Effective = *o, o.Apply(pol)
	}
	if o := f.stored.Page; o != nil {
		out.Page.Stored, out.Page.Effective = *o, o.Apply(page)
	}
	if f.stored.LinkTTLS != nil {
		out.Link.StoredS, out.Link.EffectiveS = f.stored.LinkTTLS, *f.stored.LinkTTLS
	}
	var terms privacy.TermsOverride
	if f.stored.Privacy != nil {
		terms = *f.stored.Privacy
	}
	ps := api.NewPrivacySettings(config.DefaultPrivacy(), terms, true)
	out.Privacy = &ps
	return out
}

func (f *cliSettings) SetSettings(req api.SettingsRequest, _, _ string) (api.Settings, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = &req
	var page vault.Page
	if req.LinkTTLS != nil && (*req.LinkTTLS < 300 || *req.LinkTTLS > 259200) {
		return api.Settings{}, nil, fmt.Errorf("%w: link_ttl_s must be 300-259200", api.ErrBadRequest)
	}
	if req.Page != nil {
		if err := req.Page.Validate(); err != nil {
			return api.Settings{}, nil, fmt.Errorf("%w: page: %v", api.ErrBadRequest, err) //nolint:errorlint // as the controller does
		}
		if err := req.Page.CheckHint(vault.Page{}); err != nil {
			return api.Settings{}, nil, fmt.Errorf("%w: page: %v", api.ErrBadRequest, err) //nolint:errorlint // as the controller does
		}
		page = req.Page.Apply(vault.Page{})
	}
	if text := page.UsernameHintUK + " " + page.UsernameHintEN; len(f.names) > 0 {
		if names := slices.DeleteFunc(slices.Clone(f.names), func(n string) bool { return !strings.Contains(text, n) || slices.Contains(req.ConfirmNames, n) }); len(names) > 0 {
			return api.Settings{}, nil, &api.HintNamesError{Names: names}
		}
	}
	f.stored = req
	return f.view(), []string{"changed"}, nil
}

// TestSettingsCommands: aldapctl settings shows every key with where it
// comes from; settings set sends the full stored set with the changed
// keys, keeps the other stored values, goes back to the configuration on
// an empty value, asks first, and stops on a wrong key or value before
// anything is sent (scenario 188).
func TestSettingsCommands(t *testing.T) {
	f := &cliSettings{}
	kind := "chars"
	f.stored.Page = &vault.PageOverride{Generator: vault.GeneratorOverride{Kind: &kind}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) string {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out.stdout + out.stderr
	}
	out := run(0, "settings")
	for key, want := range map[string]string{
		"vault.policy.min_length": "15 configuration -", "vault.link.ttl": "30m0s configuration 5m0s-72h0m0s",
		"vault.generator.kind": "chars store -", "web.portal.org_name": "- configuration -", "privacy.grace_days": "30 configuration 7-90",
	} {
		if got := settingRowOf(out, key); got != want {
			t.Errorf("settings: %s = %q, want %q\n%s", key, got, want, out)
		}
	}
	if out := run(0, "settings", "--json"); !strings.Contains(out, `"effective_s": 1800`) {
		t.Errorf("settings --json: %s", out)
	}
	set := make([]string, 0, 13)
	set = append(set, "settings", "set", "--set", "vault.policy.min_length=20", "--set", "vault.policy.require_symbol=false", "--set", "vault.link.ttl=2h",
		"--set", "web.portal.org_name=Example Org", "--set", "privacy.grace_days=45")
	if out := run(exitAborted, set...); !strings.Contains(out, "--yes") {
		t.Errorf("set without --yes: %s", out)
	}
	if f.last != nil {
		t.Fatalf("a request without the answer: %+v", f.last)
	}
	out = run(0, append(set, "--yes")...)
	q := f.last
	if q == nil || q.Policy == nil || *q.Policy.MinLength != 20 || *q.Policy.RequireSymbol || q.LinkTTLS == nil || *q.LinkTTLS != 7200 ||
		q.Page == nil || *q.Page.OrgName != "Example Org" || q.Page.Generator.Kind == nil || *q.Page.Generator.Kind != "chars" ||
		q.Privacy == nil || q.Privacy.Days["grace_days"] != 45 {
		t.Fatalf("request: %+v", q)
	}
	if settingRowOf(out, "vault.policy.min_length") != "20 store -" || settingRowOf(out, "vault.link.ttl") != "2h0m0s store 5m0s-72h0m0s" {
		t.Errorf("settings after the change:\n%s", out)
	}
	// An empty value goes back to the configuration; the rest stays.
	run(0, "settings", "set", "--set", "vault.link.ttl=", "--set", "vault.policy.min_length=", "--set", "vault.generator.kind=", "--yes")
	q = f.last
	if q.LinkTTLS != nil || q.Policy.MinLength != nil || q.Policy.RequireSymbol == nil || q.Page.Generator.Kind != nil || *q.Page.OrgName != "Example Org" {
		t.Fatalf("request after a reset: %+v", q)
	}
	// Wrong keys and values stop before anything is sent; a value the
	// server refuses is an error.
	f.last = nil
	for _, args := range [][]string{
		{"--set", "vault.policy.minimum=20"}, {"--set", "vault.policy.min_length=long"}, {"--set", "vault.policy.ascii_only=maybe"},
		{"--set", "vault.link.ttl=2"}, {"--set", "privacy.grace_days=many"}, {"--set", "privacy.unknown=1"}, {"--set", "novalue"}, {},
	} {
		run(exitUsage, append(append([]string{"settings", "set"}, args...), "--yes")...)
	}
	if f.last != nil {
		t.Fatalf("a usage error sent a request: %+v", f.last)
	}
	if out := run(exitError, "settings", "set", "--set", "vault.link.ttl=1m", "--yes"); !strings.Contains(out, "link_ttl_s must be") {
		t.Errorf("a refused value: %s", out)
	}
}

// TestSettings_PagePassword: the choice of the password that opens the
// user page is a setting like the others where there is one; its risk is
// shown before the confirmation, when it is made (SPEC §35.7).
func TestSettings_PagePassword(t *testing.T) {
	t.Parallel()
	const key, risk = "web.portal.password", "whoever knows the directory password"
	f := &cliSettings{}
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) cliResult {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out
	}
	if out := run(0, "settings"); strings.Contains(out.stdout, key) {
		t.Errorf("a key without a choice is shown:\n%s", out.stdout)
	}
	f.password = config.PortalPasswordAldap
	if got := settingRowOf(run(0, "settings").stdout, key); got != "aldap configuration -" {
		t.Errorf("settings: %q", got)
	}
	if out := run(exitAborted, "settings", "set", "--set", key+"=directory"); !strings.Contains(out.stderr, risk) || f.last != nil {
		t.Errorf("before the confirmation: %q, request %+v", out.stderr, f.last)
	}
	out := run(0, "settings", "set", "--set", key+"=directory", "--yes")
	if q := f.last; !strings.Contains(out.stderr, risk) || strings.Contains(out.stdout, risk) || q == nil || q.Page == nil || q.Page.Password == nil || *q.Page.Password != config.PortalPasswordDirectory {
		t.Fatalf("setting: %+v, %+v", out, q)
	}
	if got := settingRowOf(out.stdout, key); got != "directory store -" {
		t.Errorf("after the change: %q", got)
	}
	// Another key, or the way back, needs no warning.
	for _, set := range []string{"vault.link.ttl=2h", key + "="} {
		if out := run(0, "settings", "set", "--set", set, "--yes"); strings.Contains(out.stderr, risk) {
			t.Errorf("%s: %q", set, out.stderr)
		}
	}
	if f.last.Page != nil && f.last.Page.Password != nil {
		t.Errorf("after the way back: %q", *f.last.Page.Password)
	}
}

// TestSettings_PageLook: the look of the user page is set by its three
// keys, a value outside the lists is refused with the values that exist,
// and in proxy the keys of the page are there without those of the
// generator (TESTING.md 406, SPEC §40.6).
func TestSettings_PageLook(t *testing.T) {
	t.Parallel()
	f := &cliSettings{noPolicy: true}
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) cliResult {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out
	}
	out := run(0, "settings").stdout
	for key, want := range map[string]string{"web.portal.style": "plain", "web.portal.color": "blue", "web.portal.background": "soft"} {
		if got := settingRowOf(out, key); got != want+" configuration -" {
			t.Errorf("%s = %q", key, got)
		}
	}
	if strings.Contains(out, "vault.") && settingRowOf(out, "vault.generator.kind") != "" {
		t.Errorf("proxy shows the generator:\n%s", out)
	}
	run(0, "settings", "set", "--set", "web.portal.color=pine", "--set", "web.portal.background=dawn", "--set", "web.portal.subtitle.uk=Вхід", "--yes")
	if o := f.last.Page; o == nil || o.SubtitleUK == nil || *o.SubtitleUK != "Вхід" || o.Color == nil || *o.Color != "pine" || o.Background == nil || *o.Background != "dawn" || o.Style != nil {
		t.Fatalf("request: %+v", f.last)
	}
	run(0, "settings", "set", "--set", "web.portal.style=glass", "--yes")
	if o := f.last.Page; o == nil || o.Style == nil || *o.Style != "glass" || o.Background == nil || *o.Background != "dawn" {
		t.Errorf("the style: %+v", o)
	}
	if out := run(exitError, "settings", "set", "--set", "web.portal.style=round", "--yes"); !strings.Contains(out.stderr, "style must be one of plain, glass") {
		t.Errorf("a refused style: %s", out.stderr)
	}
	if out := run(exitError, "settings", "set", "--set", "web.portal.color=red", "--yes"); !strings.Contains(out.stderr, "color must be one of blue, pine") {
		t.Errorf("a refused value: %s", out.stderr)
	}
	run(0, "settings", "set", "--set", "web.portal.color=", "--yes")
	if o := f.last.Page; o == nil || o.Color != nil || o.Background == nil {
		t.Errorf("back to the configuration: %+v", o)
	}
}

// TestSettings_PageTexts: the name of the password of the directory and
// the hint under the user name are set by their keys; an own hint gets the
// warning, and a user name in it is confirmed on a terminal only, --yes or
// not (TESTING.md 413, 415-417).
func TestSettings_PageTexts(t *testing.T) {
	t.Parallel()
	const name, hint, uk, en = "web.portal.directory_password_name", "web.portal.username_hint", "web.portal.username_hint_text.uk", "web.portal.username_hint_text.en"
	f := &cliSettings{names: []string{"o.koval"}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, stdin string, terminal bool, args ...string) cliResult {
		t.Helper()
		out := runApp(t, stdin, terminal, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out
	}
	set := func(code int, stdin string, terminal bool, values ...string) cliResult {
		t.Helper()
		args := append(make([]string, 0, 3+2*len(values)), "settings", "set", "--yes")
		for _, v := range values {
			args = append(args, "--set", v)
		}
		return run(code, stdin, terminal, args...)
	}
	out := run(0, "", false, "settings").stdout
	for key, want := range map[string]string{name: "work configuration -", hint: "computer configuration -"} {
		if got := settingRowOf(out, key); got != want {
			t.Errorf("%s = %q", key, got)
		}
	}
	set(0, "", false, name+"=vpn")
	if o := f.last.Page; o == nil || o.DirectoryPasswordName == nil || *o.DirectoryPasswordName != "vpn" || o.UsernameHint != nil {
		t.Fatalf("request: %+v", f.last)
	}
	if out := set(exitError, "", false, name+"=Windows"); !strings.Contains(out.stderr, "must be one of work, computer") {
		t.Errorf("a refused name: %s", out.stderr)
	}
	if out := set(exitError, "", false, hint+"=custom", uk+"=Номер"); !strings.Contains(out.stderr, "username_hint_text.en") {
		t.Errorf("one language: %s", out.stderr)
	}

	// An own text: the warning, and no question without a name.
	out2 := set(0, "", false, hint+"=custom", uk+"=Номер", en+"=The number")
	if !strings.Contains(out2.stderr, "everybody sees the hint") || f.last.ConfirmNames != nil || *f.last.Page.UsernameHintEN != "The number" || *f.last.Page.DirectoryPasswordName != "vpn" {
		t.Fatalf("own text: %q, %+v", out2.stderr, f.last)
	}
	// With a name: never without a terminal, on one after the answer.
	if out := set(exitAborted, "", false, en+"=Like o.koval"); f.last.ConfirmNames != nil || strings.Contains(out.stdout, "o.koval") {
		t.Errorf("without a terminal: %+v", f.last)
	}
	if out := set(exitAborted, "n\n", true, en+"=Like o.koval"); !strings.Contains(out.stderr, "o.koval") || f.last.ConfirmNames != nil {
		t.Errorf("refused: %q %+v", out.stderr, f.last)
	}
	if got := *f.stored.Page.UsernameHintEN; got != "The number" {
		t.Errorf("stored without a confirmation: %q", got)
	}
	set(0, "y\n", true, en+"=Like o.koval")
	if !slices.Equal(f.last.ConfirmNames, []string{"o.koval"}) || *f.stored.Page.UsernameHintEN != "Like o.koval" {
		t.Errorf("confirmed: %+v", f.last)
	}
	// Another hint takes the own text away.
	set(0, "", false, hint+"=none")
	if o := f.stored.Page; *o.UsernameHint != "none" || o.UsernameHintUK != nil || o.UsernameHintEN != nil {
		t.Errorf("another hint: %+v", o)
	}
	f.noDirectory = true
	if out := run(0, "", false, "settings").stdout; settingRowOf(out, name) != "" {
		t.Errorf("a name without a password of the directory:\n%s", out)
	}
}

// settingRowOf returns the columns after the key on its row of the table.
func settingRowOf(out, key string) string {
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == key {
			return strings.Join(f[1:], " ")
		}
	}
	return ""
}

// TestSettings_PageInstall is a part of TESTING.md 440: the offer to
// install the user page is set by its key as true or false and goes back
// to the configuration; another value is refused before anything is sent.
func TestSettings_PageInstall(t *testing.T) {
	t.Parallel()
	const key = "web.portal.install"
	f := &cliSettings{}
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) cliResult {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out
	}
	if got := settingRowOf(run(0, "settings").stdout, key); got != "false configuration -" {
		t.Errorf("without a value: %q", got)
	}
	run(0, "settings", "set", "--set", key+"=true", "--yes")
	if o := f.last.Page; o == nil || o.Install == nil || !*o.Install || o.Style != nil {
		t.Fatalf("request: %+v", f.last)
	}
	if got := settingRowOf(run(0, "settings").stdout, key); got != "true store -" {
		t.Errorf("stored: %q", got)
	}
	sent := f.last
	if out := run(exitUsage, "settings", "set", "--set", key+"=yes", "--yes"); !strings.Contains(out.stderr, "true or false is expected") || f.last != sent {
		t.Errorf("a refused value: %s", out.stderr)
	}
	run(0, "settings", "set", "--set", key+"=", "--yes")
	if f.last.Page != nil {
		t.Errorf("back to the configuration: %+v", f.last.Page)
	}
}
