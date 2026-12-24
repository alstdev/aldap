package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/vault"
)

// cliWordSettings are settings with the words of the organization.
type cliWordSettings struct{ cliSettings }

func (f *cliWordSettings) with(s api.Settings) api.Settings {
	s.Policy.Words = api.OrgWordsSettings{MaxWords: config.VaultMaxDenyWords, MinLength: config.VaultMinDenyWord, MaxLength: config.VaultMaxDenyWord,
		Words: []vault.OrgWord{{Word: "insigno", Sources: []string{vault.SourceProduct}}, {Word: "example", Sources: []string{vault.SourceOrgName, vault.SourcePageHost}}}}
	if !s.Policy.Effective.DenyOrgWords {
		s.Policy.Warnings = []string{"min_length", "deny_org_words"}
	}
	return s
}

func (f *cliWordSettings) Settings() (api.Settings, error) {
	s, err := f.cliSettings.Settings()
	return f.with(s), err
}

func (f *cliWordSettings) SetSettings(req api.SettingsRequest, a, b string) (api.Settings, []string, error) {
	s, keys, err := f.cliSettings.SetSettings(req, a, b)
	if err != nil {
		return s, keys, err
	}
	return f.with(s), keys, nil
}

// TestSettingsCommands_Words is TESTING.md 464 in aldapctl: the words the
// core collected are shown with where they come from, the own words are
// set as in the console, and a word that is none is refused before
// anything is sent.
func TestSettingsCommands_Words(t *testing.T) {
	f := &cliWordSettings{}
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
	set := func(code int, values ...string) (*vault.PolicyOverride, string) {
		t.Helper()
		f.mu.Lock()
		f.last = nil
		f.mu.Unlock()
		args := make([]string, 0, 3+2*len(values))
		args = append(args, "settings", "set", "--yes")
		for _, v := range values {
			args = append(args, "--set", v)
		}
		out := run(code, args...)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.last == nil {
			return nil, out
		}
		if f.last.Policy == nil {
			return &vault.PolicyOverride{}, out
		}
		return f.last.Policy, out
	}
	out := run(0, "settings")
	if got := settingRowOf(out, "vault.policy.deny_words"); got != "- configuration 0-200 words of 4-64 letters and digits" {
		t.Errorf("deny_words: %q", got)
	}
	if got := settingRowOf(out, "vault.policy.deny_org_words"); got != "true configuration -" {
		t.Errorf("deny_org_words: %q", got)
	}
	if settingRowOf(out, "insigno") != "product" || settingRowOf(out, "example") != "org_name, page_host" {
		t.Errorf("the collected words are not shown with where they come from:\n%s", out)
	}

	p, out := set(0, "vault.policy.deny_words=Lviv, harbor", "vault.policy.deny_words=LVIV,wiki")
	if p == nil || p.DenyWords == nil || !slices.Equal(*p.DenyWords, []string{"Lviv", "harbor", "wiki"}) || p.DenyOrgWords != nil {
		t.Fatalf("request: %+v", p)
	}
	if got := settingRowOf(out, "vault.policy.deny_words"); got != "Lviv,harbor,wiki store 0-200 words of 4-64 letters and digits" {
		t.Errorf("after the change: %q", got)
	}
	// "none" is a word like any other; "-" is no word at all, and an empty
	// value goes back to the configuration.
	if p, _ = set(0, "vault.policy.deny_words=none"); p == nil || p.DenyWords == nil || !slices.Equal(*p.DenyWords, []string{"none"}) {
		t.Errorf("none: %+v", p)
	}
	if p, _ = set(0, "vault.policy.deny_words=-"); p == nil || p.DenyWords == nil || len(*p.DenyWords) != 0 {
		t.Errorf("-: %+v", p)
	}
	if p, _ = set(0, "vault.policy.deny_words="); p == nil || p.DenyWords != nil {
		t.Errorf("an empty value: %+v", p)
	}
	p, out = set(0, "vault.policy.deny_org_words=false")
	if p == nil || p.DenyOrgWords == nil || *p.DenyOrgWords || !strings.Contains(out, "WARNING: vault.policy.deny_org_words = false") ||
		settingRowOf(out, "insigno") != "" || !strings.Contains(out, "outside the recommended bounds: min_length\n") {
		t.Errorf("the rule off: %+v\n%s", p, out)
	}

	many := make([]string, 0, 201)
	for i := range 201 {
		many = append(many, fmt.Sprintf("word%d", i))
	}
	for _, bad := range [][]string{
		{"vault.policy.deny_words=abc"}, {"vault.policy.deny_words=new york"}, {"vault.policy.deny_words=lviv,"},
		{"vault.policy.deny_words=" + strings.Repeat("a", 65)}, {"vault.policy.deny_words=" + strings.Join(many, ",")},
		{"vault.policy.deny_words=-", "vault.policy.deny_words=lviv"}, {"vault.policy.deny_words=lviv", "vault.policy.deny_words="},
		{"vault.policy.deny_org_words=maybe"},
	} {
		if p, _ := set(2, bad...); p != nil {
			t.Errorf("%.60q was sent", bad)
		}
	}
}

// TestSettingsCommands_WordsOldCore: a server without the words shows no
// key of them and refuses a change.
func TestSettingsCommands_WordsOldCore(t *testing.T) {
	r := newRealAPIWith(t, func(o *api.Options) { o.Settings = &cliSettings{} })
	conn := r.conns(t)["ipc"]
	out := runApp(t, "", false, append(append([]string{}, conn...), "settings")...)
	if out.code != 0 || strings.Contains(out.stdout, "deny_words") || strings.Contains(out.stdout, "deny_org_words") {
		t.Errorf("exit %d\n%s", out.code, out.stdout)
	}
	out = runApp(t, "", false, append(append([]string{}, conn...), "settings", "set", "--yes", "--set", "vault.policy.deny_words=lviv")...)
	if out.code != 2 {
		t.Errorf("a change: exit %d\n%s", out.code, out.stderr)
	}
}
