package admin

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// reSettingNames are the fields and the values of the settings page.
var reSettingNames = regexp.MustCompile(`name="([a-z_]+)"`)

// TestSettings_Origins is TESTING.md 342: under every value of the
// settings page is where it comes from: the console, the file, an
// environment variable or the default.
func TestSettings_Origins(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin).withPrivacy()
	e.core.set(func(f *fakeCore) {
		f.settings.Origins = map[string]string{
			"vault.link.ttl":             core.OriginConsole,
			"vault.policy.min_length":    core.OriginFile,
			"web.portal.org_name":        core.OriginEnvironment,
			"privacy.controller_name":    core.OriginConsole,
			"vault.generator.kind":       core.OriginFile,
			"privacy.change_notice_days": core.OriginFile,
		}
	})
	r := e.get(pathSettings)
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	origin := func(name string) string {
		t.Helper()
		i := strings.Index(r.body, `id="s-`+name+`-hint"`)
		if i < 0 {
			i = strings.Index(r.body, `name="`+name+`"`)
		}
		if i < 0 {
			t.Fatalf("no field %s", name)
		}
		for _, key := range []string{"settings.origin.console", "settings.origin.file", "settings.origin.environment", "settings.origin.default"} {
			text := `<span class="small muted">` + e.text(key) + `</span>`
			if j := strings.Index(r.body[i:], text); j >= 0 && j < 600 {
				return key
			}
		}
		return ""
	}
	for name, want := range map[string]string{
		"link_minutes": "settings.origin.console", "min_length": "settings.origin.file", "org_name": "settings.origin.environment",
		"controller_name": "settings.origin.console", "change_notice_days": "settings.origin.file", "max_length": "settings.origin.default",
		"grace_days": "settings.origin.default",
	} {
		if got := origin(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	// Every field of the form names the key of its value.
	start := strings.Index(r.body, `<form class="settings-form"`)
	end := strings.Index(r.body[max(start, 0):], "</form>")
	if start < 0 || end < 0 {
		t.Fatal("no form of the settings")
	}
	for _, m := range reSettingNames.FindAllStringSubmatch(r.body[start:start+end], -1) {
		if m[1] == "csrf" {
			continue
		}
		if _, ok := fieldKeys[m[1]]; !ok {
			t.Errorf("the field %s has no key", m[1])
		}
	}
	if n := strings.Count(r.body, `<span class="small muted">`+e.text("settings.origin.default")+`</span>`); n == 0 {
		t.Error("no value has its default")
	}
}

// hintedKeys are the keys of the configuration that have a hint: every
// key that holds a value, every array of tables, every section and every
// table of names (SPEC §33.10).
func hintedKeys() map[string]bool {
	out := map[string]bool{}
	for _, d := range config.Keys() {
		if d.Type != "table" || !strings.Contains(d.Path, ".") || strings.HasSuffix(d.Path, ".<name>") {
			out[d.Path] = true
		}
	}
	return out
}

// TestKeyHints_Complete is TESTING.md 342: every key of the configuration
// has a hint in both languages, and no hint is left for a key that is
// gone.
func TestKeyHints_Complete(t *testing.T) {
	t.Parallel()
	b, err := ui.LoadBundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := hintedKeys()
	if len(want) < 400 {
		t.Fatalf("only %d keys", len(want))
	}
	for _, lang := range []string{ui.LangEN, ui.LangUK} {
		cat := b.Catalog(lang)
		for key := range want {
			if !cat.Has(hintPrefix + key) {
				t.Errorf("%s: no hint of %s", lang, key)
			}
		}
		for _, key := range cat.Keys() {
			if pattern, ok := strings.CutPrefix(key, hintPrefix); ok && !want[pattern] {
				t.Errorf("%s: a hint of %s, which is not a key of the configuration", lang, pattern)
			}
		}
	}
}

// TestConfigPage_Hints is TESTING.md 342: the page of the configuration
// lists every key with its hint, the hint of its section, its value and
// its origin; a secret and an empty value are named, never shown.
func TestConfigPage_Hints(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: core.ConfigView{Keys: []core.ConfigKey{
		{Key: "server.mode", Pattern: "server.mode", Value: `"vault"`, Origin: core.OriginFile},
		{Key: "server.include", Pattern: "server.include", Empty: true},
		{Key: "upstream.ad.bind_password", Pattern: "upstream.<name>.bind_password", Origin: core.OriginFile, Secret: true},
		{Key: "upstream.ad.bind_password_file", Pattern: "upstream.<name>.bind_password_file", Empty: true},
		{Key: "events.webhook", Pattern: "events.webhook[]", Empty: true, Edit: "events.webhook"},
	}}}
	e.signIn()
	r := e.get(pathConfig)
	if r.Code != http.StatusOK {
		t.Fatalf("%d", r.Code)
	}
	for _, key := range []string{"server", "server.mode", "server.include", "upstream.<name>", "upstream.<name>.bind_password", "events", "events.webhook[]"} {
		if !strings.Contains(r.body, e.text(hintPrefix+key)) {
			t.Errorf("no hint of %s", key)
		}
	}
	for _, want := range []string{
		`<code class="code-cell">&#34;vault&#34;</code></td><td>` + e.text("apps.origin.file"),
		`<span class="muted">` + e.text("apps.settings.set") + `</span></td><td>` + e.text("apps.origin.file"),
		`<span class="muted">` + e.text("keys.unset") + `</span></td><td>` + e.text("apps.origin.default"),
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
}
