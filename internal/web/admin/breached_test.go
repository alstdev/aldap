package admin

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// sampleShownLinks are the two lists by link of the samples as the core
// shows them.
var sampleShownLinks = []string{"https://lists.example.org/…", "https://mirror.example.org/…"}

// sampleBreachedSettings are the lists by link of the file of the
// samples: two links, a week between downloads, every entry.
func sampleBreachedSettings() core.BreachedSettings {
	return core.BreachedSettings{File: true,
		ConfiguredURLs: slices.Clone(sampleShownLinks), ConfiguredRefreshS: 168 * 3600,
		URLs: slices.Clone(sampleShownLinks), RefreshS: 168 * 3600,
		MaxURLs: 16, MinRefreshS: 3600, MaxRefreshS: 8760 * 3600}
}

// sampleBreachedStatus is the state of the lists of the samples: the
// first downloaded, the second refused by its site.
func sampleBreachedStatus() core.BreachedStatus {
	last := day(12, 9, 4, 0)
	return core.BreachedStatus{Entries: 1500, Refresh: "168h0m0s", File: &core.BreachedFile{Entries: 1000, Size: 9000},
		Sources: []core.BreachedSource{
			{Index: 1, Host: "lists.example.org", LastSuccess: &last, LastAttempt: &last, Entries: 500, Size: 2_500_000},
			{Index: 2, Host: "mirror.example.org", LastAttempt: &last, Error: "tls"},
		}}
}

// withBreached gives the fake the lists by link of the samples.
func withBreached(e *env) {
	e.core.set(func(f *fakeCore) {
		f.settings.Policy.Breached = sampleBreachedSettings()
		f.breached = sampleBreachedStatus()
	})
}

// contains fails the test unless the page has a text, escaped as the
// templates write it.
func contains(t *testing.T, name, body string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if !strings.Contains(body, template.HTMLEscapeString(s)) {
			t.Errorf("%s lacks %q", name, s)
		}
	}
}

// TestBreached_Form: the links, the interval and the number of entries
// go to the core as SPEC §31.8 says; a line left as the page showed it
// keeps its link, and only changed values are stored.
func TestBreached_Form(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	r := e.get(pathSettings)
	webtest.CheckNoInline(t, "settings", r.body)
	for _, want := range []string{
		`<textarea class="input input-area mono" id="s-breached_urls" name="breached_urls" rows="4" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="32784"`,
		">" + sampleShownLinks[0] + "\n" + sampleShownLinks[1] + "</textarea>",
		`name="breached_refresh" type="number" inputmode="numeric" min="1" max="8760" step="1" required value="168"`,
		`name="breached_max_entries" type="number" inputmode="numeric" min="0" max="2147483647" step="1" required value="0"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	e.has(r, "settings.breached_urls.label", "settings.breached_urls.hint", "settings.breached_refresh.label", "settings.breached_max.label",
		"settings.breached_max.hint", "settings.unit.hours")

	save := func(change func(v url.Values)) core.PolicyOverride {
		t.Helper()
		form := settingsValues()
		change(form)
		r := e.act(pathSettings, form)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/settings?notice=saved" {
			t.Fatalf("%d %q %v", r.Code, r.Header().Get("Location"), regexp.MustCompile(`<span class="field-error"[^<]*</span>`).FindAllString(r.body, -1))
		}
		return *e.core.put.Policy
	}
	links := func(o core.PolicyOverride) []string {
		if o.BreachedURLs == nil {
			return nil
		}
		return *o.BreachedURLs
	}
	const added = "https://new.example.org/lists/top.txt?key=Zx81"

	// Nothing changed, also with spaces and empty lines: nothing stored.
	for _, value := range []string{sampleShownLinks[0] + "\r\n" + sampleShownLinks[1], " " + sampleShownLinks[0] + " \r\n\r\n" + sampleShownLinks[1] + "\r\n"} {
		if o := save(func(v url.Values) { v.Set(fieldBreachedURLs, value) }); o != (core.PolicyOverride{}) {
			t.Errorf("%q stores %+v", value, o)
		}
	}
	cases := []struct {
		name  string
		value string
		want  []string
	}{
		{"a link added", sampleShownLinks[0] + "\n" + sampleShownLinks[1] + "\n" + added, []string{sampleShownLinks[0], sampleShownLinks[1], added}},
		{"the first replaced", added + "\n" + sampleShownLinks[1], []string{added, sampleShownLinks[1]}},
		{"the last removed", sampleShownLinks[0], []string{sampleShownLinks[0]}},
		{"every link removed", "", []string{}},
	}
	for _, tc := range cases {
		o := save(func(v url.Values) { v.Set(fieldBreachedURLs, tc.value) })
		if o.BreachedURLs == nil || !slices.Equal(*o.BreachedURLs, tc.want) || o.BreachedRefresh != nil || o.BreachedMaxEntries != nil {
			t.Errorf("%s: stored %v %v %v", tc.name, links(o), o.BreachedRefresh, o.BreachedMaxEntries)
		}
	}
	o := save(func(v url.Values) {
		v.Set(fieldBreachedRefresh, "24")
		v.Set(fieldBreachedMax, "100000")
	})
	if o.BreachedURLs != nil || o.BreachedRefresh == nil || *o.BreachedRefresh != 86400 || o.BreachedMaxEntries == nil || *o.BreachedMaxEntries != 100000 {
		t.Errorf("the interval and the entries: %v %v %v", links(o), o.BreachedRefresh, o.BreachedMaxEntries)
	}

	// Values saved earlier stay saved while the form shows them; the
	// values of the file drop them.
	e.core.set(func(f *fakeCore) {
		b := &f.settings.Policy.Breached
		b.URLs, b.RefreshS, b.MaxEntries = []string{sampleShownLinks[0]}, 86400, 1000
		st := &f.settings.Policy.Stored
		st.BreachedURLs, st.BreachedRefresh, st.BreachedMaxEntries = &[]string{sampleShownLinks[0]}, ptr(int64(86400)), ptr(1000)
	})
	r = e.get(pathSettings)
	for _, want := range []string{">" + sampleShownLinks[0] + "</textarea>", `name="breached_refresh" type="number" inputmode="numeric" min="1" max="8760" step="1" required value="24"`,
		`name="breached_max_entries" type="number" inputmode="numeric" min="0" max="2147483647" step="1" required value="1000"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form of the saved values lacks %s", want)
		}
	}
	o = save(func(v url.Values) {
		v.Set(fieldBreachedURLs, sampleShownLinks[0])
		v.Set(fieldBreachedRefresh, "24")
		v.Set(fieldBreachedMax, "1000")
	})
	if !slices.Equal(links(o), []string{sampleShownLinks[0]}) || o.BreachedRefresh == nil || *o.BreachedRefresh != 86400 || o.BreachedMaxEntries == nil || *o.BreachedMaxEntries != 1000 {
		t.Errorf("saved values are not kept: %v %v %v", links(o), o.BreachedRefresh, o.BreachedMaxEntries)
	}
	if o = save(func(url.Values) {}); o.BreachedURLs != nil || o.BreachedRefresh != nil || o.BreachedMaxEntries != nil {
		t.Errorf("the values of the file are stored: %v %v %v", links(o), o.BreachedRefresh, o.BreachedMaxEntries)
	}
	// A shortened link of the file among the links saved here has no
	// link in force on its line: it is refused, not stored as typed.
	form := settingsValues()
	form.Set(fieldBreachedURLs, sampleShownLinks[0]+"\n"+sampleShownLinks[1]+"\n"+added)
	before := e.core.called("settings-put")
	r = e.act(pathSettings, form)
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, template.HTMLEscapeString(e.text("settings.breached_urls.error_short", "line", 2))) ||
		e.core.called("settings-put") != before {
		t.Errorf("a shortened link of the file among saved ones: %d", r.Code)
	}
}

// TestBreached_Hidden: without the fields (the file turns the comparison
// off, or the core does not describe the lists) the values saved earlier
// go back unchanged.
func TestBreached_Hidden(t *testing.T) {
	for name, change := range map[string]func(b *core.BreachedSettings){
		"off":           func(b *core.BreachedSettings) { b.Off = true },
		"not described": func(b *core.BreachedSettings) { *b = core.BreachedSettings{} },
	} {
		t.Run(name, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.core.set(func(f *fakeCore) {
				change(&f.settings.Policy.Breached)
				f.settings.Policy.Stored.BreachedURLs, f.settings.Policy.Stored.BreachedRefresh = &[]string{sampleShownLinks[0]}, ptr(int64(86400))
			})
			r := e.get(pathSettings)
			if strings.Contains(r.body, `name="breached_urls"`) || strings.Contains(r.body, `aria-labelledby="bp-h"`) {
				t.Error("the fields or the state of the lists are shown")
			}
			if n := e.core.called("breached"); n != 0 {
				t.Errorf("the state was read %d times", n)
			}
			form := settingsValues()
			form.Set(fieldBreachedURLs, "")
			form.Set(fieldBreachedRefresh, "1")
			if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
				t.Fatalf("%d", r.Code)
			}
			o := e.core.put.Policy
			if o.BreachedURLs == nil || !slices.Equal(*o.BreachedURLs, []string{sampleShownLinks[0]}) || o.BreachedRefresh == nil || *o.BreachedRefresh != 86400 {
				t.Errorf("stored values are not sent back: %+v", *o)
			}
		})
	}
}

// TestBreached_Refused: the page checks the links before the core, says
// which line is wrong without repeating the link, and keeps what was
// typed.
func TestBreached_Refused(t *testing.T) {
	t.Parallel()
	many := make([]string, 0, 17)
	for i := range 17 {
		many = append(many, fmt.Sprintf("https://h%d.example.org/top.txt", i))
	}
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		cat := e.h.Renderer().Bundle().Catalog(lang)
		bounds := cat.T("settings.number_error", "min", "1", "max", cat.Num(8760))
		cases := []struct {
			field, value, message string
		}{
			{fieldBreachedURLs, sampleShownLinks[1] + "\n" + sampleShownLinks[0], cat.T("settings.breached_urls.error_short", "line", 1)},
			{fieldBreachedURLs, sampleShownLinks[0] + "\nhttps://new.example.org/…", cat.T("settings.breached_urls.error_short", "line", 2)},
			{fieldBreachedURLs, sampleShownLinks[0] + "\nhttp://new.example.org/top.txt", cat.T("settings.breached_urls.error_link", "line", 2)},
			{fieldBreachedURLs, "https://new.example.org/top.txt#key=Zx81", cat.T("settings.breached_urls.error_link", "line", 1)},
			{fieldBreachedURLs, "new.example.org/top.txt", cat.T("settings.breached_urls.error_link", "line", 1)},
			{fieldBreachedURLs, "https:///top.txt", cat.T("settings.breached_urls.error_link", "line", 1)},
			{fieldBreachedURLs, "https://new.example.org/" + strings.Repeat("a", core.BreachedLinkMaxLen), cat.T("settings.breached_urls.error_link", "line", 1)},
			{fieldBreachedURLs, "https://a.example.org/x\nhttps://b.example.org/y\nhttps://a.example.org/x", cat.T("settings.breached_urls.error_repeat", "line", 3, "other", 1)},
			{fieldBreachedURLs, strings.Join(many, "\n"), cat.N("settings.breached_urls.error_count", 16)},
			{fieldBreachedRefresh, "0", bounds},
			{fieldBreachedRefresh, "8761", bounds},
			{fieldBreachedRefresh, "1.5", bounds},
			{fieldBreachedMax, "-1", cat.T("settings.breached_max.error")},
			{fieldBreachedMax, "all", cat.T("settings.breached_max.error")},
		}
		for _, tc := range cases {
			form := settingsValues()
			form.Set(tc.field, tc.value)
			r := e.act(pathSettings, form)
			if r.Code != http.StatusUnprocessableEntity {
				t.Errorf("%s %s=%q: %d", lang, tc.field, tc.value, r.Code)
				continue
			}
			webtest.CheckNoInline(t, lang+" settings "+tc.field, r.body)
			e.has(r, "settings.error")
			span := `<span class="field-error" id="s-` + tc.field + `-error">` + template.HTMLEscapeString(tc.message) + `</span>`
			if strings.Count(r.body, `class="field-error"`) != 1 || !strings.Contains(r.body, span) {
				t.Errorf("%s %s=%q: the field is not marked with %q", lang, tc.field, tc.value, tc.message)
			}
			if strings.Contains(tc.message, "example.org") {
				t.Errorf("%s: the message repeats a link: %q", lang, tc.message)
			}
			if tc.field == fieldBreachedURLs && !strings.Contains(r.body, ">"+template.HTMLEscapeString(tc.value)+"</textarea>") {
				t.Errorf("%s %q: the typed links are lost", lang, tc.value)
			}
		}
		// No link at all without the list of the file.
		e.core.set(func(f *fakeCore) { f.settings.Policy.Breached.File = false })
		form := settingsValues()
		form.Set(fieldBreachedURLs, " \r\n ")
		r := e.act(pathSettings, form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, template.HTMLEscapeString(cat.T("settings.breached_urls.error_none"))) {
			t.Errorf("%s: no link without the file: %d", lang, r.Code)
		}
		if n := e.core.called("settings-put"); n != 0 {
			t.Errorf("%s: refused values reached the core %d times", lang, n)
		}

		// The core refuses a link the page cannot check (an address of
		// the internal network): the field is marked, the text of the
		// core is not shown.
		e.core.set(func(f *fakeCore) { f.settings.Policy.Breached.File = true })
		e.core.failWith("settings-put", &core.Error{Status: http.StatusBadRequest, Code: "bad_request",
			Message: "policy: vault.policy.breached_urls[3]: names an address of the internal network"})
		form = settingsValues()
		form.Set(fieldBreachedURLs, sampleShownLinks[0]+"\n"+sampleShownLinks[1]+"\nhttps://192.0.2.10/top.txt")
		r = e.act(pathSettings, form)
		span := `<span class="field-error" id="s-breached_urls-error">` + template.HTMLEscapeString(cat.T("settings.breached_urls.error_refused")) + `</span>`
		if r.Code != http.StatusUnprocessableEntity || strings.Count(r.body, `class="field-error"`) != 1 || !strings.Contains(r.body, span) {
			t.Errorf("%s: a link the core refused: %d", lang, r.Code)
		}
		if strings.Contains(r.body, "names an address") || strings.Contains(r.body, "[3]") {
			t.Errorf("%s: the page shows the text of the core", lang)
		}
		e.core.failWith("settings-put", &core.Error{Status: http.StatusBadRequest, Code: "bad_request",
			Message: "vault.policy.breached_refresh must be 1h-8760h"})
		r = e.act(pathSettings, settingsValues())
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `<span class="field-error" id="s-breached_refresh-error">`) {
			t.Errorf("%s: an interval the core refused: %d", lang, r.Code)
		}
	}
}

// TestBreached_State: the settings show each list by its number and its
// site, never its link, with the reason of a failed download, and offer
// «Download now» to the role admin.
func TestBreached_State(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		cat := e.h.Renderer().Bundle().Catalog(lang)
		e.core.set(func(f *fakeCore) {
			f.breached.Sources = append(f.breached.Sources, core.BreachedSource{Index: 3, Host: "cdn.example.org", Error: "a reason of a later version"},
				core.BreachedSource{Index: 4, Host: "new.example.org"})
			f.breached.Stale, f.breached.Updating = true, true
		})
		r := e.get(pathSettings)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" settings", r.body)
		last := day(12, 9, 4, 0)
		for _, want := range []string{`<section class="section" aria-labelledby="bp-h">`, `<td class="mono">lists.example.org</td>`, `<td class="mono">mirror.example.org</td>`,
			`<td class="mono">cdn.example.org</td>`, `<time datetime="2026-12-09T04:00:00Z">` + template.HTMLEscapeString(cat.DayTime(last, testNow)) + `</time>`,
			`<form method="post" action="/settings/breached/update"><input type="hidden" name="csrf"`} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the state lacks %s", lang, want)
			}
		}
		contains(t, lang, r.body, cat.T("settings.lists.title"), cat.T("settings.lists.reason.tls"), cat.T("settings.lists.failed_other"),
			cat.T("size.mib", "n", "3"), cat.N("settings.lists.file", 1000, "size", cat.T("size.kib", "n", "9")),
			cat.T("settings.lists.total", "n", cat.Num(1500)), cat.T("settings.lists.stale"), cat.T("settings.lists.updating"),
			cat.T("settings.lists.never"), cat.T("settings.lists.ok"), cat.T("settings.lists.failed"), cat.T("settings.lists.waiting"), cat.T("settings.lists.download"))
		if strings.Contains(r.body, "a reason of a later version") {
			t.Errorf("%s: an unknown reason is shown as it came", lang)
		}
	}

	// A console that may not change them shows the state and the links as
	// the core shows them, and no form.
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.settings.Editable = nil
		f.con.info = &core.ConsoleInfo{ReadOnly: true}
	})
	r := e.get(pathSettings)
	if !strings.Contains(r.body, `aria-labelledby="bp-h"`) || strings.Contains(r.body, `action="/settings/breached/update"`) {
		t.Error("read only: the state is missing or the form is offered")
	}
	if !strings.Contains(r.body, `<span class="mono pre-line break">`+sampleShownLinks[0]+"\n"+sampleShownLinks[1]+`</span>`) {
		t.Error("read only: the links are not listed")
	}

	// Without own passwords there are no lists; a core that does not
	// answer leaves the rest of the page.
	e = actionEnv(t, core.RoleAdmin)
	e.core.failWith("breached", coreError(http.StatusServiceUnavailable, "unavailable"))
	if r := e.get(pathSettings); r.Code != http.StatusOK || strings.Contains(r.body, `aria-labelledby="bp-h"`) || !strings.Contains(r.body, `name="breached_urls"`) {
		t.Errorf("the state not read: %d", r.Code)
	}
	e = actionEnv(t, core.RoleAdmin)
	e.core.mode = core.ModeProxy
	if r := e.get(pathSettings); strings.Contains(r.body, `aria-labelledby="bp-h"`) || e.core.called("breached") != 0 {
		t.Error("the proxy mode shows or reads the lists")
	}

	// A group the file does not let the console change lists the links
	// and names the ones saved here.
	e = actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.settings.Editable = []string{core.GroupPortal}
		closeKeys(f, core.OriginFile, "vault.")
		f.settings.Policy.Stored.BreachedURLs = &[]string{sampleShownLinks[0]}
	})
	r = e.get(pathSettings)
	if strings.Contains(r.body, `name="breached_urls"`) || !strings.Contains(r.body, template.HTMLEscapeString(e.text("settings.saved_here", "value", sampleShownLinks[0]))) {
		t.Error("a group the admin panel may not change: the links are a field or the saved ones are not named")
	}
}

// TestBreached_Download: «Download now» asks the core and says so; with
// no link, or a console that only shows, nothing is done and the page
// says why.
func TestBreached_Download(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		r := e.act(pathBreachedUpdate, nil)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/settings?notice=breached-started" || e.core.called("breached-update") != 1 {
			t.Fatalf("%s: %d %q", lang, r.Code, r.Header().Get("Location"))
		}
		r = e.get(r.Header().Get("Location"))
		e.has(r, "done.breached_started", "settings.lists.updating")
		webtest.CheckNoInline(t, lang+" started", r.body)
	}

	// No link: no button, and a form sent anyway changes nothing.
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.breached.Sources = nil })
	if r := e.get(pathSettings); strings.Contains(r.body, `action="/settings/breached/update"`) {
		t.Error("the button is offered without a link")
	}
	if r := e.act(pathBreachedUpdate, nil); r.Header().Get("Location") != "/settings?notice=changed" {
		t.Errorf("without a link: %d %q", r.Code, r.Header().Get("Location"))
	}

	// The console only shows: no button, and the core refuses.
	e = newEnv(t)
	withBreached(e)
	e.core.set(func(f *fakeCore) {
		f.con.info = &core.ConsoleInfo{ReadOnly: true, Groups: []string{core.GroupPolicy}}
	})
	e.signIn()
	if r := e.get(pathSettings); strings.Contains(r.body, `action="/settings/breached/update"`) || !strings.Contains(r.body, `aria-labelledby="bp-h"`) {
		t.Error("an admin panel that only shows offers the button or hides the state")
	}
	r := e.act(pathBreachedUpdate, nil)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/settings?notice=not-allowed" {
		t.Errorf("read only: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(r.Header().Get("Location")), "done.not_allowed")
}

// TestBreached_Overview: the overview warns while a list is out of date
// and leads to the settings.
func TestBreached_Overview(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		e.core.set(func(f *fakeCore) {
			st := sampleBreachedStatus()
			st.Stale = true
			f.overview.Breached = &st
		})
		r := e.get(pathHome)
		webtest.CheckNoInline(t, lang+" overview", r.body)
		if !strings.Contains(r.body, `<section class="banner" aria-labelledby="bp-w">`) || !strings.Contains(r.body, `href="/settings#bp-h"`) {
			t.Errorf("%s: no banner", lang)
		}
		e.has(r, "overview.breached.title", "overview.breached.text", "overview.breached.open")
		for name, st := range map[string]*core.BreachedStatus{"current": {}, "off": {Off: true, Stale: true}, "none": nil} {
			e.core.set(func(f *fakeCore) { f.overview.Breached = st })
			if r := e.get(pathHome); strings.Contains(r.body, `aria-labelledby="bp-w"`) {
				t.Errorf("%s %s: a banner", lang, name)
			}
		}
	}
}

// TestBreachedLink_AsConfig: the page takes the links the core takes,
// apart from the addresses of the internal network only the core tells.
func TestBreachedLink_AsConfig(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"https://lists.example.org/top.txt", "https://lists.example.org/top.txt?key=Zx81", "HTTPS://lists.example.org/top.txt",
		"https://lists.example.org:8443/top.txt", "https://user@lists.example.org/top.txt", "https://192.0.2.10/top.txt", "https://[2001:db8::1]/top.txt",
		"http://lists.example.org/top.txt", "ftp://lists.example.org/top.txt", "lists.example.org/top.txt", "https:///top.txt", "https://",
		"https://lists.example.org/top.txt#part", "https://lists.example.org/top.txt#", "https://lists.example.org/a b", "https://lists.example.org/\x7f",
		"https://lists.example.org/%zz", "https://lists.example.org/" + strings.Repeat("a", 2048), "https://lists.example.org/" + strings.Repeat("a", 2020),
		"https://lists.example.org/…", "",
	} {
		want := config.CheckBreachedURL(raw, true) == nil
		if got := breachedLink(raw); got != want {
			t.Errorf("%q: the page says %v, the core %v", raw, got, want)
		}
	}
}
