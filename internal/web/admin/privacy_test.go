package admin

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// privacyEnv is a panel of a core in standalone with the personal data
// section, signed in, in lang.
func privacyEnv(t *testing.T, lang string) *env {
	t.Helper()
	e := newEnv(t).withPrivacy()
	e.core.standalone()
	if lang != "" {
		e.lang = langHeader[lang]
	}
	e.signIn()
	return e
}

// TestPrivacyNotice_MatchesMockup compares the page of the notice with
// its mockup in both languages (SPEC §27).
func TestPrivacyNotice_MatchesMockup(t *testing.T) {
	t.Parallel()
	skip := map[string]string{"en": "Skip to content", "uk": "Перейти до вмісту"}
	for _, lang := range []string{"en", "uk"} {
		e := privacyEnv(t, lang)
		r := e.get(pathNotice)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/notice", r.body)
		sameText(t, lang+"/admin-privacy-notice.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-notice.html"), nil, []string{skip[lang]})
	}
}

// TestPrivacyPreview_MatchesMockup compares the preview of the next
// version with its mockup in both languages.
func TestPrivacyPreview_MatchesMockup(t *testing.T) {
	t.Parallel()
	skip := map[string]string{"en": "Skip to content", "uk": "Перейти до вмісту"}
	for _, lang := range []string{"en", "uk"} {
		e := privacyEnv(t, lang)
		r := e.get(pathNoticePreview)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		sameText(t, lang+"/admin-privacy-notice-preview.html", pageText(r.body, false), mockupText(t, lang, "admin-privacy-notice-preview.html"), nil, []string{skip[lang]})
	}
}

// reOtherSettings matches the sections of the settings page other than
// personal data.
var reOtherSettings = regexp.MustCompile(`(?s)<section class="section" aria-labelledby="(pp|ln|gn|up|nt)-h">.*?</section>`)

// TestPrivacySettings_MatchesMockup compares the section of personal data
// of the settings with its mockup in both languages (SPEC §27.5); the
// mockup shows that section alone.
func TestPrivacySettings_MatchesMockup(t *testing.T) {
	t.Parallel()
	skip := map[string]string{"en": "Skip to content", "uk": "Перейти до вмісту"}
	for _, lang := range []string{"en", "uk"} {
		e := privacyEnv(t, lang)
		r := e.get(pathSettings)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/settings", r.body)
		page := reOtherSettings.ReplaceAllString(r.body, "")
		sameText(t, lang+"/admin-settings-privacy.html", pageText(page, false), mockupText(t, lang, "admin-settings-privacy.html"), nil, []string{skip[lang]})
	}
}

// noticeForms are the forms of the page of the notice with values the
// panel accepts.
var noticeForms = []struct {
	path string
	form url.Values
	call string
}{
	{pathNoticeDraft, url.Values{"intro-uk": {"Вступ"}, "intro-en": {"Intro"}}, "notice-draft"},
	{pathNoticePublish, url.Values{"version": {"4"}, "code": {testCode}}, "notice-publish"},
	{pathNoticeAcks, url.Values{"ack": {"version"}, "ver": {"3"}, "code": {testCode}}, "acks"},
	{pathNoticeUnread, url.Values{"code": {testCode}}, "notice-unread export"},
}

// TestPrivacy_Menu: the section is in the menu of an administrator of a
// core with it, and nowhere else.
func TestPrivacy_Menu(t *testing.T) {
	t.Parallel()
	item := `<a href="/privacy"`
	for _, c := range []struct {
		name    string
		privacy bool
		role    string
		want    bool
	}{
		{"administrator", true, core.RoleAdmin, true},
		{"operator", true, core.RoleOperator, false},
		{"viewer", true, core.RoleViewer, false},
		{"core without the section", false, core.RoleAdmin, false},
	} {
		e := newEnv(t)
		if c.privacy {
			e.withPrivacy()
		}
		e.core.role = c.role
		e.signIn()
		if got := strings.Contains(e.get(pathHome).body, item); got != c.want {
			t.Errorf("%s: menu item %v, want %v", c.name, got, c.want)
		}
	}
}

// TestPrivacy_Access: the pages answer 404 without the section and 403
// below an administrator, and the forms do not reach the core then.
func TestPrivacy_Access(t *testing.T) {
	t.Parallel()
	pages := []string{pathPrivacy, pathNotice, pathNoticePreview, pathNoticePrint, pathNoticeFile, pathNoticeUnread}
	e := newEnv(t)
	e.signIn()
	for _, p := range pages {
		if r := e.get(p); r.Code != http.StatusNotFound {
			t.Errorf("GET %s without the section: %d", p, r.Code)
		}
	}
	for _, f := range noticeForms {
		if r := e.act(f.path, clone(f.form)); r.Code != http.StatusNotFound || e.core.called(f.call) != 0 {
			t.Errorf("POST %s without the section: %d", f.path, r.Code)
		}
	}
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := newEnv(t).withPrivacy()
		e.core.role = role
		e.signIn()
		for _, p := range pages {
			if r := e.get(p); r.Code != http.StatusForbidden {
				t.Errorf("GET %s as %s: %d", p, role, r.Code)
			}
		}
		for _, f := range noticeForms {
			if r := e.act(f.path, clone(f.form)); r.Code != http.StatusForbidden || e.core.called(f.call) != 0 {
				t.Errorf("POST %s as %s: %d", f.path, role, r.Code)
			}
		}
	}
	e = privacyEnv(t, "")
	if r := e.get(pathPrivacy); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathRequests {
		t.Errorf("GET %s: %d %q", pathPrivacy, r.Code, r.Header().Get("Location"))
	}
}

// TestPrivacy_FormsNeedSessionAndToken: no form of the section acts
// without a session or without the token of the session (SPEC §20.3).
func TestPrivacy_FormsNeedSessionAndToken(t *testing.T) {
	t.Parallel()
	for _, f := range noticeForms {
		e := newEnv(t).withPrivacy()
		if r := e.act(f.path, clone(f.form)); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn || e.core.called("") != 0 {
			t.Errorf("%s without a session: %d %q", f.path, r.Code, r.Header().Get("Location"))
		}
		e.signIn()
		for name, token := range map[string]string{"empty token": "", "token of the forms before sign-in": e.cookies[cookieForm]} {
			form := clone(f.form)
			form.Set("csrf", token)
			if r := e.act(f.path, form); r.Code != http.StatusForbidden {
				t.Errorf("%s with %s: %d", f.path, name, r.Code)
			}
		}
		form := clone(f.form)
		if r := e.do(http.MethodPost, f.path, form); r.Code != http.StatusForbidden {
			t.Errorf("%s without a token: %d", f.path, r.Code)
		}
		if e.core.called(f.call) != 0 {
			t.Errorf("%s ran without the token", f.path)
		}
	}
}

// TestPrivacyNotice_States: the page says when nothing is published yet
// and when the version in force matches.
func TestPrivacyNotice_States(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "uk")
	r := e.get(pathNotice)
	e.has(r, "privacy.notice.stale.title", "privacy.reason.grace_days")
	if !strings.Contains(r.body, `name="version" value="4"`) {
		t.Error("the publish form lacks the number of the next version")
	}

	e.core.set(func(f *fakeCore) { f.privacy.state.Stale, f.privacy.state.Reasons = false, nil })
	r = e.get(pathNotice)
	e.has(r, "privacy.notice.up_to_date")
	e.hasNot(r, "privacy.notice.stale.title", "privacy.notice.none.title")
	if strings.Contains(r.body, `action="/privacy/notice/publish"`) {
		t.Error("a notice that matches offers to publish")
	}

	e.core.set(func(f *fakeCore) {
		st := &f.privacy.state
		st.Current, st.Versions, st.Next, st.Read, st.People = nil, nil, 1, 0, 0
	})
	r = e.get(pathNotice)
	e.has(r, "privacy.notice.none.title", "privacy.notice.none.text")
	e.hasNot(r, "privacy.notice.current", "privacy.notice.acks")
	if !strings.Contains(r.body, `name="version" value="1"`) {
		t.Error("the first version is not offered")
	}

	// Without the settings that say who processes the data the page names
	// them and offers nothing to publish; a version in force stays.
	e.core.set(func(f *fakeCore) { f.privacy.state.Missing = []string{core.MissingAddress, core.MissingContact} })
	names := e.text("compliance.missing.controller_address") + ", " + e.text("compliance.missing.contact") + "."
	for _, current := range []bool{false, true} {
		if current {
			e.core.set(func(f *fakeCore) { st := sampleNotice(t); f.privacy.state.Current = st.Current })
		}
		r = e.get(pathNotice)
		e.has(r, "privacy.notice.missing.title")
		e.hasNot(r, "privacy.notice.none.title")
		if strings.Count(r.body, names) != 2 || !strings.Contains(r.body, `<a class="link" href="/settings">`) || strings.Contains(r.body, `action="/privacy/notice/publish"`) {
			t.Errorf("the page with settings missing: %s", r.body)
		}
		if got := strings.Contains(r.body, strings.ReplaceAll(e.text("privacy.notice.missing.in_force"), "{n}", "3")); got != current {
			t.Errorf("a version in force %v, the page says so: %v", current, got)
		}
	}
}

// TestPrivacyNotice_Draft: the draft keeps line breaks, turns tabs into
// spaces, and a text over the bound is refused with the form kept.
func TestPrivacyNotice_Draft(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "uk")
	form := url.Values{"intro-uk": {"  Рядок 1\r\nРядок\t2  "}, "intro-en": {"Line 1\r\nLine 2"}, "where-uk": {"Тут"}, "where-en": {"Here"},
		"abroad-uk": {""}, "abroad-en": {""}}
	r := e.act(pathNoticeDraft, form)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNotice+"?notice=notice-saved" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
	got := e.core.privacy.draft
	if got == nil || got.Intro.UK != "Рядок 1\nРядок 2" || got.Intro.EN != "Line 1\nLine 2" || got.Where.UK != "Тут" || got.Abroad.UK != "" {
		t.Errorf("the draft stored: %+v", got)
	}
	e.has(e.get(pathNotice+"?notice=notice-saved"), "done.notice_saved")

	long := strings.Repeat("я", core.NoticeTextMaxLen+1)
	form.Set("where-en", long)
	r = e.act(pathNoticeDraft, form)
	if r.Code != http.StatusUnprocessableEntity || e.core.called("notice-draft") != 1 {
		t.Fatalf("a long text: %d, %d calls", r.Code, e.core.called("notice-draft"))
	}
	if !strings.Contains(r.body, e.plural("privacy.notice.text_error", core.NoticeTextMaxLen)) || !strings.Contains(r.body, ">Тут</textarea>") {
		t.Error("the refused draft lacks the message or the texts")
	}
}

// TestPrivacyNotice_Publish: a version is published with a 2FA code and
// the number the page showed.
func TestPrivacyNotice_Publish(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "uk")
	for _, c := range []struct {
		name   string
		form   url.Values
		status int
		key    string
		calls  int
	}{
		{"no code", url.Values{"version": {"4"}}, http.StatusForbidden, "dir.code.refused", 0},
		{"wrong code", url.Values{"version": {"4"}, "code": {"654321"}}, http.StatusForbidden, "dir.code.refused", 1},
		{"another version", url.Values{"version": {"5"}, "code": {testCode}}, http.StatusConflict, "privacy.notice.changed", 2},
		{"no address", url.Values{"version": {"4"}, "code": {testCode}, "no": {"1"}}, http.StatusConflict, "privacy.notice.missing.title", 3},
	} {
		e.core.set(func(f *fakeCore) {
			f.privacy.state.Missing = nil
			if c.form.Get("no") != "" {
				f.privacy.state.Missing = []string{core.MissingAddress}
			}
		})
		r := e.act(pathNoticePublish, c.form)
		if r.Code != c.status || e.core.called("notice-publish") != c.calls {
			t.Errorf("%s: %d, %d calls", c.name, r.Code, e.core.called("notice-publish"))
		}
		e.has(r, c.key)
	}
	e.core.set(func(f *fakeCore) { f.privacy.state.Missing = nil })
	if r := e.act(pathNoticePublish, url.Values{"version": {"x"}, "code": {testCode}}); r.Code != http.StatusBadRequest {
		t.Errorf("a bad number: %d", r.Code)
	}
	r := e.act(pathNoticePublish, url.Values{"version": {"4"}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNotice+"?notice=notice-published" || e.core.privacy.published != 4 {
		t.Fatalf("publish: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(pathNotice+"?notice=notice-published"), "done.notice_published")
	// The same version again: nothing has changed since.
	r = e.act(pathNoticePublish, url.Values{"version": {"5"}, "code": {testCode}})
	if r.Code != http.StatusConflict {
		t.Errorf("an unchanged notice: %d", r.Code)
	}
	e.has(r, "privacy.notice.unchanged")
}

// TestPrivacyNotice_Acknowledgements: the export is a CSV file that is
// not kept, of one version or of one person, with a 2FA code.
func TestPrivacyNotice_Acknowledgements(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "uk")
	r := e.act(pathNoticeAcks, url.Values{"ack": {"version"}, "ver": {"3"}, "user": {"ignored"}, "code": {testCode}})
	if r.Code != http.StatusOK {
		t.Fatalf("%d\n%s", r.Code, r.body)
	}
	h := r.Header()
	if h.Get("Content-Type") != "text/csv; charset=utf-8" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Content-Disposition") != `attachment; filename="`+core.NoticeFileName(3, "")+`"` || r.body != string(e.core.privacy.csv) {
		t.Errorf("the file: %v\n%s", h, r.body)
	}
	if c, _ := e.core.lastCall(); c != "acks 3 " {
		t.Errorf("the call: %q", c)
	}
	r = e.act(pathNoticeAcks, url.Values{"ack": {"person"}, "ver": {"3"}, "user": {" o.koval "}, "code": {testCode}})
	if r.Code != http.StatusOK || r.Header().Get("Content-Disposition") != `attachment; filename="`+core.NoticeFileName(0, "o.koval")+`"` {
		t.Errorf("one person: %d %q", r.Code, r.Header().Get("Content-Disposition"))
	}
	if c, _ := e.core.lastCall(); c != "acks 0 o.koval" {
		t.Errorf("the call: %q", c)
	}

	before := e.core.called("acks")
	r = e.act(pathNoticeAcks, url.Values{"ack": {"person"}, "user": {""}, "code": {testCode}})
	if r.Code != http.StatusUnprocessableEntity || e.core.called("acks") != before {
		t.Errorf("no user name: %d", r.Code)
	}
	e.has(r, "privacy.notice.acks_user_error")
	if !strings.Contains(r.body, `value="person" checked`) {
		t.Error("the refused form does not keep the choice")
	}
	r = e.act(pathNoticeAcks, url.Values{"ack": {"version"}, "ver": {"2"}, "code": {"654321"}})
	if r.Code != http.StatusForbidden || !strings.Contains(r.body, `<option value="2" selected>`) {
		t.Errorf("a wrong code: %d", r.Code)
	}
	e.has(r, "dir.code.refused")
	r = e.act(pathNoticeAcks, url.Values{"ack": {"version"}, "ver": {"9"}, "code": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNotice+"?notice=changed" {
		t.Errorf("a version not in the list: %d %q", r.Code, r.Header().Get("Location"))
	}
	for _, form := range []url.Values{{"ack": {"all"}, "code": {testCode}}, {"ack": {"version"}, "ver": {"0"}, "code": {testCode}}} {
		if r := e.act(pathNoticeAcks, form); r.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", form, r.Code)
		}
	}
}

// TestPrivacyNotice_Preview: the next version as people will read it, in
// either language.
func TestPrivacyNotice_Preview(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "uk")
	r := e.get(pathNoticePreview)
	if r.Code != http.StatusOK || !strings.Contains(r.body, "Хто обробляє") || !strings.Contains(r.body, `lang="uk"`) {
		t.Fatalf("%d", r.Code)
	}
	webtest.CheckNoInline(t, "notice preview", r.body)
	e.has(r, "privacy.preview.back")
	r = e.get(pathNoticePreview + "?lang=en")
	if !strings.Contains(r.body, "Who processes your data") || !strings.Contains(r.body, `href="/privacy/notice/preview?lang=en" aria-current="page"`) {
		t.Error("the English preview")
	}
	if r := e.get(pathNoticePreview + "?lang=xx"); !strings.Contains(r.body, "Хто обробляє") {
		t.Error("an unknown language does not fall back to the page")
	}
}

// TestPrivacySettings_Form: the section sends the whole set of the
// values of personal data; unchanged values are not stored.
func TestPrivacySettings_Form(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{core.ModeVault, core.ModeProxy} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			privacySettingsForm(t, mode)
		})
	}
}

func privacySettingsForm(t *testing.T, mode string) {
	t.Helper()
	e := newEnv(t).withPrivacy()
	e.core.mode = mode
	e.signIn()
	r := e.get(pathSettings)
	for _, want := range []string{`name="controller_name" type="text" autocomplete="off" maxlength="128" value="Example Org"`,
		`class="input mono" id="s-privacy_contact" name="privacy_contact" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="256" value="privacy@example.org"`,
		`name="grace_days" type="number" inputmode="numeric" min="7" max="90" step="1" required value="30"`,
		`name="mass_guard" type="number" inputmode="numeric" min="1" max="1000" step="1" required value="20"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	e.has(r, "settings.privacy.title", "settings.privacy.law", "settings.privacy.stale", "settings.unit.days", "settings.unit.accounts")

	values := func() url.Values {
		v := settingsValues()
		v.Set("controller_name", "Example Org")
		v.Set("privacy_contact", "privacy@example.org")
		for k, n := range samplePrivacySettings().Effective.Days {
			v.Set(k, strconv.Itoa(n))
		}
		return v
	}
	save := func(v url.Values) core.SettingsUpdate {
		t.Helper()
		if r := e.act(pathSettings, v); r.Code != http.StatusSeeOther {
			t.Fatalf("%d\n%s", r.Code, r.body)
		}
		return e.core.put
	}
	up := save(values())
	if p := up.Privacy; p == nil || p.ControllerName != nil || p.Contact != nil || len(p.Days) != 0 {
		t.Errorf("an unchanged form stores %+v", up.Privacy)
	}
	v := values()
	v.Set("grace_days", "45")
	v.Set("privacy_contact", "dpo@example.org")
	up = save(v)
	if p := up.Privacy; p.Contact == nil || *p.Contact != "dpo@example.org" || p.ControllerName != nil || len(p.Days) != 1 || p.Days["grace_days"] != 45 {
		t.Errorf("stores %+v", *up.Privacy)
	}

	// A stored value stays stored while the form keeps it, and a number
	// the page has no field for keeps its stored value.
	e.core.set(func(f *fakeCore) {
		ps := f.settings.Privacy
		ps.Stored.Days = map[string]int{"anonymise_after_days": 730, "future_days": 5}
		ps.Effective.Days["anonymise_after_days"] = 730
		ps.Ranges = append(ps.Ranges, core.PrivacyRange{Key: "future_days", Min: 1, Max: 9})
	})
	v = values()
	v.Set("anonymise_after_days", "730")
	up = save(v)
	if d := up.Privacy.Days; len(d) != 2 || d["anonymise_after_days"] != 730 || d["future_days"] != 5 {
		t.Errorf("stored numbers: %v", d)
	}

	for name, change := range map[string]func(url.Values){
		"grace below":        func(v url.Values) { v.Set("grace_days", "6") },
		"guard above":        func(v url.Values) { v.Set("mass_guard", "1001") },
		"empty number":       func(v url.Values) { v.Set("breach_log_days", "") },
		"long name":          func(v url.Values) { v.Set("controller_name", strings.Repeat("я", core.ControllerNameMaxLen+1)) },
		"line in contact":    func(v url.Values) { v.Set("privacy_contact", "a@example.org\nb@example.org") },
		"control in contact": func(v url.Values) { v.Set("privacy_contact", "a\x07@example.org") },
	} {
		before := e.core.called("settings-put")
		v := values()
		change(v)
		r := e.act(pathSettings, v)
		if r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != before {
			t.Errorf("%s: %d", name, r.Code)
		}
		if !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%s: no field is marked", name)
		}
	}

	// The changes of settings are not kept longer than the data of a
	// person (SPEC §42.3).
	v = values()
	v.Set("anonymise_after_days", "365")
	v.Set("change_values_days", "366")
	before := e.core.called("settings-put")
	r = e.act(pathSettings, v)
	if r.Code != http.StatusUnprocessableEntity || e.core.called("settings-put") != before || !strings.Contains(r.body, `aria-invalid="true"`) {
		t.Errorf("a longer term of the changes: %d", r.Code)
	}
	e.has(r, "settings.privacy.change_values.too_long")
	v.Set("change_values_days", "365")
	if d := save(v).Privacy.Days; d["change_values_days"] != 365 {
		t.Errorf("an equal term: %v", d)
	}
}

// TestPrivacySettings_NotWithoutSection: without the section the settings
// form sends no values of personal data.
func TestPrivacySettings_NotWithoutSection(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(pathSettings)
	e.hasNot(r, "settings.privacy.title")
	if r := e.act(pathSettings, settingsValues()); r.Code != http.StatusSeeOther {
		t.Fatalf("%d", r.Code)
	}
	if e.core.put.Privacy != nil {
		t.Errorf("sends %+v", *e.core.put.Privacy)
	}
}
