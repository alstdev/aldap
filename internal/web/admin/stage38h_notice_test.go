package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestNoticePrint is TESTING.md 607: the version in force opens to print in
// both languages, with the title and the date in the language of the
// document, and is saved as a file; before the first version there is none.
func TestNoticePrint(t *testing.T) {
	t.Parallel()
	for _, page := range []string{"uk", "en"} {
		e := privacyEnv(t, page)
		if r := e.get(pathNotice); !strings.Contains(r.body, `href="`+pathNoticePrint+`"`) {
			t.Fatalf("%s: no link to the page to print", page)
		}
		for lang, want := range map[string][]string{
			"uk": {`<article class="box doc" lang="uk">`, "<h2>Повідомлення про обробку даних</h2>", "Версія 3 від 1 жовт. 2026", "Хто обробляє"},
			"en": {`<article class="box doc" lang="en">`, "<h2>Data processing notice</h2>", "Version 3 of 1 Oct 2026", "Who processes"},
		} {
			r := e.get(pathNoticePrint + "?lang=" + lang)
			if r.Code != http.StatusOK {
				t.Fatalf("%s, %s: %d", page, lang, r.Code)
			}
			webtest.CheckNoInline(t, "print", r.body)
			e.has(r, "privacy.print.title", "privacy.print.lead", "privacy.print.print", "privacy.print.save")
			for _, s := range append(want, `href="/privacy/notice/file?lang=`+lang+`"`, `<button class="btn" type="button" data-print hidden>`, `class="main to-print"`, "<span>Insigno ALDAP 0.19.0</span>") {
				if !strings.Contains(r.body, s) {
					t.Errorf("%s, %s: the page lacks %q", page, lang, s)
				}
			}
			f := e.get(pathNoticeFile + "?lang=" + lang)
			if f.Code != http.StatusOK || f.Header().Get("Content-Disposition") != `attachment; filename="notice-v3-`+lang+`.html"` ||
				f.Header().Get("Cache-Control") != "no-store" || f.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(f.body, `<html lang="`+lang+`">`) {
				t.Errorf("%s, %s: the file: %d %v", page, lang, f.Code, f.Header())
			}
		}
		// Without a language, or with another one, the language of the page.
		for _, q := range []string{"", "?lang=xx"} {
			if r := e.get(pathNoticePrint + q); !strings.Contains(r.body, `<article class="box doc" lang="`+page+`">`) {
				t.Errorf("%s: %q opens another language", page, q)
			}
		}
	}
	e := privacyEnv(t, "en")
	e.core.set(func(f *fakeCore) { f.privacy.state.Current = nil })
	if r := e.get(pathNotice); strings.Contains(r.body, pathNoticePrint) || strings.Contains(r.body, pathNoticeUnread) {
		t.Error("links to a version that does not exist")
	}
	for _, path := range []string{pathNoticePrint, pathNoticeFile, pathNoticeUnread} {
		if r := e.get(path); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNotice {
			t.Errorf("%s before the first version: %d %q", path, r.Code, r.Header().Get("Location"))
		}
	}
}

// TestNoticeUnread is TESTING.md 608: who has not read the version in force,
// in pages, with the address to send and the people who need the printed
// version; the file needs a 2FA code.
func TestNoticeUnread(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	people := make([]core.NoticeReader, 61)
	for i := range people {
		people[i] = core.NoticeReader{Account: fmt.Sprintf("user.%02d", i+1), Name: fmt.Sprintf("Person %02d", i+1)}
	}
	e.core.set(func(f *fakeCore) { f.privacy.unread, f.privacy.outside = people, 3 })
	r := e.get(pathNoticeUnread)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	webtest.CheckNoInline(t, "unread", r.body)
	e.has(r, "privacy.unread.title", "privacy.unread.url", "privacy.unread.export", "privacy.unread.submit")
	for _, want := range []string{"have not read version 3 yet", `<span class="mono" id="page-url">https://passwords.example.org</span>`, `data-copy="page-url"`,
		"3 people have access but cannot sign in to the user page: give them the printed version.", `<td class="mono">user.01</td><td>Person 01</td>`,
		"1–50 of 61", `href="/privacy/notice/unread?page=2"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(r.body, "user.51") {
		t.Error("the first page has more than its people")
	}
	r = e.get(pathNoticeUnread + "?page=2")
	if !strings.Contains(r.body, "user.61") || strings.Contains(r.body, "user.50<") || !strings.Contains(r.body, `href="/privacy/notice/unread?page=1"`) {
		t.Errorf("the second page: %s", r.body)
	}
	for _, q := range []string{"?page=0", "?page=-1", "?page=x", "?page=99999999999999999999"} {
		if r := e.get(pathNoticeUnread + q); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", q, r.Code)
		}
	}

	for _, c := range []struct {
		code  string
		calls int
	}{{"", 0}, {"12ab56", 0}, {"654321", 1}} {
		r := e.act(pathNoticeUnread, url.Values{"code": {c.code}})
		if r.Code != http.StatusForbidden || !strings.Contains(r.body, e.text("dir.code.refused")) || !strings.Contains(r.body, "user.01") {
			t.Errorf("code %q: %d", c.code, r.Code)
		}
		if n := e.core.called("notice-unread export"); n != c.calls {
			t.Errorf("code %q: %d exports asked for, want %d", c.code, n, c.calls)
		}
	}
	r = e.act(pathNoticeUnread, url.Values{"code": {testCode}})
	if r.Code != http.StatusOK || r.Header().Get("Content-Disposition") != `attachment; filename="notice-unread.csv"` || r.Header().Get("Cache-Control") != "no-store" ||
		r.Header().Get("Content-Type") != "text/csv; charset=utf-8" || !strings.HasPrefix(r.body, "account,name") {
		t.Errorf("the file: %d %v", r.Code, r.Header())
	}

	// Everybody has read it: nothing to export.
	e.core.set(func(f *fakeCore) { f.privacy.unread, f.privacy.outside, f.privacy.state.URL = nil, 0, "" })
	r = e.get(pathNoticeUnread)
	e.has(r, "privacy.unread.none")
	e.hasNot(r, "privacy.unread.export", "privacy.unread.url", "privacy.notice.print")
}

// TestSettings_ControllerAddress: the registered address of the controller is
// a setting of personal data like its name.
func TestSettings_ControllerAddress(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	r := e.get(pathSettings)
	e.has(r, "settings.privacy.address.label", "settings.privacy.address.hint")
	if !strings.Contains(r.body, `name="controller_address"`) || !strings.Contains(r.body, `maxlength="256"`) {
		t.Error("no field of the address")
	}
}
