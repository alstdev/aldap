package privacy

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestBrowserTerm covers SPEC §39.10 (TESTING.md 362, 363): the notice
// names the trusted browsers with their term in both languages, whatever
// the values of the settings, the register does too, and another term marks
// the published notice out of date.
func TestBrowserTerm(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeStandalone)
	f.basis.BrowserDays = 90
	if _, err := f.s.Publish(ctx, "anna", 1); err != nil {
		t.Fatal(err)
	}
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	in := Inputs{Mode: ModeStandalone, Controller: "Example Org", GraceDays: 30, AnonymiseAfterDays: 1095, ChangeNoticeDays: 7, BrowserDays: 90}
	for lang, want := range map[string]string{LangEN: "90 days", LangUK: "90 днів"} {
		cat := all[lang]
		line := cat.t("notice.data_browsers", "period", want)
		if !strings.Contains(line, want) {
			t.Fatalf("%s: the line does not name the term: %q", lang, line)
		}
		doc, err := render(lang, in, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(docText(doc), line) {
			t.Errorf("%s notice lacks %q", lang, line)
		}
		reg, err := f.s.ExportRegister(ctx, lang, sampleAdmins, "anna")
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"register.data_browsers", "register.purpose_browsers"} {
			if !strings.Contains(string(reg), cat.t(key)) {
				t.Errorf("%s register lacks %s", lang, key)
			}
		}
		if !strings.Contains(string(reg), cat.t("register.terms_browsers", "period", want)) {
			t.Errorf("%s register lacks the term of the browsers", lang)
		}
	}
	if st, err := f.s.Notice(ctx); err != nil || st.Stale {
		t.Fatalf("the notice right after its publication: stale %v %v, %v", st.Stale, st.Reasons, err)
	}
	f.basis.BrowserDays = 180
	if st, err := f.s.Notice(ctx); err != nil || !st.Stale || !slices.Equal(st.Reasons, []string{ReasonBrowsers}) {
		t.Fatalf("the notice after another term: stale %v, reasons %v, %v", st.Stale, st.Reasons, err)
	}
	list, err := f.s.Compliance(ctx, ComplianceBasis{})
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(list, func(it ComplianceItem) bool { return it.ID == CheckNotice }); i < 0 || list[i].State == StateDone {
		t.Errorf("compliance does not name the notice: %+v", list)
	}
}

// TestKnowsBrowsers: a person knows of the browsers when a version read
// names them for the term in force or a longer one.
func TestKnowsBrowsers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeStandalone)
	knows := func(what, key string, days int, want bool) {
		t.Helper()
		if got, err := f.s.KnowsBrowsers(key, days); err != nil || got != want {
			t.Errorf("%s: %v, %v; want %v", what, got, err, want)
		}
	}
	knows("nothing is published", "k1", 90, false)
	// Version 1 is from before the browsers.
	publish := func(n, days int) {
		t.Helper()
		f.basis.BrowserDays = days
		if _, err := f.s.Publish(ctx, "anna", n); err != nil {
			t.Fatal(err)
		}
	}
	read := func(key string, n int) {
		t.Helper()
		if err := f.s.Acknowledge(Account{Key: key, Name: "o.koval"}, n); err != nil {
			t.Fatal(err)
		}
	}
	publish(1, 0)
	read("k1", 1)
	knows("a version without the browsers", "k1", 90, false)
	publish(2, 90)
	knows("a version not read", "k1", 90, false)
	read("k1", 2)
	knows("read", "k1", 90, true)
	knows("a shorter term", "k1", 30, true)
	knows("a longer term", "k1", 180, false)
	knows("another person", "k2", 90, false)
	publish(3, 30)
	knows("the version read before still counts", "k1", 90, true)
}
