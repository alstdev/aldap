package privacy

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestValueTerm is TESTING.md 451: in standalone the notice names the data
// before and after its changes with the term, the register names its
// purpose and its term, and another term marks the published notice out of
// date; elsewhere and with the term 0 nothing is said of it.
func TestValueTerm(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	texts := func(f *fixture, lang string) (notice, register string) {
		t.Helper()
		in, _, err := f.s.inputs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := render(lang, in, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		reg, err := f.s.ExportRegister(ctx, lang, sampleAdmins, "anna")
		if err != nil {
			t.Fatal(err)
		}
		return docText(doc), string(reg)
	}
	f := newFixture(t, ModeStandalone) // 90 days by default
	if _, err := f.s.Publish(ctx, "anna", 1); err != nil {
		t.Fatal(err)
	}
	for lang, period := range map[string]string{LangEN: "90 days", LangUK: "90 днів"} {
		cat := all[lang]
		notice, register := texts(f, lang)
		if line := upperFirst(cat.t("notice.terms_values", "period", period)); !strings.Contains(line, period) || !strings.Contains(notice, line) {
			t.Errorf("%s notice lacks %q", lang, line)
		}
		for _, line := range []string{cat.t("register.purpose_person_values"), cat.t("register.terms_person_values", "period", period), cat.t("register.terms_change_values", "period", period)} {
			if !strings.Contains(register, line) {
				t.Errorf("%s register lacks %q", lang, line)
			}
		}
	}
	if st, err := f.s.Notice(ctx); err != nil || st.Stale {
		t.Fatalf("the notice right after its publication: stale %v %v, %v", st.Stale, st.Reasons, err)
	}
	for _, days := range []int{30, 0} {
		if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"change_values_days": days}}); err != nil {
			t.Fatal(err)
		}
		if st, err := f.s.Notice(ctx); err != nil || !st.Stale || !slices.Equal(st.Reasons, []string{ReasonValues}) {
			t.Errorf("the term %d: stale %v, reasons %v, %v", days, st.Stale, st.Reasons, err)
		}
	}
	for what, f := range map[string]*fixture{"no log": f, "vault": newFixture(t, ModeVault)} {
		cat := all[LangEN]
		notice, register := texts(f, LangEN)
		if strings.Contains(notice, "before and after") || strings.Contains(register, cat.t("register.purpose_person_values")) {
			t.Errorf("%s: the texts name a log of the data of people", what)
		}
	}
}

// TestCopyValues is TESTING.md 451 on the copy of data: the data of the
// person before and after every change with its time, the oldest first, and
// of a password only that it changed.
func TestCopyValues(t *testing.T) {
	t.Parallel()
	at := func(m int) time.Time { return time.Date(2026, 12, 14, 9, m, 0, 0, time.Local) }
	for _, lang := range Langs {
		d, this, reqs, acks := mockupCopy(lang)
		d.ValueDays = 90
		d.Values = []CopyValue{
			{At: at(1), Attr: "mail", From: []string{"old@example.org"}, To: []string{"new@example.org"}},
			{At: at(2), Attr: "room", Labels: Lang{EN: "Room", UK: "Кабінет"}, To: []string{"<b>214</b>"}},
			{At: at(3), Attr: ValueDisabled, To: []string{"true"}},
			{At: at(4), Attr: ValueExpires, From: []string{"2026-12-31T10:00:00Z"}},
			{At: at(5), Attr: ValueGroups, From: []string{"staff"}, To: []string{"wiki", "users"}},
			{At: at(6), Attr: ValueMarked, To: []string{"not a time"}},
			{At: at(7), Attr: ValuePassword, Secret: true, From: []string{"never shown"}},
			{At: at(8), Attr: ValueTOTP, Secret: true}, {At: at(9), Attr: ValueAppPassword, Secret: true}, {At: at(10), Attr: ValueConsolePassword, Secret: true},
		}
		c, err := textsOf(lang)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := renderCopy(lang, &d, this, reqs, acks, Doc{}, copyDay(2026, 12, 16))
		if err != nil {
			t.Fatal(err)
		}
		html := string(raw)
		last := 0
		for _, want := range []string{c.t("copy.values"), c.t("copy.values_text", "period", c.period(90)), "<td>old@example.org</td><td>new@example.org</td>",
			"<td>" + d.Values[1].Labels.In(lang) + "</td><td></td><td>&lt;b&gt;214&lt;/b&gt;</td>",
			"<td>" + c.t("copy.access_state") + "</td><td>" + c.t("copy.state.active") + "</td><td>" + c.t("copy.state.disabled") + "</td>",
			"<td>" + c.t("copy.value.expires") + "</td><td>" + c.dayTime(time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)) + "</td><td></td>",
			"<td>staff</td><td>wiki, users</td>", "<td>" + c.t("copy.value.marked_for_deletion") + "</td><td></td><td>not a time</td>",
			"<td>" + c.t("copy.value.password") + "</td><td></td><td>" + c.t("copy.value.changed") + "</td>",
			c.t("copy.totp"), c.t("copy.value.app_password"), c.t("copy.value.console_password")} {
			i := strings.Index(html[last:], want)
			if i < 0 {
				t.Errorf("%s: the copy lacks %q after the ones before it", lang, want)
				continue
			}
			last += i
		}
		if strings.Contains(html, "never shown") || strings.Contains(html, c.t("copy.signins_cut")) {
			t.Errorf("%s: the copy shows a secret or says that entries are left out", lang)
		}
		cut := d
		cut.ValuesCut = true
		if raw, err = renderCopy(lang, &cut, this, reqs, acks, Doc{}, copyDay(2026, 12, 16)); err != nil || !strings.Contains(string(raw), c.t("copy.signins_cut")) {
			t.Errorf("%s: nothing says that entries are left out: %v", lang, err)
		}
		none := d
		none.ValueDays, none.Values = 0, nil
		if raw, err = renderCopy(lang, &none, this, reqs, acks, Doc{}, copyDay(2026, 12, 16)); err != nil || strings.Contains(string(raw), c.t("copy.values")) {
			t.Errorf("%s: a section without a log: %v", lang, err)
		}
	}
}
