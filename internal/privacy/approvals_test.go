package privacy

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestApprovals covers SPEC §36.4: while an application asks people to
// confirm sign-ins, the notice and the register say what is processed for
// it, and the published notice is out of date once that begins or ends;
// without such applications neither has a word of it.
func TestApprovals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeStandalone)
	if _, err := f.s.Publish(ctx, "anna", 1); err != nil {
		t.Fatal(err)
	}
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		f.basis.Approvals = on
		for _, lang := range []string{LangEN, LangUK} {
			doc, err := render(lang, Inputs{Mode: ModeStandalone, Controller: "Example Org", Approvals: on}, Texts{})
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(docText(doc), all[lang].t("notice.data_approvals")); got != on {
				t.Errorf("%s: the notice names the confirmation: %v, want %v", lang, got, on)
			}
			reg, err := f.s.ExportRegister(ctx, lang, sampleAdmins, "anna")
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"register.data_approvals", "register.purpose_approvals", "register.terms_approvals"} {
				if got := strings.Contains(string(reg), all[lang].t(key)); got != on {
					t.Errorf("%s: the register has %s: %v, want %v", lang, key, got, on)
				}
			}
		}
	}
	if st, err := f.s.Notice(ctx); err != nil || !st.Stale || !slices.Equal(st.Reasons, []string{ReasonApprovals}) {
		t.Fatalf("the notice after the first application: stale %v, reasons %v, %v", st.Stale, st.Reasons, err)
	}
	if _, err := f.s.Publish(ctx, "anna", 2); err != nil {
		t.Fatal(err)
	}
	if st, err := f.s.Notice(ctx); err != nil || st.Stale {
		t.Fatalf("the notice right after its publication: %v, %v", st.Reasons, err)
	}
}

// TestSystems is TESTING 323: the notice and the register name every system
// that gets the sign-in requests, with what it is told, and the published
// notice is out of date once that changes.
func TestSystems(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeStandalone)
	f.basis.Approvals = true
	if _, err := f.s.Publish(ctx, "anna", 1); err != nil {
		t.Fatal(err)
	}
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	notify := System{Name: "Notifications", Fields: []string{SystemMail, SystemName}}
	chat := System{Name: "Messenger", Fields: []string{SystemID, SystemLogin}, Paired: true}
	version := 1
	for _, systems := range [][]System{{notify}, {notify, chat}, {{Name: notify.Name, Fields: []string{SystemMail}}, chat}, {{Name: notify.Name, Fields: []string{SystemMail}, Paired: true}, chat}, nil} {
		f.basis.Systems = systems
		if st, err := f.s.Notice(ctx); err != nil || !st.Stale || !slices.Equal(st.Reasons, []string{ReasonRecipients}) {
			t.Fatalf("%v: stale %v, reasons %v, %v", systems, st.Stale, st.Reasons, err)
		}
		paired := slices.ContainsFunc(systems, func(s System) bool { return s.Paired })
		for _, lang := range []string{LangEN, LangUK} {
			doc, err := render(lang, Inputs{Mode: ModeStandalone, Controller: "Example Org", Approvals: true, Systems: systems}, Texts{})
			if err != nil {
				t.Fatal(err)
			}
			reg, err := f.s.ExportRegister(ctx, lang, sampleAdmins, "anna")
			if err != nil {
				t.Fatal(err)
			}
			for i := range systems {
				s := &systems[i]
				if line := all[lang].system("notice.recipients_system", s, func(s string) string { return s }); !strings.Contains(docText(doc), line) {
					t.Errorf("%s: the notice lacks %q", lang, line)
				}
				if line := all[lang].system("register.recipient_system", s, md); !strings.Contains(string(reg), line) {
					t.Errorf("%s: the register lacks %q", lang, line)
				}
			}
			for _, key := range []string{"register.data_systems", "register.terms_systems"} {
				if got := strings.Contains(string(reg), all[lang].t(key)); got != paired {
					t.Errorf("%s, %v: the register has %s: %v", lang, systems, key, got)
				}
			}
		}
		version++
		if _, err := f.s.Publish(ctx, "anna", version); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSystems_Copy is TESTING 323: the copy of data lists the systems that
// show the person the requests; without one there is no such list.
func TestSystems_Copy(t *testing.T) {
	t.Parallel()
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	linked := copyDay(2026, 12, 5)
	for _, lang := range []string{LangEN, LangUK} {
		d, this, reqs, acks := mockupCopy(lang)
		d.Systems = []CopySystem{{Name: "Notifications", Fields: []string{SystemMail, SystemName}}, {Name: "Messenger", Fields: []string{SystemID}, Since: &linked}}
		c := all[lang]
		html, err := renderCopy(lang, &d, this, reqs, acks, Doc{}, copyDay(2026, 12, 16))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{c.t("copy.systems"), "Notifications", "Messenger", c.t("copy.systems_admin"), c.date(copyDay(2026, 12, 5)),
			upperFirst(c.systemFields([]string{SystemMail, SystemName})), upperFirst(c.systemFields([]string{SystemID}))} {
			if !strings.Contains(string(html), want) {
				t.Errorf("%s: the copy lacks %q", lang, want)
			}
		}
		none := d
		none.Systems = nil
		if html, err = renderCopy(lang, &none, this, reqs, acks, Doc{}, copyDay(2026, 12, 16)); err != nil || strings.Contains(string(html), c.t("copy.systems")) {
			t.Errorf("%s: a copy without systems lists them: %v", lang, err)
		}
	}
}
