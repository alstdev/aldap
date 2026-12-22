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
