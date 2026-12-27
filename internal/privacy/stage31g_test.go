package privacy

import (
	"context"
	"testing"

	"aldap/internal/config"
)

// TestFixed_StoredValuesDoNotApply is TESTING.md 233: without the group
// privacy of console_edit the terms and the texts kept in the store do not
// apply, they stay in the store, and a notice is published with the
// default texts (SPEC §32.11, §27.2).
func TestFixed_StoredValuesDoNotApply(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, ModeVault)
	grace := 45
	if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"grace_days": grace}}); err != nil {
		t.Fatal(err)
	}
	texts := Texts{Intro: Lang{UK: "Вступ", EN: "Intro"}, Where: Lang{UK: "Сервер", EN: "A server"}}
	if _, err := f.s.SetDraft(texts); err != nil {
		t.Fatal(err)
	}
	terms := config.DefaultPrivacy()
	terms.Contact, terms.ControllerAddress = "privacy@example.org", "1 Example Street"
	if err := f.s.Reload(Config{Mode: ModeVault, Terms: terms, Fixed: true}); err != nil {
		t.Fatal(err)
	}
	got, err := f.s.Terms()
	if err != nil || got.GraceDays != terms.GraceDays {
		t.Fatalf("grace days %d, want the configuration %d (%v)", got.GraceDays, terms.GraceDays, err)
	}
	if o, err := f.s.TermsOverride(); err != nil || o.Days["grace_days"] != grace {
		t.Fatalf("the stored terms are gone: %+v %v", o, err)
	}
	st, err := f.s.Notice(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Fixed || st.Saved == nil || *st.Saved != texts || st.Draft != (Texts{}) {
		t.Fatalf("notice state: fixed %v, saved %+v, draft %+v", st.Fixed, st.Saved, st.Draft)
	}
	v, err := f.s.Publish(ctx, "alice", st.Next)
	if err != nil {
		t.Fatalf("publish with the default texts: %v", err)
	}
	if v.N != 1 {
		t.Fatalf("version %d", v.N)
	}
	cur, err := f.s.current()
	if err != nil || cur == nil || cur.Texts != (Texts{}) {
		t.Fatalf("the published texts are not the defaults: %+v %v", cur, err)
	}

	// With the permission the stored values apply again.
	if err := f.s.Reload(Config{Mode: ModeVault, Terms: terms}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.s.Terms(); err != nil || got.GraceDays != grace {
		t.Fatalf("with the permission: grace days %d (%v)", got.GraceDays, err)
	}
	if st, err := f.s.Notice(ctx); err != nil || st.Fixed || st.Draft != texts {
		t.Fatalf("with the permission: %+v %v", st, err)
	}
}
