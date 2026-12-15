package privacy

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestBackupTerm covers SPEC §16.1 with §27.2 and §27.7 (TESTING.md 212):
// with scheduled copies the notice and the register name how long data
// stays in them; a change of the term marks the published notice out of
// date; without copies neither names a term.
func TestBackupTerm(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := Inputs{Mode: ModeStandalone, Controller: "Example Org", GraceDays: 30, AnonymiseAfterDays: 1095, ChangeNoticeDays: 7}
	for _, c := range []struct {
		lang, want, marker string
	}{
		{LangUK, "Резервні копії сховища — до 14 днів; видалені раніше дані лишаються в них до кінця цього строку.", "Резервні копії сховища"},
		{LangEN, "Backup copies of the storage: up to 14 days; data deleted earlier stays in them until then.", "Backup copies of the storage"},
	} {
		in := base
		in.BackupDays = 14
		doc, err := render(c.lang, in, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		if text := docText(doc); !strings.Contains(text, c.want) {
			t.Errorf("%s notice lacks the term of the copies:\n%s", c.lang, text)
		}
		doc, err = render(c.lang, base, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		if text := docText(doc); strings.Contains(text, c.marker) {
			t.Errorf("%s notice without copies names their term:\n%s", c.lang, text)
		}
	}

	f := newFixture(t, ModeStandalone)
	if _, err := f.s.Publish(ctx, "anna", 1); err != nil {
		t.Fatal(err)
	}
	f.basis.BackupDays = 14
	st, err := f.s.Notice(ctx)
	if err != nil || !st.Stale || !slices.Equal(st.Reasons, []string{ReasonBackups}) {
		t.Fatalf("notice after the copies were turned on: stale %v, reasons %v, %v", st.Stale, st.Reasons, err)
	}
	for lang, want := range map[string]string{
		LangUK: "Резервні копії сховища за розкладом — до 14 днів",
		LangEN: "Scheduled backup copies of the storage: up to 14 days",
	} {
		doc, err := f.s.ExportRegister(ctx, lang, sampleAdmins, "anna")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(doc), want) {
			t.Errorf("%s register lacks the term of the copies:\n%s", lang, doc)
		}
	}
	f.basis.BackupDays = 0
	doc, err := f.s.ExportRegister(ctx, LangEN, sampleAdmins, "anna")
	if err != nil || strings.Contains(string(doc), "Scheduled backup copies") {
		t.Errorf("register without copies names their term: %v\n%s", err, doc)
	}
}

// TestCompliance_ScheduledBackups: scheduled copies mark the item of the
// backup by themselves; a stale copy is a gap; without them the mark of
// the administrator counts as before.
func TestCompliance_ScheduledBackups(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	item := func(cb ComplianceBasis) ComplianceItem {
		t.Helper()
		list, err := f.s.Compliance(ctx, cb)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range list {
			if it.ID == CheckBackup {
				return it
			}
		}
		t.Fatal("no backup item")
		return ComplianceItem{}
	}
	last := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	if it := item(ComplianceBasis{Backup: BackupState{On: true, Last: &last}}); it.State != StateDone || !it.Scheduled || !it.LastBackup.Equal(last) {
		t.Errorf("scheduled copies = %+v", it)
	}
	if it := item(ComplianceBasis{Backup: BackupState{On: true}}); it.State != StateDone || it.LastBackup != nil {
		t.Errorf("scheduled copies, none yet = %+v", it)
	}
	if it := item(ComplianceBasis{Backup: BackupState{On: true, Last: &last, Stale: true}}); it.State != StateAction || !it.Scheduled {
		t.Errorf("stale copies = %+v", it)
	}
	if it := item(ComplianceBasis{}); it.State != StateUnmarked || it.Scheduled {
		t.Errorf("no copies, no mark = %+v", it)
	}
	if _, err := f.s.MarkBackup("anna"); err != nil {
		t.Fatal(err)
	}
	if it := item(ComplianceBasis{}); it.State != StateDone || it.Marked == nil || it.Scheduled {
		t.Errorf("no copies, marked = %+v", it)
	}
}
