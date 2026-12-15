package privacy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

func sampleFacts(found time.Time) BreachFacts {
	return BreachFacts{What: "A laptop with an exported list was lost", Found: found, Data: "Names, phones",
		Whose: "Sales department", People: 140, Effects: "Possible calls", Measures: "Account blocked"}
}

// breachEvents returns the breach events with their data.
func breachEvents(f *fixture) []events.Event {
	f.ev.mu.Lock()
	defer f.ev.mu.Unlock()
	var out []events.Event
	for _, e := range f.ev.ev {
		if strings.HasPrefix(e.Event, "breach_") {
			out = append(out, e)
		}
	}
	return out
}

func TestBreach_Lifecycle(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	found := f.now.Add(-2 * time.Hour)
	b, err := f.s.CreateBreach(sampleFacts(found), "anna.admin")
	if err != nil {
		t.Fatal(err)
	}
	if b.Authority != NotifyUndecided || b.Subjects != NotifyUndecided || !b.Open() || !b.Ends().Equal(found.Add(72*time.Hour)) {
		t.Fatalf("breach = %+v", b)
	}
	if len(b.ID) != 16 || b.CreatedBy != "anna.admin" {
		t.Fatalf("id, by = %q, %q", b.ID, b.CreatedBy)
	}
	// An edit that changes nothing writes nothing.
	same, err := f.s.UpdateBreach(b.ID, BreachEdit{What: ptr(b.What + "  ")}, "anna.admin")
	if err != nil || same.Updated != nil {
		t.Fatalf("same edit: %+v, %v", same, err)
	}
	up, err := f.s.UpdateBreach(b.ID, BreachEdit{Authority: ptr(NotifyNot), Why: ptr("No risk")}, "bob.admin")
	if err != nil {
		t.Fatal(err)
	}
	if up.Authority != NotifyNot || up.Why != "No risk" || up.What != b.What || up.UpdatedBy != "bob.admin" {
		t.Fatalf("updated = %+v", up)
	}
	if _, err := f.s.CloseBreach(b.ID, "  ", "anna.admin"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("close without a summary: %v", err)
	}
	cl, err := f.s.CloseBreach(b.ID, "Laptop found; disk encryption is now required", "anna.admin")
	if err != nil || cl.Open() || cl.ClosedBy != "anna.admin" {
		t.Fatalf("closed = %+v, %v", cl, err)
	}
	if _, err := f.s.CloseBreach(b.ID, "again", "anna.admin"); !errors.Is(err, ErrBreachClosed) {
		t.Fatalf("second close: %v", err)
	}
	// A closed record is corrected.
	if _, err := f.s.UpdateBreach(b.ID, BreachEdit{People: ptr(150)}, "anna.admin"); err != nil {
		t.Fatal(err)
	}
	got, err := f.s.Breach(b.ID)
	if err != nil || got.People != 150 || got.Summary == "" {
		t.Fatalf("stored = %+v, %v", got, err)
	}
	events := breachEvents(f)
	kinds := make([]string, 0, len(events))
	for _, e := range events {
		kinds = append(kinds, e.Event+"/"+e.Level)
		// The events carry the id and who, never the content.
		if len(e.Data) != 2 || e.Data["id"] != b.ID || e.Data["by"] == nil || e.Account != "" {
			t.Fatalf("event = %+v", e)
		}
	}
	want := []string{"breach_created/high", "breach_updated/medium", "breach_closed/medium", "breach_updated/medium"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("events = %v", kinds)
	}
}

// TestBreach_PatchOneStep checks that a change with a closing is one
// write: a refused summary or a closed breach changes nothing.
func TestBreach_PatchOneStep(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	b, err := f.s.CreateBreach(sampleFacts(f.now.Add(-time.Hour)), "a")
	if err != nil {
		t.Fatal(err)
	}
	for name, sum := range map[string]string{"empty": " \n", "long": strings.Repeat("я", MaxBreachText+1)} {
		if _, err := f.s.PatchBreach(b.ID, BreachEdit{People: ptr(7)}, &sum, "a"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s summary: %v", name, err)
		}
	}
	if _, err := f.s.PatchBreach(b.ID, BreachEdit{What: ptr("")}, ptr("done"), "a"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("refused facts: %v", err)
	}
	if got, err := f.s.Breach(b.ID); err != nil || got.People != 140 || !got.Open() || got.Updated != nil {
		t.Fatalf("after refusals = %+v, %v", got, err)
	}
	cl, err := f.s.PatchBreach(b.ID, BreachEdit{People: ptr(7)}, ptr("Closed"), "b")
	if err != nil || cl.People != 7 || cl.Open() || cl.UpdatedBy != "b" || cl.ClosedBy != "b" || !cl.Updated.Equal(*cl.Closed) {
		t.Fatalf("patch and close = %+v, %v", cl, err)
	}
	if _, err := f.s.PatchBreach(b.ID, BreachEdit{People: ptr(9)}, ptr("again"), "a"); !errors.Is(err, ErrBreachClosed) {
		t.Fatalf("closed again: %v", err)
	}
	if got, err := f.s.Breach(b.ID); err != nil || got.People != 7 || got.Summary != "Closed" {
		t.Fatalf("after a second closing = %+v, %v", got, err)
	}
	events := breachEvents(f)
	kinds := make([]string, 0, len(events))
	for _, e := range events {
		kinds = append(kinds, e.Event)
	}
	if want := []string{"breach_created", "breach_updated", "breach_closed"}; !slices.Equal(kinds, want) {
		t.Fatalf("events = %v", kinds)
	}
}

func TestBreach_Rules(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	long := strings.Repeat("я", MaxBreachText+1)
	for name, c := range map[string]BreachFacts{
		"no_what":       {Found: f.now},
		"no_found":      {What: "x"},
		"future":        {What: "x", Found: f.now.Add(6 * time.Minute)},
		"negative":      {What: "x", Found: f.now, People: -1},
		"too_many":      {What: "x", Found: f.now, People: MaxBreachPeople + 1},
		"long_what":     {What: long, Found: f.now},
		"long_data":     {What: "x", Found: f.now, Data: strings.Repeat("a", MaxBreachLine+1)},
		"two_lines":     {What: "x", Found: f.now, Whose: "a\nb"},
		"bad_decision":  {What: "x", Found: f.now, Authority: "maybe"},
		"bad_subjects":  {What: "x", Found: f.now, Subjects: "yes"},
		"zero_byte":     {What: "x\x00", Found: f.now},
		"long_measures": {What: "x", Found: f.now, Measures: long},
	} {
		if _, err := f.s.CreateBreach(c, "a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A browser clock a little ahead of the core is accepted.
	if _, err := f.s.CreateBreach(BreachFacts{What: "x", Found: f.now.Add(4 * time.Minute)}, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.UpdateBreach("0000000000000000", BreachEdit{}, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := f.s.Breach("../settings"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("path: %v", err)
	}
	if _, err := f.s.CloseBreach("", "x", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty id: %v", err)
	}
	// The list is sorted, latest learned first.
	if _, err := f.s.CreateBreach(BreachFacts{What: "old", Found: f.now.Add(-48 * time.Hour)}, "a"); err != nil {
		t.Fatal(err)
	}
	all, err := f.s.Breaches()
	if err != nil || len(all) != 2 || all[1].What != "old" {
		t.Fatalf("list = %+v, %v", all, err)
	}
}

func TestBreach_Reminder(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	start := f.now
	b, err := f.s.CreateBreach(sampleFacts(start), "a")
	if err != nil {
		t.Fatal(err)
	}
	late, err := f.s.CreateBreach(sampleFacts(start.Add(-80*time.Hour)), "a")
	if err != nil {
		t.Fatal(err)
	}
	closed, err := f.s.CreateBreach(sampleFacts(start.Add(-60*time.Hour)), "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CloseBreach(closed.ID, "done", "a"); err != nil {
		t.Fatal(err)
	}
	reminded := func() []string {
		var out []string
		for _, e := range breachEvents(f) {
			if e.Event == events.BreachReminder {
				out = append(out, e.Data["id"].(string)+" "+e.Data["ends"].(string))
				if e.Level != events.LevelHigh || len(e.Data) != 2 {
					t.Fatalf("event = %+v", e)
				}
			}
		}
		return out
	}
	want := b.ID + " " + start.Add(72*time.Hour).Format(time.RFC3339)
	for _, c := range []struct {
		at   time.Duration
		want []string
	}{
		{47 * time.Hour, nil},
		{48 * time.Hour, []string{want}},
		{60 * time.Hour, []string{want}},
		{73 * time.Hour, []string{want}},
	} {
		f.now = start.Add(c.at)
		if err := f.s.RemindBreaches(); err != nil {
			t.Fatal(err)
		}
		if got := reminded(); !slices.Equal(got, c.want) {
			t.Fatalf("%s: reminders = %v, want %v", c.at, got, c.want)
		}
	}
	// A later time of learning moves the countdown: the reminder is due
	// again for the new end.
	f.now = start.Add(73 * time.Hour)
	moved := start.Add(70 * time.Hour)
	if _, err := f.s.UpdateBreach(b.ID, BreachEdit{Found: &moved}, "a"); err != nil {
		t.Fatal(err)
	}
	f.now = moved.Add(49 * time.Hour)
	if err := f.s.RemindBreaches(); err != nil {
		t.Fatal(err)
	}
	if got := reminded(); len(got) != 2 || !strings.HasPrefix(got[1], b.ID+" "+moved.Add(72*time.Hour).Format(time.RFC3339)) {
		t.Fatalf("reminders = %v", got)
	}
	_ = late
}

func TestBreach_Prune(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	start := f.now
	old, err := f.s.CreateBreach(sampleFacts(start.Add(-time.Hour)), "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CloseBreach(old.ID, "done", "a"); err != nil {
		t.Fatal(err)
	}
	open, err := f.s.CreateBreach(sampleFacts(start.Add(-time.Hour)), "a")
	if err != nil {
		t.Fatal(err)
	}
	// 1095 days after closing the record is kept, a day later deleted;
	// an open breach is never deleted.
	for _, c := range []struct {
		days int
		left int
	}{{1095, 2}, {1096, 1}} {
		f.now = start.AddDate(0, 0, c.days)
		res, err := f.s.Pass(context.Background(), &fakeExec{})
		if err != nil {
			t.Fatal(err)
		}
		all, err := f.s.Breaches()
		if err != nil || len(all) != c.left {
			t.Fatalf("%d days: %d left, %v", c.days, len(all), err)
		}
		if (res.Breaches > 0) != (c.left == 1) || res.Deleted() != (c.left == 1) {
			t.Fatalf("%d days: result %+v", c.days, res)
		}
	}
	if _, err := f.s.Breach(open.ID); err != nil {
		t.Fatal(err)
	}
	var deleted []map[string]any
	for _, e := range f.ev.ev {
		if e.Event == events.DataDeleted && e.Data["kind"] == DeletedBreaches {
			deleted = append(deleted, e.Data)
		}
	}
	if len(deleted) != 1 || deleted[0]["count"] != 1 || deleted[0]["rule"] != RuleBreachLog {
		t.Fatalf("data_deleted = %v", deleted)
	}
}

func TestBreach_Corrupted(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	if err := f.st.Put(store.BucketPrivacy, keyBreachPrefix+"0123456789abcdef", []byte("{")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Breaches(); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("list: %v", err)
	}
	if _, err := f.s.Breach("0123456789abcdef"); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("one: %v", err)
	}
	if err := f.s.RemindBreaches(); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("remind: %v", err)
	}
	if _, err := f.s.Compliance(context.Background(), ComplianceBasis{BreachedCheck: true}); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("compliance: %v", err)
	}
}
