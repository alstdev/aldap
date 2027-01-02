package privacy

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// fakeExec records the steps it runs; fail makes the step of a key fail.
type fakeExec struct {
	mu        sync.Mutex
	secrets   []string
	anonymise []string
	fail      map[string]bool
	back      map[string]bool // got the access back
}

func (e *fakeExec) LostAccess(_ context.Context, p Planned) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.back[p.ID], nil
}

func (e *fakeExec) DeleteSecrets(_ context.Context, p Planned) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fail[p.ID] {
		return errors.New("disk full")
	}
	e.secrets = append(e.secrets, p.ID)
	return nil
}

func (e *fakeExec) Anonymise(_ context.Context, p Planned) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fail[p.ID] {
		return errors.New("disk full")
	}
	e.anonymise = append(e.anonymise, p.ID)
	return nil
}

func (s *sink) data(kind string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, e := range s.ev {
		if e.Event == kind {
			out = append(out, e.Data)
		}
	}
	return out
}

func (s *sink) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ev = nil
}

func at(y int, m time.Month, d, h int) time.Time { return time.Date(y, m, d, h, 0, 0, 0, time.UTC) }

func mustTrack(t *testing.T, f *fixture, complete bool, lost ...Lost) (int, int) {
	t.Helper()
	a, b, err := f.s.Track(lost, complete)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func itemOf(t *testing.T, v PlannedView, id string) Planned {
	t.Helper()
	for _, p := range v.Items {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no planned item %s in %+v", id, v.Items)
	return Planned{}
}

// planOf returns the next step of an account, however far it is.
func planOf(t *testing.T, f *fixture, id string) Planned {
	t.Helper()
	all, err := f.s.plan()
	if err != nil {
		t.Fatal(err)
	}
	return itemOf(t, PlannedView{Items: all}, id)
}

func mustPlanned(t *testing.T, f *fixture) PlannedView {
	t.Helper()
	v, err := f.s.Planned()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestNextPass: the pass runs at 03:00 local time, the same day before
// it and the next day after it.
func TestNextPass(t *testing.T) {
	t.Parallel()
	kyiv := time.FixedZone("EET", 2*3600)
	for _, c := range []struct{ in, want time.Time }{
		{time.Date(2026, 12, 14, 2, 59, 0, 0, kyiv), time.Date(2026, 12, 14, 3, 0, 0, 0, kyiv)},
		{time.Date(2026, 12, 14, 3, 0, 0, 0, kyiv), time.Date(2026, 12, 14, 3, 0, 0, 0, kyiv)},
		{time.Date(2026, 12, 14, 3, 0, 1, 0, kyiv), time.Date(2026, 12, 15, 3, 0, 0, 0, kyiv)},
		{time.Date(2026, 12, 31, 23, 0, 0, 0, kyiv), time.Date(2027, 1, 1, 3, 0, 0, 0, kyiv)},
	} {
		if got := NextPass(c.in); !got.Equal(c.want) {
			t.Errorf("NextPass(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	// The year of a record ends by UTC, whatever the time zone is.
	for _, c := range []struct {
		in   time.Time
		year int
	}{
		{time.Date(2028, 1, 1, 0, 0, 0, 0, kyiv), 2026}, {time.Date(2028, 1, 1, 2, 0, 0, 0, kyiv), 2027},
		{time.Date(2027, 12, 31, 20, 0, 0, 0, time.FixedZone("EST", -5*3600)), 2027},
	} {
		if got := RetentionCut(c.in); !got.Equal(time.Date(c.year, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("RetentionCut(%v) = %v", c.in, got)
		}
	}
}

// TestTrack_StartsAndEnds: a count starts at the first pass that sees an
// account, or at the time the caller knows; the access given back ends it
// (TESTING 143, 144).
func TestTrack_StartsAndEnds(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	marked := at(2026, 12, 1, 10)
	if a, b := mustTrack(t, f, true,
		Lost{Key: "k1", Account: "dan", Name: "Dan Brown", Cause: CauseAccess, Secrets: true},
		Lost{Key: "k2", Account: "eve", Cause: CauseMarked, Since: marked, DirID: "u2"},
		Lost{Key: "~held"}, Lost{Key: ""}); a != 2 || b != 0 {
		t.Fatalf("started %d, ended %d", a, b)
	}
	v := mustPlanned(t, f)
	if len(v.Items) != 0 {
		t.Fatalf("nothing is due within 7 days: %+v", v.Items)
	}
	f.now = f.now.AddDate(0, 0, 25)
	v = mustPlanned(t, f)
	dan := itemOf(t, v, "k1")
	if dan.Step != StepSecrets || dan.Days != 30 || dan.Rule != RuleGrace || !dan.Since.Equal(at(2026, 12, 14, 9).Add(30*time.Minute)) ||
		dan.Account != "dan" || dan.Name != "Dan Brown" || !dan.At.Equal(at(2027, 1, 14, 3)) {
		t.Fatalf("dan = %+v", dan)
	}
	eve := itemOf(t, v, "k2")
	if eve.Step != StepAnonymise || eve.Rule != RuleGrace || eve.DirID != "u2" || !eve.At.Equal(at(2027, 1, 1, 3)) {
		t.Fatalf("eve = %+v", eve)
	}
	// A pass that sees the account again keeps its start; an empty name
	// keeps the one known.
	mustTrack(t, f, false, Lost{Key: "k1", Cause: CauseAccess, Secrets: true})
	if p := planOf(t, f, "k1"); !p.Since.Equal(dan.Since) || p.Account != "dan" {
		t.Fatalf("after a second pass: %+v", p)
	}
	// Restored from the mark but disabled: a new count of another cause.
	mustTrack(t, f, false, Lost{Key: "k2", Cause: CauseAccess})
	if p := planOf(t, f, "k2"); p.Cause != CauseAccess || !p.Since.Equal(f.now) || p.Step != StepAnonymise || p.Rule != RuleAnonymise {
		t.Fatalf("cause changed: %+v", p)
	}
	// The access is back: the count ends.
	if a, b := mustTrack(t, f, true, Lost{Key: "k2", Cause: CauseAccess}); a != 0 || b != 1 {
		t.Fatalf("started %d, ended %d", a, b)
	}
	if all, _ := f.s.plan(); slices.ContainsFunc(all, func(p Planned) bool { return p.ID == "k1" }) {
		t.Fatalf("k1 is still planned: %+v", all)
	}
}

// TestPlanned_TermsOfTheVersion: the deletion takes the terms of the
// published version; a change of the settings without a new version
// changes no term and makes the notice out of date (TESTING 238).
func TestPlanned_TermsOfTheVersion(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	set := func(grace int) {
		t.Helper()
		if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"grace_days": grace}}); err != nil {
			t.Fatal(err)
		}
	}
	mustTrack(t, f, true, Lost{Key: "k1", Account: "dan", Cause: CauseMarked, Since: f.now})
	// Without a version the settings are in force.
	set(7)
	if p := planOf(t, f, "k1"); p.Days != 7 {
		t.Fatalf("without a version: %+v", p)
	}
	if _, err := f.s.Publish(ctx, "alice", 1); err != nil {
		t.Fatal(err)
	}
	set(60)
	if p := planOf(t, f, "k1"); p.Days != 7 {
		t.Fatalf("settings changed without a version: %+v", p)
	}
	st, err := f.s.Notice(ctx)
	if err != nil || !st.Stale || !slices.Contains(st.Reasons, ReasonGrace) {
		t.Fatalf("notice state %+v, %v", st, err)
	}
	if _, err := f.s.Publish(ctx, "alice", 2); err != nil {
		t.Fatal(err)
	}
	if p := planOf(t, f, "k1"); p.Days != 60 {
		t.Fatalf("after the version: %+v", p)
	}
}

// TestPostpone: a reason is required and the days are bounded by
// postpone_max_days; a postponement can be repeated (TESTING 146).
func TestPostpone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	mustTrack(t, f, true, Lost{Key: "k1", Account: "dan", Cause: CauseAccess, Secrets: true})
	for _, c := range []struct {
		id     string
		days   int
		reason string
		want   error
	}{
		{"k1", 0, "audit", ErrInvalid},
		{"k1", 31, "audit", ErrInvalid},
		{"k1", 5, "  ", ErrInvalid},
		{"k1", 5, "a\x00b", ErrInvalid},
		{"k1", 5, strings.Repeat("x", MaxReason+1), ErrInvalid},
		{"k9", 5, "audit", ErrNotFound},
		{"~held", 5, "audit", ErrNotFound},
	} {
		if _, err := f.s.Postpone(c.id, c.days, c.reason, "alice"); !errors.Is(err, c.want) {
			t.Errorf("Postpone(%s, %d, %q) = %v, want %v", c.id, c.days, c.reason, err, c.want)
		}
	}
	p, err := f.s.Postpone("k1", 10, "  A dispute needs the data.\nLetter 12  ", "alice")
	if err != nil {
		t.Fatal(err)
	}
	due := f.now.AddDate(0, 0, 40)
	if !p.Due.Equal(due) || p.Postponed == nil || p.Postponed.Reason != "A dispute needs the data.\nLetter 12" || p.Postponed.By != "alice" {
		t.Fatalf("postponed = %+v", p)
	}
	ev := f.ev.data(events.DeletionPostponed)
	if len(ev) != 1 || ev[0]["account"] != "dan" || ev[0]["by"] != "alice" || ev[0]["until"] != due.Format(time.RFC3339) {
		t.Fatalf("events %v", ev)
	}
	// Again, from the postponed term.
	if p, err = f.s.Postpone("k1", 30, "Still needed.", "bob"); err != nil || !p.Due.Equal(due.AddDate(0, 0, 30)) {
		t.Fatalf("second postponement = %+v, %v", p, err)
	}
	// A term already passed is postponed from now.
	f.now = f.now.AddDate(0, 0, 100)
	if p, err = f.s.Postpone("k1", 1, "One more day.", "bob"); err != nil || !p.Due.Equal(f.now.AddDate(0, 0, 1)) {
		t.Fatalf("postponed after the term = %+v, %v", p, err)
	}
}

// TestPass_Steps: the secrets go after the grace period, the record after
// its term; each step writes the log and one event per kind and rule;
// an open request holds the anonymisation (TESTING 143, 145, 148).
func TestPass_Steps(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	exec := &fakeExec{fail: map[string]bool{"k4": true}}
	if _, err := f.s.Publish(ctx, "alice", 1); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Acknowledge(Account{Key: "k2", Name: "eve"}, 1); err != nil {
		t.Fatal(err)
	}
	open, err := f.s.CreateRequest(NewRequest{Key: "k3", Account: "fay", Type: ReqObject, Source: SourcePage, Comment: "x"})
	if err != nil {
		t.Fatal(err)
	}
	mustTrack(t, f, true,
		Lost{Key: "k1", Account: "dan", Cause: CauseAccess, Secrets: true},
		Lost{Key: "k2", Account: "eve", Cause: CauseMarked, Since: f.now},
		Lost{Key: "k3", Account: "fay", Cause: CauseMarked, Since: f.now},
		Lost{Key: "k4", Account: "gus", Cause: CauseAccess, Secrets: true})

	// Nothing is due before the terms.
	res, err := f.s.Pass(ctx, exec)
	if err != nil || res.Deleted() || res.Skipped != 0 || len(exec.secrets)+len(exec.anonymise) != 0 {
		t.Fatalf("early pass %+v, %v, %+v", res, err, exec)
	}
	f.now = at(2027, 1, 14, 3)
	res, err = f.s.Pass(ctx, exec)
	if err != nil {
		t.Fatal(err)
	}
	if res.Secrets != 1 || res.Anonymised != 1 || res.Skipped != 2 || !slices.Equal(exec.secrets, []string{"k1"}) || !slices.Equal(exec.anonymise, []string{"k2"}) {
		t.Fatalf("pass %+v, %+v", res, exec)
	}
	if d := f.ev.data(events.DataDeleted); len(d) != 1 || d[0]["kind"] != DeletedSecrets || d[0]["count"] != 1 || d[0]["rule"] != RuleGrace {
		t.Fatalf("data_deleted %v", d)
	}
	if d := f.ev.data(events.DataAnonymised); len(d) != 1 || d[0]["kind"] != AnonymisedAccount || d[0]["count"] != 1 || d[0]["rule"] != RuleGrace {
		t.Fatalf("data_anonymised %v", d)
	}
	if _, err := f.st.Get(store.BucketNoticeAcks, "k2"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("acknowledgements of an anonymised account: %v", err)
	}
	for key, what := range map[string]string{"k1": DeleteSecrets, "k2": DeleteAnonymise} {
		es, err := f.log.Entries(key)
		if err != nil || len(es) != 1 || es[0].Action != ActDelete || es[0].What[0] != what || es[0].By != "" {
			t.Fatalf("log of %s: %+v, %v", key, es, err)
		}
	}
	if p := planOf(t, f, "k1"); p.Step != StepAnonymise || p.Rule != RuleAnonymise || p.Days != 1095 {
		t.Fatalf("after the secrets: %+v", p)
	}
	if all, _ := f.s.plan(); slices.ContainsFunc(all, func(p Planned) bool { return p.ID == "k2" }) {
		t.Fatal("an anonymised account is still planned")
	}
	// The request answered, the anonymisation follows at the next pass.
	if _, err := f.s.CloseRequest(open.ID, Decision{Outcome: OutcomeDone, Answer: "Done.", By: "alice"}); err != nil {
		t.Fatal(err)
	}
	exec.fail = nil
	f.ev.reset()
	if res, err = f.s.Pass(ctx, exec); err != nil || res.Anonymised != 1 || res.Secrets != 1 || res.Skipped != 0 {
		t.Fatalf("second pass %+v, %v", res, err)
	}
	if reqs, err := f.s.AccountRequests("k3"); err != nil || len(reqs) != 1 {
		t.Fatalf("a closed request is kept for its own term: %v, %v", reqs, err)
	}
}

// TestPass_Held: a pass over mass_guard accounts runs nothing until an
// administrator confirms exactly its list (TESTING 147).
func TestPass_Held(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"mass_guard": 2}}); err != nil {
		t.Fatal(err)
	}
	exec := &fakeExec{}
	lost := []Lost{
		{Key: "k1", Account: "a1", Cause: CauseMarked, Since: f.now},
		{Key: "k2", Account: "a2", Cause: CauseMarked, Since: f.now},
		{Key: "k3", Account: "a3", Cause: CauseMarked, Since: f.now},
	}
	mustTrack(t, f, true, lost...)
	f.now = f.now.AddDate(0, 0, 31)
	res, err := f.s.Pass(ctx, exec)
	if err != nil || res.Held != 3 || res.Deleted() || len(exec.anonymise) != 0 {
		t.Fatalf("held pass %+v, %v, %+v", res, err, exec)
	}
	if h := f.ev.data(events.DeletionHeld); len(h) != 1 || h[0]["count"] != 3 {
		t.Fatalf("deletion_held %v", h)
	}
	v := mustPlanned(t, f)
	if v.Held == nil || v.Held.Count != 3 || len(v.Held.Items) != 3 || v.MassGuard != 2 || v.PostponeMax != 30 {
		t.Fatalf("view %+v", v)
	}
	token := v.Held.Token
	// The same list again: no second event, the same token.
	if _, err := f.s.Pass(ctx, exec); err != nil {
		t.Fatal(err)
	}
	if h := f.ev.data(events.DeletionHeld); len(h) != 1 || mustPlanned(t, f).Held.Token != token {
		t.Fatalf("second held pass: %v", h)
	}
	if _, err := f.s.ConfirmHeld(ctx, "wrong", exec); !errors.Is(err, ErrHeldChanged) {
		t.Fatalf("wrong token: %v", err)
	}
	// One account got its access back and one step was postponed
	// meanwhile: the list shown and the list confirmed keep what of it is
	// still due.
	mustTrack(t, f, true, lost...)
	if _, err := f.s.Postpone("k2", 5, "Dispute", "a.admin"); err != nil {
		t.Fatal(err)
	}
	if v := mustPlanned(t, f); v.Held == nil || v.Held.Count != 2 || v.Held.Token != token || v.Held.Items[0].ID != "k1" {
		t.Fatalf("held after a postponement: %+v", v.Held)
	}
	mustTrack(t, f, true, lost[0], lost[1])
	res, err = f.s.ConfirmHeld(ctx, token, exec)
	if err != nil || res.Anonymised != 1 || !slices.Equal(exec.anonymise, []string{"k1"}) {
		t.Fatalf("confirmed %+v, %v, %+v", res, err, exec)
	}
	if _, err := f.s.ConfirmHeld(ctx, token, exec); !errors.Is(err, ErrHeldChanged) {
		t.Fatalf("second confirmation: %v", err)
	}
	if v := mustPlanned(t, f); v.Held != nil {
		t.Fatalf("held after the confirmation: %+v", v.Held)
	}
}

// TestPass_AccessBack: nothing of an account that got its access back
// while the pass runs is deleted, by a pass and by a confirmed list.
func TestPass_AccessBack(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	exec := &fakeExec{back: map[string]bool{"k1": true}}
	mustTrack(t, f, true,
		Lost{Key: "k1", Account: "a1", Cause: CauseMarked, Since: f.now},
		Lost{Key: "k2", Account: "a2", Cause: CauseAccess, Since: f.now, Secrets: true},
		Lost{Key: "k3", Account: "a3", Cause: CauseAccess, Since: f.now, Secrets: true})
	exec.back["k3"] = true
	f.now = f.now.AddDate(0, 0, 31)
	res, err := f.s.Pass(ctx, exec)
	if err != nil || res.Skipped != 2 || res.Secrets != 1 || res.Anonymised != 0 {
		t.Fatalf("pass %+v, %v", res, err)
	}
	if !slices.Equal(exec.secrets, []string{"k2"}) || len(exec.anonymise) != 0 {
		t.Fatalf("deleted %+v", exec)
	}
	if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"mass_guard": 1}}); err != nil {
		t.Fatal(err)
	}
	if res, err := f.s.Pass(ctx, exec); err != nil || res.Held != 2 {
		t.Fatalf("held pass %+v, %v", res, err)
	}
	if res, err = f.s.ConfirmHeld(ctx, mustPlanned(t, f).Held.Token, exec); err != nil || res.Skipped != 2 || res.Deleted() {
		t.Fatalf("confirmed %+v, %v", res, err)
	}
}

// TestPass_Retention: the entries of the log and the closed requests of
// a year are deleted on 1 January of the year after next; the deletion is
// reported by kind and rule (TESTING 236).
func TestPass_Retention(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	exec := &fakeExec{}
	f.now = at(2026, 6, 1, 10)
	if err := f.log.Record("k1", LogEntry{Action: ActView, Purpose: PurposeRecords, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	r, err := f.s.CreateRequest(NewRequest{Key: "k1", Account: "dan", Type: ReqObject, Source: SourcePage, Comment: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CloseRequest(r.ID, Decision{Outcome: OutcomeDone, Answer: "Done.", By: "alice"}); err != nil {
		t.Fatal(err)
	}
	f.now = at(2027, 3, 1, 10)
	if err := f.log.Record("k1", LogEntry{Action: ActView, Purpose: PurposeRecords, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	f.now = time.Date(2027, 12, 31, 23, 0, 0, 0, time.UTC)
	if res, err := f.s.Pass(ctx, exec); err != nil || res.Log != 0 || res.Requests != 0 {
		t.Fatalf("31 December 2027: %+v, %v", res, err)
	}
	f.now = at(2028, 1, 1, 3)
	res, err := f.s.Pass(ctx, exec)
	if err != nil || res.Log != 1 || res.Requests != 1 || !res.Deleted() {
		t.Fatalf("1 January 2028: %+v, %v", res, err)
	}
	if es, err := f.log.Entries("k1"); err != nil || len(es) != 1 || es[0].Time.Year() != 2027 {
		t.Fatalf("entries left %+v, %v", es, err)
	}
	if _, err := f.s.Request(r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("closed request of 2026: %v", err)
	}
	got := map[string]any{}
	for _, d := range f.ev.data(events.DataDeleted) {
		got[d["kind"].(string)] = d["rule"]
	}
	if got[DeletedLog] != RuleRetention || got[DeletedRequests] != RuleRetention {
		t.Fatalf("data_deleted %v", got)
	}
}

// TestNotifyPlanned: deletion_planned goes once, within 24 hours of a pass
// with steps, without names.
func TestNotifyPlanned(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	if err := f.s.NotifyPlanned(); err != nil || len(f.ev.data(events.DeletionPlanned)) != 0 {
		t.Fatalf("nothing planned: %v", err)
	}
	mustTrack(t, f, true, Lost{Key: "k1", Account: "dan", Cause: CauseMarked, Since: at(2026, 11, 14, 12)})
	f.now = at(2026, 12, 14, 2)
	if err := f.s.NotifyPlanned(); err != nil {
		t.Fatal(err)
	}
	f.now = at(2026, 12, 14, 9)
	if err := f.s.NotifyPlanned(); err != nil {
		t.Fatal(err)
	}
	if err := f.s.NotifyPlanned(); err != nil {
		t.Fatal(err)
	}
	d := f.ev.data(events.DeletionPlanned)
	if len(d) != 1 || d[0]["count"] != 1 || d[0]["at"] != at(2026, 12, 15, 3).Format(time.RFC3339) {
		t.Fatalf("deletion_planned %v", d)
	}
	for k := range d[0] {
		if k != "count" && k != "at" {
			t.Fatalf("deletion_planned carries %s", k)
		}
	}
}

// TestTrack_Since: a later start restarts the count, an earlier one does
// not shorten it.
func TestTrack_Since(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	first := at(2026, 12, 1, 10)
	mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseAccess, Since: first})
	mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseAccess, Since: first.AddDate(0, 0, -20)})
	if p := planOf(t, f, "k1"); !p.Since.Equal(first) {
		t.Fatalf("an earlier start shortened the count: %+v", p)
	}
	mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseAccess})
	if p := planOf(t, f, "k1"); !p.Since.Equal(first) {
		t.Fatalf("an unknown start changed the count: %+v", p)
	}
	later := at(2026, 12, 10, 10)
	mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseAccess, Since: later})
	if p := planOf(t, f, "k1"); !p.Since.Equal(later) {
		t.Fatalf("a new loss of access: %+v", p)
	}
}

// TestTrack_SinceFloor: a loss found after a complete check started no
// earlier than that check, however far back its end of term was set; the
// first check ever takes the dates as they are.
func TestTrack_SinceFloor(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	old := f.now.AddDate(-4, 0, 0)
	mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseAccess, Since: old})
	if p := planOf(t, f, "k1"); !p.Since.Equal(old) {
		t.Fatalf("the first check moved a known start: %+v", p)
	}
	checked := f.now
	f.now = f.now.Add(time.Hour)
	mustTrack(t, f, false, Lost{Key: "k1", Cause: CauseAccess, Since: old},
		Lost{Key: "k2", Cause: CauseAccess, Since: old})
	if p := planOf(t, f, "k2"); !p.Since.Equal(checked) {
		t.Fatalf("a start before the previous check shortened the grace: %+v", p)
	}
	mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseMarked, Since: old},
		Lost{Key: "k2", Cause: CauseAccess, Since: old})
	if p := planOf(t, f, "k1"); !p.Since.Equal(checked) || p.Cause != CauseMarked {
		t.Fatalf("a new cause before the previous check: %+v", p)
	}
	if p := planOf(t, f, "k2"); !p.Since.Equal(checked) {
		t.Fatalf("a running count moved: %+v", p)
	}
	f.now = f.now.Add(time.Hour)
	mine := f.now.Add(-30 * time.Minute)
	mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseMarked, Since: old},
		Lost{Key: "k2", Cause: CauseAccess, Since: old},
		Lost{Key: "k3", Cause: CauseAccess, Since: mine})
	if p := planOf(t, f, "k3"); !p.Since.Equal(mine) {
		t.Fatalf("a start after the previous check moved: %+v", p)
	}
	v := mustPlanned(t, f)
	for _, p := range v.Items {
		if strings.HasPrefix(p.ID, "~") {
			t.Fatalf("a service record listed: %+v", p)
		}
	}
	all, err := f.s.plan()
	if err != nil || len(all) != 3 {
		t.Fatalf("plan = %d items, %v", len(all), err)
	}
	// A time of the check that does not read stops the count: nothing is
	// started from a floor it cannot know.
	if err := f.st.Put(store.BucketPlannedDeletion, keyTracked, []byte("{")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Track([]Lost{{Key: "k4", Cause: CauseAccess, Since: old}}, true); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("a damaged time of the check: %v", err)
	}
}

// TestPlanned_Waits: an account nobody knows to be gone (SPEC §50.2, rule 9,
// TESTING 684). No count starts; one that runs goes on, its step waits and
// counts for no notice and no held pass; it is run once it is known that the
// account is gone, and the count ends once it is back.
func TestPlanned_Waits(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	start := f.now
	lost := func(key string, waits bool) Lost {
		return Lost{Key: key, Account: key + ".login", Cause: CauseAccess, Secrets: true, Waits: waits}
	}
	if started, _ := mustTrack(t, f, true, lost("k1", false), lost("k2", false), lost("k3", true)); started != 2 {
		t.Errorf("counts started: %d", started)
	}
	f.now = start.AddDate(0, 0, 29)
	if started, ended := mustTrack(t, f, true, Lost{Key: "k1", Cause: CauseAccess, Waits: true}, lost("k2", false), lost("k3", true)); started != 0 || ended != 0 {
		t.Errorf("counts: %d started, %d ended", started, ended)
	}
	waits := func() map[string]bool {
		t.Helper()
		v, err := f.s.Planned()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, p := range v.Items {
			out[p.Account] = p.Waits
			if !p.Since.Equal(start) {
				t.Errorf("%s since %v, want %v", p.Account, p.Since, start)
			}
		}
		return out
	}
	if got := waits(); !maps.Equal(got, map[string]bool{"k1.login": true, "k2.login": false}) {
		t.Errorf("planned: %v", got)
	}

	// The term of both has passed: only the step of k2 is run. With a guard of
	// one account nothing is held, since k1 does not count.
	f.now = start.AddDate(0, 0, 31)
	f.ev.reset()
	if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"mass_guard": 1}}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.NotifyPlanned(); err != nil {
		t.Fatal(err)
	}
	if ev := f.ev.data(events.DeletionPlanned); len(ev) != 1 || ev[0]["count"] != 1 {
		t.Errorf("notice: %v", ev)
	}
	ex := &fakeExec{}
	if res, err := f.s.Pass(t.Context(), ex); err != nil || res.Held != 0 || res.Secrets != 1 || !slices.Equal(ex.secrets, []string{"k2"}) {
		t.Errorf("pass: %+v, %v, %q", res, err, ex.secrets)
	}
	if got := waits(); !got["k1.login"] {
		t.Errorf("planned after the pass: %v", got)
	}

	// It is gone after all.
	mustTrack(t, f, true, lost("k1", false), Lost{Key: "k2", Cause: CauseAccess})
	if res, err := f.s.Pass(t.Context(), ex); err != nil || res.Secrets != 1 || !slices.Equal(ex.secrets, []string{"k2", "k1"}) {
		t.Errorf("pass once it is known: %+v, %v, %q", res, err, ex.secrets)
	}
	// Or it is back.
	mustTrack(t, f, true, Lost{Key: "k2", Cause: CauseAccess, Waits: true})
	if _, ended := mustTrack(t, f, true); ended != 1 {
		t.Errorf("counts ended: %d", ended)
	}
}
