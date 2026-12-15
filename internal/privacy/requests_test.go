package privacy

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
)

func day(s string) time.Time {
	d, err := time.ParseInLocation(DateLayout, s, time.UTC)
	if err != nil {
		panic(err)
	}
	return d.Add(15 * time.Hour)
}

// TestTerms_Law checks the terms of the law (TESTING 164): a copy is
// considered in 10 working days, other types in 10 days; the term of
// fulfillment is the earlier of 30 days and the same day of the next month.
func TestTerms_Law(t *testing.T) {
	cases := []struct {
		name, typ, sent, consider, due string
	}{
		{"copy on a Friday skips the weekends", ReqCopy, "2026-12-04", "2026-12-18", "2027-01-03"},
		{"copy on a Tuesday", ReqCopy, "2026-12-01", "2026-12-15", "2026-12-31"},
		{"copy on a Saturday", ReqCopy, "2026-12-05", "2026-12-18", "2027-01-04"},
		{"rectify counts calendar days", ReqRectify, "2026-12-12", "2026-12-22", "2027-01-11"},
		{"object passes the same terms", ReqObject, "2026-12-08", "2026-12-18", "2027-01-07"},
		{"5 March: 30 days is earlier", ReqErase, "2026-03-05", "2026-03-15", "2026-04-04"},
		{"31 January: the last day of February", ReqErase, "2026-01-31", "2026-02-10", "2026-02-28"},
		{"31 January of a leap year", ReqErase, "2028-01-31", "2028-02-10", "2028-02-29"},
		{"1 February: the same day of March", ReqRectify, "2027-02-01", "2027-02-11", "2027-03-01"},
		{"December to January", ReqRectify, "2026-12-31", "2027-01-10", "2027-01-30"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			consider, due := Terms(c.typ, day(c.sent))
			if got := consider.Format(DateLayout); got != c.consider {
				t.Errorf("consider = %s, want %s", got, c.consider)
			}
			if got := due.Format(DateLayout); got != c.due {
				t.Errorf("due = %s, want %s", got, c.due)
			}
		})
	}
}

func TestCreateRequest_Rules(t *testing.T) {
	long := strings.Repeat("я", MaxComment+1)
	cases := []struct {
		name string
		n    NewRequest
		want error
	}{
		{"copy without a comment", NewRequest{Type: ReqCopy, Source: SourcePage}, nil},
		{"rectify without a comment", NewRequest{Type: ReqRectify, Source: SourcePage}, ErrInvalid},
		{"erase without a comment", NewRequest{Type: ReqErase, Source: SourcePage, Comment: "  "}, ErrInvalid},
		{"object without a comment", NewRequest{Type: ReqObject, Source: SourcePage}, ErrInvalid},
		{"comment of 1000 characters", NewRequest{Type: ReqObject, Source: SourcePage, Comment: long[:len(long)-2]}, nil},
		{"comment of 1001 characters", NewRequest{Type: ReqObject, Source: SourcePage, Comment: long}, ErrInvalid},
		{"unknown type", NewRequest{Type: "restrict", Source: SourcePage, Comment: "x"}, ErrInvalid},
		{"unknown source", NewRequest{Type: ReqCopy, Source: "mail"}, ErrInvalid},
		{"letter without a note", NewRequest{Type: ReqCopy, Source: SourceLetter}, ErrInvalid},
		{"letter received tomorrow", NewRequest{Type: ReqCopy, Source: SourceLetter, Note: "post", Received: "2026-12-15"}, ErrInvalid},
		{"letter received on a bad date", NewRequest{Type: ReqCopy, Source: SourceLetter, Note: "post", Received: "15.12.2026"}, ErrInvalid},
		{"letter received today", NewRequest{Type: ReqCopy, Source: SourceLetter, Note: "post", Received: "2026-12-14"}, nil},
		{"letter to correct data without a comment", NewRequest{Type: ReqRectify, Source: SourceLetter, Note: "post"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, ModeVault)
			c.n.Key, c.n.Account = "k1", "dan"
			_, err := f.s.CreateRequest(c.n)
			if !errors.Is(err, c.want) || (c.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// TestCreateRequest_LetterTime: a written request is sent at noon of the
// day of receipt, never later than its registration.
func TestCreateRequest_LetterTime(t *testing.T) {
	cases := []struct {
		now      time.Time
		received string
		want     time.Time
	}{
		{time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), "2026-12-14", time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)},
		{time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC), "2026-12-14", time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)},
		{time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), "2026-12-10", time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		f := newFixture(t, ModeVault)
		f.now = c.now
		r, err := f.s.CreateRequest(NewRequest{Key: "k1", Account: "dan", Type: ReqCopy, Source: SourceLetter, Note: "post", Received: c.received})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Created.Equal(c.want) {
			t.Errorf("%s at %s: created %s, want %s", c.received, c.now, r.Created, c.want)
		}
	}
}

func TestCreateRequest_OneOpenPerType(t *testing.T) {
	f := newFixture(t, ModeVault)
	n := NewRequest{Key: "k1", Account: "dan", Type: ReqRectify, Source: SourcePage, Comment: "<b>job title</b>", Lang: "uk"}
	r, err := f.s.CreateRequest(n)
	if err != nil {
		t.Fatal(err)
	}
	if r.Consider != "2026-12-24" || r.Due != "2027-01-13" || r.Lang != "uk" || r.Comment != "<b>job title</b>" {
		t.Fatalf("request = %+v", r)
	}
	if _, err := f.s.CreateRequest(n); !errors.Is(err, ErrRequestOpen) {
		t.Fatalf("second open request: %v", err)
	}
	letter := NewRequest{Key: "k1", Account: "dan", Type: ReqRectify, Source: SourceLetter, Note: "post", Comment: "x"}
	if _, err := f.s.CreateRequest(letter); !errors.Is(err, ErrRequestOpen) {
		t.Fatalf("written request of the same type: %v", err)
	}
	other := n
	other.Key = "k2"
	if _, err := f.s.CreateRequest(other); err != nil {
		t.Fatalf("another person: %v", err)
	}
	if _, err := f.s.CloseRequest(r.ID, Decision{Outcome: OutcomeDone, Answer: "Corrected.", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CreateRequest(n); err != nil {
		t.Fatalf("after closing: %v", err)
	}
	// The event names the type and the source only (TESTING 140).
	for _, e := range f.ev.ev {
		if e.Event != events.DataRequestCreated {
			continue
		}
		if e.Account != "" || len(e.Data) != 2 || e.Data["type"] != ReqRectify || e.Data["source"] != SourcePage {
			t.Fatalf("event = %+v", e)
		}
	}
}

func TestCloseRequest_Rules(t *testing.T) {
	cases := []struct {
		name   string
		n      NewRequest
		d      Decision
		want   error
		answer string
	}{
		{"page request without an answer", NewRequest{Type: ReqErase, Source: SourcePage, Comment: "x"}, Decision{Outcome: OutcomeRefused}, ErrInvalid, ""},
		{"page request refused with an answer", NewRequest{Type: ReqErase, Source: SourcePage, Comment: "x"}, Decision{Outcome: OutcomeRefused, Answer: " Needed. "}, nil, "Needed."},
		{"written request without an answer", NewRequest{Type: ReqErase, Source: SourceLetter, Note: "post", Comment: "x"}, Decision{Outcome: OutcomeDone}, nil, ""},
		{"copy is not closed as done", NewRequest{Type: ReqCopy, Source: SourcePage}, Decision{Outcome: OutcomeDone, Answer: "x"}, ErrInvalid, ""},
		{"copy refused keeps no answer", NewRequest{Type: ReqCopy, Source: SourcePage}, Decision{Outcome: OutcomeRefused, Answer: "x"}, nil, ""},
		{"unknown outcome", NewRequest{Type: ReqObject, Source: SourcePage, Comment: "x"}, Decision{Outcome: "maybe", Answer: "x"}, ErrInvalid, ""},
		{"answer too long", NewRequest{Type: ReqObject, Source: SourcePage, Comment: "x"}, Decision{Outcome: OutcomeDone, Answer: strings.Repeat("a", MaxAnswer+1)}, ErrInvalid, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, ModeVault)
			c.n.Key, c.n.Account = "k1", "dan"
			r, err := f.s.CreateRequest(c.n)
			if err != nil {
				t.Fatal(err)
			}
			c.d.By = "admin"
			got, err := f.s.CloseRequest(r.ID, c.d)
			if !errors.Is(err, c.want) || (c.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if err != nil {
				return
			}
			if got.Open() || got.Answer != c.answer || got.ClosedBy != "admin" {
				t.Fatalf("closed = %+v", got)
			}
			if _, err := f.s.CloseRequest(r.ID, c.d); !errors.Is(err, ErrRequestClosed) {
				t.Fatalf("second close: %v", err)
			}
			last := f.ev.ev[len(f.ev.ev)-1]
			if last.Event != events.DataRequestClosed || len(last.Data) != 3 || last.Data["by"] != "admin" {
				t.Fatalf("event = %+v", last)
			}
		})
	}
}

func TestRequests_AccountScope(t *testing.T) {
	f := newFixture(t, ModeVault)
	mine, err := f.s.CreateRequest(NewRequest{Key: "k1", Account: "dan", Type: ReqObject, Source: SourcePage, Comment: "x"})
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := f.s.CreateRequest(NewRequest{Key: "k2", Account: "eve", Type: ReqObject, Source: SourcePage, Comment: "y"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AccountRequest("k1", theirs.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a request of another account: %v", err)
	}
	if _, err := f.s.AccountRequest("", mine.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no account: %v", err)
	}
	if err := f.s.MarkSeen("k1", theirs.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mark another account's answer: %v", err)
	}
	list, err := f.s.AccountRequests("k1")
	if err != nil || len(list) != 1 || list[0].ID != mine.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}
	// The banner stays until the answer is opened (TESTING 165).
	if a, _ := f.s.Answered("k1"); a {
		t.Fatal("answered before closing")
	}
	if _, err := f.s.CloseRequest(mine.ID, Decision{Outcome: OutcomeDone, Answer: "Done.", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	if a, _ := f.s.Answered("k1"); !a {
		t.Fatal("no answer to show")
	}
	if a, _ := f.s.Answered("k2"); a {
		t.Fatal("the answer of k1 shows to k2")
	}
	if err := f.s.MarkSeen("k1", mine.ID); err != nil {
		t.Fatal(err)
	}
	if a, _ := f.s.Answered("k1"); a {
		t.Fatal("answered after opening")
	}
}

func TestRemindRequests_Once(t *testing.T) {
	f := newFixture(t, ModeVault)
	// Monday 7 December 2026: consider by Monday 21 December, fulfill by
	// 6 January 2027.
	f.now = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	r, err := f.s.CreateRequest(NewRequest{Key: "k1", Account: "dan", Type: ReqCopy, Source: SourcePage})
	if err != nil {
		t.Fatal(err)
	}
	if r.Consider != "2026-12-21" || r.Due != "2027-01-06" {
		t.Fatalf("terms = %s, %s", r.Consider, r.Due)
	}
	reminders := func() []string {
		var out []string
		for _, e := range f.ev.ev {
			if e.Event == events.DataRequestReminder {
				out = append(out, e.Data["term"].(string)+" "+e.Data["date"].(string))
				if e.Account != "" || len(e.Data) != 3 {
					t.Fatalf("event = %+v", e)
				}
			}
		}
		return out
	}
	for _, c := range []struct {
		now  time.Time
		want []string
	}{
		{time.Date(2026, 12, 16, 23, 0, 0, 0, time.UTC), nil},
		{time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC), []string{"consider 2026-12-21"}},
		{time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), []string{"consider 2026-12-21"}},
		{time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC), []string{"consider 2026-12-21", "fulfill 2027-01-06"}},
		{time.Date(2027, 1, 9, 9, 0, 0, 0, time.UTC), []string{"consider 2026-12-21", "fulfill 2027-01-06"}},
	} {
		f.now = c.now
		if err := f.s.RemindRequests(); err != nil {
			t.Fatal(err)
		}
		if got := reminders(); !slices.Equal(got, c.want) {
			t.Fatalf("%s: reminders = %v, want %v", c.now, got, c.want)
		}
	}
	// A closed request is not reminded of.
	f.now = time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)
	r2, err := f.s.CreateRequest(NewRequest{Key: "k2", Account: "eve", Type: ReqObject, Source: SourceLetter, Note: "post", Comment: "x", Received: "2026-12-01"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CloseRequest(r2.ID, Decision{Outcome: OutcomeRefused, By: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RemindRequests(); err != nil {
		t.Fatal(err)
	}
	if got := reminders(); len(got) != 2 {
		t.Fatalf("reminders = %v", got)
	}
}

func TestRequestAt(t *testing.T) {
	f := newFixture(t, ModeVault)
	r, err := f.s.CreateRequest(NewRequest{Key: "k1", Account: "dan", Type: ReqRectify, Source: SourcePage, Comment: "x"})
	if err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(48 * time.Hour)
	if _, err := f.s.CloseRequest(r.ID, Decision{Outcome: OutcomeDone, Answer: "ok", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at   time.Time
		typ  string
		want bool
	}{
		{r.Created.Add(-time.Minute), ReqRectify, false},
		{r.Created.Add(time.Hour), ReqRectify, true},
		{r.Created.Add(time.Hour), ReqErase, false},
		{f.now, ReqRectify, true},
		{f.now.Add(time.Minute), ReqRectify, false},
	} {
		got, err := f.s.RequestAt("k1", c.typ, c.at)
		if err != nil || (got != nil) != c.want {
			t.Fatalf("at %s %s: %+v, %v", c.at, c.typ, got, err)
		}
	}
}

func TestLog_EntriesAndChanges(t *testing.T) {
	f := newFixture(t, ModeVault)
	now := f.now
	l := NewLog(f.st, func() time.Time { return now })
	if has, err := l.Has("k1"); err != nil || has {
		t.Fatalf("has = %v, %v", has, err)
	}
	add := func(key string, e LogEntry) {
		t.Helper()
		if err := l.Record(key, e); err != nil {
			t.Fatal(err)
		}
	}
	add("k1", LogEntry{Time: now.Add(-10 * 24 * time.Hour), Action: ActChange, What: []string{"title"}, By: "admin", Role: "admin", Purpose: PurposeAccount})
	add("k1", LogEntry{Action: ActView, By: "admin", Role: "admin", Purpose: PurposeAccount})
	add("k1", LogEntry{Time: now.Add(-time.Hour), Action: ActRestrict, By: "admin", Role: "admin", Purpose: PurposeAccount})
	add("k1", LogEntry{Time: now.Add(-2 * time.Hour), Action: ActDelete, What: []string{"totp"}, Purpose: PurposeAccount})
	add("k10", LogEntry{Action: ActChange, Purpose: PurposeAccount})
	if err := l.Record("", LogEntry{Action: ActView, Purpose: PurposeAccount}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no key: %v", err)
	}
	if err := l.Record("k1", LogEntry{Action: ActView}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no purpose: %v", err)
	}
	all, err := l.Entries("k1")
	if err != nil || len(all) != 4 {
		t.Fatalf("entries = %+v, %v", all, err)
	}
	if all[0].Action != ActView || all[3].Action != ActChange {
		t.Fatalf("order = %+v", all)
	}
	ch, err := l.Changes("k1", now.Add(-7*24*time.Hour))
	if err != nil || len(ch) != 2 || ch[0].Action != ActRestrict || ch[1].Action != ActDelete {
		t.Fatalf("changes = %+v, %v", ch, err)
	}
	if has, err := l.Has("k1"); err != nil || !has {
		t.Fatalf("has = %v, %v", has, err)
	}
	if e, _ := l.Entries("k"); len(e) != 0 {
		t.Fatalf("a prefix of a key sees %+v", e)
	}
	var nilLog *Log
	if err := nilLog.Record("k1", LogEntry{Action: ActView, Purpose: PurposeAccount}); err != nil {
		t.Fatal(err)
	}
}

func TestLog_Collect(t *testing.T) {
	f := newFixture(t, ModeVault)
	l := NewLog(f.st, func() time.Time { return f.now })
	if err := l.Record("k1", LogEntry{Action: ActView, By: "admin", Role: "admin", Purpose: PurposeAccount}); err != nil {
		t.Fatal(err)
	}
	n, err := l.Collect([]string{"k1", "k2", "k3", "", "k2"}, CollectCopy)
	if err != nil || n != 2 {
		t.Fatalf("collected %d, %v", n, err)
	}
	// A second pass and a new log over the same store add nothing.
	if n, err := l.Collect([]string{"k1", "k2", "k3"}, CollectCopy); err != nil || n != 0 {
		t.Fatalf("second pass: %d, %v", n, err)
	}
	if n, err := NewLog(f.st, nil).Collect([]string{"k2", "k4"}, CollectCopy); err != nil || n != 1 {
		t.Fatalf("new log: %d, %v", n, err)
	}
	e, err := l.Entries("k2")
	if err != nil || len(e) != 1 || e[0].Action != ActCollect || e[0].Purpose != PurposeRecords || e[0].By != "" || e[0].What[0] != CollectCopy {
		t.Fatalf("entries = %+v, %v", e, err)
	}
	if e, _ := l.Entries("k1"); len(e) != 1 || e[0].Action != ActView {
		t.Fatalf("k1 = %+v", e)
	}
}

// TestLog_ViewWindow: views of one card by the same employee within
// ViewWindow are one entry; another employee or a later view adds one.
func TestLog_ViewWindow(t *testing.T) {
	f := newFixture(t, ModeVault)
	now := f.now
	l := NewLog(f.st, func() time.Time { return now })
	view := func(by string) {
		t.Helper()
		if err := l.Record("k1", LogEntry{Action: ActView, By: by, Role: "admin", Purpose: PurposeAccount}); err != nil {
			t.Fatal(err)
		}
	}
	view("admin")
	now = now.Add(ViewWindow - time.Second)
	view("admin")
	now = now.Add(time.Second)
	view("other")
	now = now.Add(time.Second)
	if err := l.Record("k1", LogEntry{Action: ActChange, By: "admin", Role: "admin", Purpose: PurposeAccount}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	view("admin")
	all, err := l.Entries("k1")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(all))
	for _, e := range all {
		got = append(got, e.Action+"/"+e.By)
	}
	if want := []string{"view/admin", "change/admin", "view/other", "view/admin"}; !slices.Equal(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
}
