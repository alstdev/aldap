package privacy

import (
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// TestStage38f_Near: the open requests and breaches count from the moment of
// their reminder until they are closed, also when the term is over, and a
// change is seen at once.
func TestStage38f_Near(t *testing.T) {
	f := newFixture(t, ModeVault)
	day := func(d, h int) time.Time { return time.Date(2026, 12, d, h, 0, 0, 0, time.UTC) }
	expect := func(step string, wantRequests, wantBreaches NearTerms) {
		t.Helper()
		requests, breaches, err := f.s.Near()
		if err != nil {
			t.Fatal(err)
		}
		if requests != wantRequests || breaches != wantBreaches {
			t.Errorf("%s: requests %+v, breaches %+v; want %+v, %+v", step, requests, breaches, wantRequests, wantBreaches)
		}
	}
	// Monday 7 December 2026: a copy is considered by Monday 21 December,
	// reminded of on Thursday 17 December; the other types by 17 December,
	// reminded of on 15 December.
	f.now = day(7, 10)
	expect("empty", NearTerms{}, NearTerms{})
	dan, err := f.s.CreateRequest(NewRequest{Key: "k1", Account: "dan", Type: ReqCopy, Source: SourcePage})
	if err != nil {
		t.Fatal(err)
	}
	eve, err := f.s.CreateRequest(NewRequest{Key: "k2", Account: "eve", Type: ReqErase, Source: SourcePage, Comment: "x"})
	if err != nil {
		t.Fatal(err)
	}
	f.now = day(14, 23)
	expect("before the reminders", NearTerms{}, NearTerms{})
	f.now = day(15, 0)
	expect("the first reminder", NearTerms{Count: 1, Since: day(15, 0), Next: day(17, 0)}, NearTerms{})
	f.now = day(18, 0)
	expect("both, one over", NearTerms{Count: 2, Since: day(15, 0), Next: day(17, 0)}, NearTerms{})
	if _, err := f.s.CloseRequest(eve.ID, Decision{Outcome: OutcomeRefused, Answer: "x", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	expect("one answered", NearTerms{Count: 1, Since: day(17, 0), Next: day(21, 0)}, NearTerms{})

	found := day(18, 0)
	b, err := f.s.CreateBreach(sampleFacts(found), "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.now = day(19, 23)
	expect("the countdown runs", NearTerms{Count: 1, Since: day(17, 0), Next: day(21, 0)}, NearTerms{})
	f.now = day(22, 0)
	expect("the countdown is over", NearTerms{Count: 1, Since: day(17, 0), Next: day(21, 0)}, NearTerms{Count: 1, Since: day(20, 0), Next: day(21, 0)})
	if _, err := f.s.CloseBreach(b.ID, "done", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CloseRequest(dan.ID, Decision{Outcome: OutcomeRefused, Answer: "x", By: "admin"}); err != nil {
		t.Fatal(err)
	}
	expect("all closed", NearTerms{}, NearTerms{})
}

// TestStage38f_NotedEntries: the check of the log counts the entries that
// match only by a note, and says since when: those that went with an
// account without traces and those that moved to another account key.
func TestStage38f_NotedEntries(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.now = at
	if _, err := f.log.Collect([]string{"k1", "k2"}, CollectCopy); err != nil {
		t.Fatal(err)
	}
	if err := f.log.Record("k2", LogEntry{Action: ActView, By: "admin", Purpose: PurposeAccount}); err != nil {
		t.Fatal(err)
	}
	noted := func(step string, records int, last time.Time) {
		t.Helper()
		st, err := f.log.Check(nil)
		if err != nil || st.Bad != nil {
			t.Fatalf("%s: %+v, %v", step, st.Bad, err)
		}
		if st.Noted.Records != records || !st.Noted.At.Equal(last) {
			t.Errorf("%s: noted %+v, want %d at %s", step, st.Noted, records, last)
		}
	}
	noted("untouched", 0, time.Time{})
	f.now = at.AddDate(0, 0, 1)
	if n, err := f.log.ForgetCollected([]string{"k1"}); err != nil || n != 1 {
		t.Fatalf("%d, %v", n, err)
	}
	noted("an account without traces", 1, f.now)
	f.now = at.AddDate(0, 0, 2)
	var moves []store.Move
	if err := f.st.ForEachPrefix(store.BucketPrivacyLog, logPrefix("k2"), func(k string, _ []byte) error {
		moves = append(moves, store.Move{Bucket: store.BucketPrivacyLog, From: k, To: "m2" + strings.TrimPrefix(k, "k2")})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.MoveKeysThen(moves, nil, func(tx *store.Tx, _ []store.Move) error {
		return f.log.Moved(tx, map[string]string{"k2": "m2"})
	}); err != nil {
		t.Fatal(err)
	}
	noted("a move of the keys", 3, f.now)
	head, err := f.log.Head()
	if err != nil {
		t.Fatal(err)
	}
	// A seal later than the note, without it, makes the note later.
	st, err := f.log.Check([]chain.Point{{At: at.AddDate(0, 0, 3), Head: head}})
	if err != nil || st.Bad != nil || !st.Noted.At.Equal(f.now) {
		t.Errorf("a seal that has the note: %+v, %+v, %v", st.Noted, st.Bad, err)
	}
}
