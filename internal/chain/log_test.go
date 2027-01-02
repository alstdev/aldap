package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/store"
)

// logTx keeps the records of several buckets.
type logTx map[string]memTx

func (m logTx) bucket(name string) memTx {
	if m[name] == nil {
		m[name] = memTx{}
	}
	return m[name]
}

func (m logTx) Get(bucket, key string) ([]byte, error) { return m.bucket(bucket).Get(bucket, key) }
func (m logTx) Put(bucket, key string, value []byte) error {
	return m.bucket(bucket).Put(bucket, key, value)
}
func (m logTx) Delete(bucket, key string) error { return m.bucket(bucket).Delete(bucket, key) }
func (m logTx) ForEach(bucket string, fn func(key string, value []byte) error) error {
	return m.bucket(bucket).ForEach(bucket, fn)
}

func (m logTx) ForEachFrom(bucket, from string, fn func(key string, value []byte) error) error {
	return m.ForEach(bucket, func(key string, value []byte) error {
		if key < from {
			return nil
		}
		return fn(key, value)
	})
}

func (m logTx) Count(bucket string) (int, error) { return len(m[bucket]), nil }

func (m logTx) Keys(bucket string) ([]string, error) {
	var out []string
	err := m.ForEach(bucket, func(key string, _ []byte) error {
		out = append(out, key)
		return nil
	})
	return out, err
}

func (m logTx) clone() logTx {
	out := logTx{}
	for b, recs := range m {
		for k, v := range recs {
			out.bucket(b)[k] = slices.Clone(v)
		}
	}
	return out
}

// logRec is a record of the test log: text never changes, who names the
// person of account.
type logRec struct {
	At      time.Time `json:"at"`
	Text    string    `json:"text"`
	Who     string    `json:"who,omitempty"`
	Account string    `json:"account,omitempty"`
	Mark
}

const (
	recsBucket  = "recs"
	chainBucket = "links"
)

var testLog = Log{
	Records: recsBucket, Chain: chainBucket, Removes: true,
	Forgets: func(as string) bool { return as == "" },
	Read: func(raw []byte) (Record, error) {
		var r logRec
		if err := json.Unmarshal(raw, &r); err != nil {
			return Record{}, store.ErrCorrupted
		}
		out := Record{Mark: r.Mark, At: r.At, Kind: "note of a test", Fields: r.Text, Account: r.Account}
		if r.Who != "" || r.Account != "" || len(r.NameHash) > 0 {
			out.Names = func(account string) any { return []string{r.Who, account} }
		}
		if r.Who != "" {
			out.Left = "named"
		}
		return out, nil
	},
	Marked: func(raw []byte, m Mark) ([]byte, error) {
		var r logRec
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, err
		}
		r.Mark = m
		return json.Marshal(r)
	},
}

func rawRec(t *testing.T, r logRec) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// writing runs fn with a writer of the chain of the test log.
func writing(t *testing.T, tx logTx, fn func(w *Writer) error) {
	t.Helper()
	w, err := testLog.Open(tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := fn(w); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func recKey(i int) string { return fmt.Sprintf("%03d", i) }

// testRecords is a log of one record a day from t0: with a person each but
// for every third one.
func testRecords(t *testing.T, n int) logTx {
	t.Helper()
	tx := logTx{}
	if _, err := testLog.Begin(tx, t0, 0); err != nil {
		t.Fatal(err)
	}
	writing(t, tx, func(w *Writer) error {
		for i := range n {
			r := logRec{At: t0.AddDate(0, 0, i), Text: "event " + recKey(i)}
			if i%3 != 2 {
				r.Who, r.Account = "person "+recKey(i%4), "key "+recKey(i%4)
			}
			if err := testLog.Put(tx, w, recKey(i), rawRec(t, r)); err != nil {
				return err
			}
		}
		return nil
	})
	return tx
}

func checked(t *testing.T, tx logTx, o CheckOptions) State {
	t.Helper()
	st, err := testLog.Check(tx, o)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func endPoint(t *testing.T, tx logTx, day time.Time) (Point, uint64) {
	t.Helper()
	first, head, ok, err := testLog.End(tx)
	if err != nil || !ok {
		t.Fatalf("the end: %v, %v", ok, err)
	}
	return Point{Day: day.Format(time.RFC3339), At: day, Head: head}, first
}

// edit changes the stored record key and keeps its mark.
func edit(t *testing.T, tx logTx, key string, fn func(r *logRec)) {
	t.Helper()
	var r logRec
	if err := json.Unmarshal(tx[recsBucket][key], &r); err != nil {
		t.Fatal(err)
	}
	fn(&r)
	tx[recsBucket][key] = rawRec(t, r)
}

// TestLog_Tampering is TESTING.md 482 for a log of the store: whatever is
// changed, taken out or added behind the program is found, with the record
// it was.
func TestLog_Tampering(t *testing.T) {
	t.Parallel()
	whole := testRecords(t, 8)
	seal, kept := endPoint(t, whole, t0.AddDate(0, 0, 8))
	// The sixth record has the link 7: the note of the start is the first.
	const key, number = "005", 7
	for _, tt := range []struct {
		name   string
		do     func(tx logTx)
		reason string
		number uint64
		who    string
	}{
		{"untouched", func(logTx) {}, "", 0, ""},
		{"text", func(tx logTx) { edit(t, tx, key, func(r *logRec) { r.Text = "another" }) }, Changed, number, ""},
		{"text beside a person", func(tx logTx) { edit(t, tx, "004", func(r *logRec) { r.Text += "!" }) }, Changed, 6, "key 000"},
		{"the name of the person", func(tx logTx) { edit(t, tx, "004", func(r *logRec) { r.Who = "somebody" }) }, Changed, 6, "key 000"},
		{"the account", func(tx logTx) { edit(t, tx, "004", func(r *logRec) { r.Account = "key 001" }) }, Changed, 6, "key 001"},
		{"the names taken out", func(tx logTx) {
			edit(t, tx, "004", func(r *logRec) { r.Who, r.Account, r.NameSalt = "", "", nil })
		}, Changed, 6, ""},
		{"a name put in", func(tx logTx) { edit(t, tx, key, func(r *logRec) { r.Who = "somebody" }) }, Changed, number, ""},
		{"a person of nobody", func(tx logTx) {
			edit(t, tx, "004", func(r *logRec) { r.Who, r.Account, r.NameSalt, r.NameHash = "", "", nil, nil })
		}, Changed, 6, ""},
		{"another person with a hash of the names", func(tx logTx) {
			edit(t, tx, "004", func(r *logRec) {
				var err error
				r.Who = "somebody"
				if r.NameHash, err = Body(r.NameSalt, []string{r.Who, r.Account}); err != nil {
					t.Fatal(err)
				}
			})
		}, Changed, 6, "key 000"},
		{"moved to another place with its link", func(tx logTx) {
			tx[recsBucket]["0001"] = tx[recsBucket][key]
			delete(tx[recsBucket], key)
			var l Link
			if ok, err := readLink(tx, chainBucket, number, &l); err != nil || !ok {
				t.Fatal(err)
			}
			l.Ref = "0001"
			raw, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			tx[chainBucket][linkKey(number)] = raw
		}, Changed, number, ""},
		{"the mark of another", func(tx logTx) { edit(t, tx, key, func(r *logRec) { r.N = 4 }) }, Changed, number, ""},
		{"deleted", func(tx logTx) { delete(tx[recsBucket], key) }, Missing, number, ""},
		{"does not open", func(tx logTx) { tx[recsBucket][key] = []byte("no JSON") }, Changed, number, ""},
		{"deleted with its link", func(tx logTx) {
			delete(tx[recsBucket], key)
			delete(tx[chainBucket], linkKey(number))
		}, Missing, number, ""},
		{"added", func(tx logTx) { tx[recsBucket]["0055"] = rawRec(t, logRec{At: t0, Text: "extra"}) }, Extra, 0, ""},
		{"added with a mark", func(tx logTx) {
			tx[recsBucket]["0055"] = rawRec(t, logRec{At: t0, Text: "extra", Mark: Mark{N: number}})
		}, Extra, number, ""},
		{"the last one with the end", func(tx logTx) {
			delete(tx[recsBucket], "007")
			delete(tx[chainBucket], linkKey(9))
			w := &Head{}
			var l Link
			if ok, err := readLink(tx, chainBucket, 8, &l); err != nil || !ok {
				t.Fatal(err)
			}
			w.N, w.Hash = 8, l.Hash()
			raw, _ := json.Marshal(w)
			tx[chainBucket][keyHead] = raw
		}, Short, 9, ""},
		{"all of it anew", func(tx logTx) {
			// Whoever has the store and its key may write the whole log again:
			// only the seal tells.
			recs := tx[recsBucket]
			tx[recsBucket], tx[chainBucket] = memTx{}, memTx{}
			for k, v := range recs {
				var r logRec
				if err := json.Unmarshal(v, &r); err != nil {
					t.Fatal(err)
				}
				r.Mark = Mark{}
				if k == key {
					r.Text = "another"
				}
				tx[recsBucket][k] = rawRec(t, r)
			}
			if _, err := testLog.Begin(tx, t0, 0); err != nil {
				t.Fatal(err)
			}
		}, Seal, 1, ""},
		{"a note that removes nothing of this log", func(tx logTx) {
			delete(tx[recsBucket], key)
			writing(t, tx, func(w *Writer) error { return w.numbers(t0, noteRemoved, "", []uint64{4}) })
		}, Missing, number, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tx := whole.clone()
			tt.do(tx)
			st := checked(t, tx, CheckOptions{Points: []Point{seal}, Kept: kept, Lawful: t0.AddDate(0, -1, 0)})
			if reason(st.Bad) != tt.reason {
				t.Fatalf("%+v, want %q", st.Bad, tt.reason)
			}
			if st.Bad != nil && (st.Bad.Number != tt.number || st.Account != tt.who) {
				t.Errorf("%+v of %q, want number %d of %q", st.Bad, st.Account, tt.number, tt.who)
			}
			if tt.reason == "" && (st.Records != 8 || st.Held != 0 || st.Lost != 0) {
				t.Errorf("%+v", st)
			}
		})
	}
}

// TestLog_Stopped: a check ends when the program stops and tells nothing
// of the log.
func TestLog_Stopped(t *testing.T) {
	t.Parallel()
	calls := 0
	st, err := testLog.Check(testRecords(t, 8), CheckOptions{Lawful: t0.AddDate(0, -1, 0), Stopped: func() bool { calls++; return calls > 3 }})
	if !errors.Is(err, ErrStopped) || st.Records != 0 || st.Bad != nil || calls != 4 {
		t.Errorf("%+v, %v after %d links", st, err, calls)
	}
}

// closedTx is a log whose record key the store cannot open.
type closedTx struct {
	logTx
	key string
}

func (c closedTx) Get(bucket, key string) ([]byte, error) {
	if bucket == recsBucket && key == c.key {
		return nil, store.ErrCorrupted
	}
	return c.logTx.Get(bucket, key)
}

// TestLog_DoesNotOpen: a record the store cannot open is as good as gone;
// it can be deleted with its person, and is a mismatch then too.
func TestLog_DoesNotOpen(t *testing.T) {
	t.Parallel()
	tx := closedTx{testRecords(t, 4), "001"}
	o := CheckOptions{Lawful: t0.AddDate(0, -1, 0)}
	st, err := testLog.Check(tx, o)
	if err != nil || reason(st.Bad) != Missing || st.Bad.Number != 3 {
		t.Fatalf("%+v, %v", st.Bad, err)
	}
	w, err := testLog.Open(tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(testLog.Remove(tx, w, t0, []string{"001", "002"}), w.Close()); err != nil {
		t.Fatal(err)
	}
	if st := checked(t, tx.logTx, o); reason(st.Bad) != Missing || st.Bad.Number != 3 || st.Removed != 1 {
		t.Errorf("deleted: %+v", st)
	}
}

// TestLog_NotesAhead: a note explains records written before it only, so
// none can excuse what is done to later ones; a note this program did not
// write is a mismatch of its own.
func TestLog_NotesAhead(t *testing.T) {
	t.Parallel()
	o := CheckOptions{Lawful: t0.AddDate(0, -1, 0)}
	later := func(kind string, do func(tx logTx)) State {
		tx := testRecords(t, 2) // with the note of the start three links
		writing(t, tx, func(w *Writer) error { return w.numbers(t0, kind, "", []uint64{5}) })
		writing(t, tx, func(w *Writer) error {
			return testLog.Put(tx, w, "009", rawRec(t, logRec{At: t0, Text: "later", Who: "ann", Account: "a"}))
		})
		if st := checked(t, tx, o); st.Bad != nil {
			t.Fatalf("control: %+v", st.Bad)
		}
		do(tx)
		return checked(t, tx, o)
	}
	if st := later(noteRemoved, func(tx logTx) { delete(tx[recsBucket], "009") }); reason(st.Bad) != Missing || st.Bad.Number != 5 {
		t.Errorf("deleted after the note: %+v", st.Bad)
	}
	if st := later(noteForgotten, func(tx logTx) {
		edit(t, tx, "009", func(r *logRec) { r.Who, r.Account, r.NameSalt = "", "", nil })
	}); reason(st.Bad) != Changed || st.Bad.Number != 5 {
		t.Errorf("anonymised after the note: %+v", st.Bad)
	}
	for _, kind := range []string{noteLost, noteRemoved, noteForgotten, noteMoved} {
		tx := testRecords(t, 2)
		writing(t, tx, func(w *Writer) error { return w.Note(t0, kind, "not of this kind") })
		if st := checked(t, tx, o); reason(st.Bad) != Changed || st.Bad.Number != 4 {
			t.Errorf("a note %q of others: %+v", kind, st.Bad)
		}
	}
}

// TestLog_NoteOfAnotherLog: a log whose records never go with a person
// takes no note of it for an excuse.
func TestLog_NoteOfAnotherLog(t *testing.T) {
	t.Parallel()
	tx := testRecords(t, 5)
	writing(t, tx, func(w *Writer) error { return testLog.Remove(tx, w, t0, []string{"002"}) })
	if st := checked(t, tx, CheckOptions{Lawful: t0.AddDate(0, -1, 0)}); st.Bad != nil || st.Removed != 1 || st.Records != 4 {
		t.Fatalf("removed with a person: %+v", st)
	}
	// The key of the record may name the person.
	if raw := string(tx[chainBucket][linkKey(4)]); raw == "" || strings.Contains(raw, `"002"`) {
		t.Errorf("the link left: %s", raw)
	}
	other := testLog
	other.Removes = false
	st, err := other.Check(tx, CheckOptions{Lawful: t0.AddDate(0, -1, 0)})
	if err != nil || reason(st.Bad) != Missing || st.Bad.Number != 4 {
		t.Errorf("a log that removes nobody: %+v, %v", st, err)
	}
}

// TestLog_Held is the counter of TESTING.md 483: a record that still
// changes is unfinished, not a mismatch; it gets its link once and is
// fixed from then on.
func TestLog_Held(t *testing.T) {
	t.Parallel()
	tx := testRecords(t, 3)
	last := t0.AddDate(0, 0, 3)
	hold := func(text string) {
		if err := testLog.Hold(tx, "003", rawRec(t, logRec{At: last, Text: text, Who: "ann", Account: "a"})); err != nil {
			t.Fatal(err)
		}
	}
	hold("1 sign-in")
	hold("2 sign-ins")
	o := CheckOptions{Lawful: t0.AddDate(0, -1, 0)}
	if st := checked(t, tx, o); st.Bad != nil || st.Held != 1 || st.Records != 4 {
		t.Fatalf("held: %+v", st)
	}
	if list, err := testLog.Held(tx); err != nil || !slices.Equal(list, []string{"003"}) {
		t.Fatalf("held: %q, %v", list, err)
	}
	// A record somebody added is not held.
	tx[recsBucket]["004"] = rawRec(t, logRec{At: last, Text: "extra"})
	if st := checked(t, tx, o); reason(st.Bad) != Extra {
		t.Errorf("added beside a held one: %+v", st.Bad)
	}
	delete(tx[recsBucket], "004")
	if err := testLog.Hold(tx, "gone", rawRec(t, logRec{At: last})); err != nil {
		t.Fatal(err)
	}
	delete(tx[recsBucket], "gone")
	writing(t, tx, func(w *Writer) error {
		for _, key := range []string{"003", "gone"} {
			if err := testLog.Settle(tx, w, key, nil); err != nil {
				return err
			}
		}
		return nil
	})
	if st := checked(t, tx, o); st.Bad != nil || st.Held != 0 || st.Records != 4 {
		t.Fatalf("settled: %+v", st)
	}
	edit(t, tx, "003", func(r *logRec) { r.Text = "1 sign-in" })
	if st := checked(t, tx, o); reason(st.Bad) != Changed || st.Account != "a" {
		t.Errorf("changed after its hour: %+v", st)
	}
}

// TestLog_Begin: the records written before the chain get their links in
// parts, a record written meanwhile keeps its own, and the end is sealed
// only once all are linked.
func TestLog_Begin(t *testing.T) {
	t.Parallel()
	tx := logTx{}
	for i := range 7 {
		tx.bucket(recsBucket)[recKey(i)] = rawRec(t, logRec{At: t0.AddDate(0, 0, i), Text: recKey(i)})
	}
	o := CheckOptions{Lawful: t0.AddDate(0, -1, 0)}
	if st := checked(t, tx, o); st.Bad != nil || st.Records != 7 {
		t.Errorf("before the chain: %+v", st)
	}
	rounds := 0
	for done := false; !done; rounds++ {
		var err error
		if done, err = testLog.Begin(tx, t0, 3); err != nil {
			t.Fatal(err)
		}
		if _, _, ok, err := testLog.End(tx); ok != done || err != nil {
			t.Errorf("round %d: sealed %v, %v", rounds, ok, err)
		}
		if st := checked(t, tx, o); st.Bad != nil {
			t.Errorf("round %d: %+v", rounds, st.Bad)
		}
		if rounds == 0 {
			writing(t, tx, func(w *Writer) error {
				return testLog.Put(tx, w, "0045", rawRec(t, logRec{At: t0, Text: "meanwhile"}))
			})
		}
	}
	if rounds != 3 {
		t.Errorf("%d rounds, want 3", rounds)
	}
	st := checked(t, tx, o)
	if st.Bad != nil || st.Records != 8 || st.Head.N != 9 { // eight records and the note of the start
		t.Errorf("%+v", st)
	}
	if done, err := testLog.Begin(tx, t0, 3); !done || err != nil || checked(t, tx, o).Head.N != 9 {
		t.Errorf("begun again: %v, %v", done, err)
	}
	// An empty log has a chain that begins with its note.
	empty := logTx{}
	if done, err := testLog.Begin(empty, t0, 3); !done || err != nil {
		t.Fatal(err)
	}
	if st := checked(t, empty, o); st.Bad != nil || st.Head.N != 1 {
		t.Errorf("an empty log: %+v", st)
	}
}

// TestLog_Terms is TESTING.md 483: records deleted at the end of their term
// leave a checkpoint and match every seal; those deleted before it do not,
// whatever the checkpoint says of itself.
func TestLog_Terms(t *testing.T) {
	t.Parallel()
	whole := testRecords(t, 10)
	seal, kept := endPoint(t, whole, t0.AddDate(0, 0, 9))
	early := Point{Day: "early", At: t0.AddDate(0, 0, 3)}
	for i := range 10 {
		var l Link
		if ok, err := readLink(whole, chainBucket, uint64(i+1), &l); err != nil || !ok {
			t.Fatal(err)
		}
		if i == 3 { // the note and three records
			early.Head = Head{N: l.N, Hash: l.Hash()}
		}
	}
	cut := func(days int) logTx {
		tx := whole.clone()
		before := t0.AddDate(0, 0, days)
		for i := range days {
			delete(tx[recsBucket], recKey(i))
		}
		for more := true; more; {
			var err error
			if more, err = testLog.Cut(tx, before, 2); err != nil {
				t.Fatal(err)
			}
		}
		return tx
	}
	for _, tt := range []struct {
		name   string
		days   int
		lawful int
		points []Point
		reason string
	}{
		{"at the end of the term", 5, 5, []Point{early, seal}, ""},
		{"later than the term", 5, 7, []Point{early, seal}, ""},
		{"before the term", 5, 1, []Point{early, seal}, Early},
		{"before the term, a seal of the end alone", 5, 1, []Point{seal}, Early},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tx := cut(tt.days)
			st := checked(t, tx, CheckOptions{Points: tt.points, Kept: kept, Lawful: t0.AddDate(0, 0, tt.lawful)})
			if reason(st.Bad) != tt.reason {
				t.Errorf("%+v, want %q", st.Bad, tt.reason)
			}
			if first, _, ok, err := testLog.End(tx); !ok || err != nil || first != 7 { // the note and five records
				t.Errorf("the first link %d, %v, %v", first, ok, err)
			}
		})
	}
	// Records deleted before the first seal of the log: nothing outside the
	// store tells of them, and the first seal says so.
	tx := cut(5)
	first, from := endPoint(t, tx, t0.AddDate(0, 0, 9))
	if st := checked(t, tx, CheckOptions{Points: []Point{first}, Kept: from, Lawful: t0.AddDate(0, 0, 1)}); st.Bad != nil || from != 7 {
		t.Errorf("deleted before the first seal: %+v, kept from %d", st.Bad, from)
	}
	// A record deleted within its term, its link still there.
	tx = whole.clone()
	delete(tx[recsBucket], recKey(1))
	if st := checked(t, tx, CheckOptions{Lawful: t0.AddDate(0, 0, 1).Add(-Lag)}); reason(st.Bad) != Missing || st.Bad.Number != 3 {
		t.Errorf("deleted a moment before its term: %+v", st.Bad)
	}
}

// TestLog_People: an anonymisation, a move of the keys of the accounts and
// a record deleted with a person keep the chain; none of them hides another
// change.
func TestLog_People(t *testing.T) {
	t.Parallel()
	o := CheckOptions{Lawful: t0.AddDate(0, -1, 0)}
	tx := testRecords(t, 8)
	seal, _ := endPoint(t, tx, t0.AddDate(0, 0, 8))
	o.Points = []Point{seal}
	strip := func(raw []byte) ([]byte, error) {
		var r logRec
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, err
		}
		r.Who, r.Account = "", ""
		return json.Marshal(r)
	}
	writing(t, tx, func(w *Writer) error {
		n, err := testLog.Forget(tx, w, t0, []string{"000", "004", "gone"}, strip)
		if n != 2 {
			t.Errorf("%d anonymised", n)
		}
		return err
	})
	if st := checked(t, tx, o); st.Bad != nil {
		t.Fatalf("anonymised: %+v", st.Bad)
	}
	for _, part := range []string{"person 000", "key 000"} {
		for b, recs := range tx {
			for k, v := range recs {
				if strings.Contains(string(v), part) {
					t.Errorf("%s/%s still has %q", b, k, part)
				}
			}
		}
	}
	// What the anonymisation left is fixed.
	forged := tx.clone()
	edit(t, forged, "000", func(r *logRec) { r.Who = "somebody" })
	if st := checked(t, forged, o); reason(st.Bad) != Changed || st.Bad.Number != 2 {
		t.Errorf("a name written into an anonymised record: %+v", st.Bad)
	}
	forged = tx.clone()
	edit(t, forged, "000", func(r *logRec) { r.Text = "another" })
	if st := checked(t, forged, o); reason(st.Bad) != Changed || st.Bad.Number != 2 {
		t.Errorf("an anonymised record changed: %+v", st.Bad)
	}

	// Two moves in a row, one of them of two accounts to one.
	move := func(pairs map[string]string) {
		for _, key := range slices.Clone(slices.Collect(keysOf(tx[recsBucket]))) {
			edit(t, tx, key, func(r *logRec) {
				if to := pairs[r.Account]; to != "" {
					r.Account = to
				}
			})
		}
		writing(t, tx, func(w *Writer) error { return w.Note(t0, noteMoved, movedNote{Pairs: pairs}) })
	}
	move(map[string]string{"key 001": "x1", "key 003": "x3"})
	move(map[string]string{"x1": "y", "x3": "y"})
	if st := checked(t, tx, o); st.Bad != nil {
		t.Fatalf("moved: %+v", st.Bad)
	}
	forged = tx.clone()
	edit(t, forged, "001", func(r *logRec) { r.Account = "z" })
	if st := checked(t, forged, o); reason(st.Bad) != Changed || st.Account != "z" {
		t.Errorf("an account no move names: %+v", st.Bad)
	}
	// A record written after the moves belongs to nobody of before.
	writing(t, tx, func(w *Writer) error {
		return testLog.Put(tx, w, "008", rawRec(t, logRec{At: t0.AddDate(0, 0, 8), Text: "late", Who: "ann", Account: "key 001"}))
	})
	edit(t, tx, "008", func(r *logRec) { r.Account = "y" })
	if st := checked(t, tx, o); reason(st.Bad) != Changed || st.Bad.Action == "" {
		t.Errorf("a record later than the move under its key: %+v", st.Bad)
	}
}

func keysOf(m memTx) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// TestLog_Lost: records that were never written are named by the chain and
// counted by the check; the count cannot be changed.
func TestLog_Lost(t *testing.T) {
	t.Parallel()
	tx := testRecords(t, 2)
	writing(t, tx, func(w *Writer) error {
		if err := w.Lost(t0, 0); err != nil {
			return err
		}
		return w.Lost(t0, 12)
	})
	o := CheckOptions{Lawful: t0.AddDate(0, -1, 0)}
	st := checked(t, tx, o)
	if st.Bad != nil || st.Lost != 12 || st.Head.N != 4 {
		t.Fatalf("%+v", st)
	}
	raw := tx[chainBucket][linkKey(4)]
	tx[chainBucket][linkKey(4)] = []byte(strings.Replace(string(raw), "12", "1", 1))
	if st := checked(t, tx, o); reason(st.Bad) != Changed || st.Bad.Number != 4 {
		t.Errorf("fewer lost ones: %+v", st.Bad)
	}
}

// TestSeals_Hours is TESTING.md 484: a line holds the ends of every log
// with its term; a line of a former version is read beside it; a seal with
// a date ahead is reported and does not count as the last one.
func TestSeals_Hours(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	addSeal(t, dir, "2026-03-01", 7)
	at := t0.AddDate(0, 0, 2)
	now := at.Add(3 * time.Hour)
	add := func(p SealLine) {
		t.Helper()
		s, err := OpenSeals(dir, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Add(p); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	first := NewSeal(at, []End{{Log: LogActions, Head: head(9)}, {Log: LogSignins, First: 3, Head: head(12), Term: "90"}, {Log: LogEvents + ".0011223344556677", Head: head(5), Term: "5x100"}})
	add(first)
	second := NewSeal(at.Add(time.Hour), []End{{Log: LogSignins, First: 13, Head: head(12), Term: "30"}})
	add(second)
	s, err := ReadSeals(dir, now)
	if err != nil || s.Bad != nil || len(s.Seals) != 3 {
		t.Fatalf("%+v, %v", s, err)
	}
	if got := s.Points(LogActions); len(got) != 2 || got[0].N != 7 || got[0].Day != "2026-03-01" || got[1].N != 9 || !got[1].At.Equal(at) {
		t.Errorf("the points of the log of actions: %+v", got)
	}
	if got := s.Terms(LogSignins); !slices.Equal(got, []string{"90", "30"}) || s.Kept(LogSignins) != 3 || s.Kept(LogActions) != 1 || s.Kept(LogValues) != 0 {
		t.Errorf("terms %q, kept from %d", got, s.Kept(LogSignins))
	}
	if got := s.Logs(LogEvents + "."); !slices.Equal(got, []string{LogEvents + ".0011223344556677"}) {
		t.Errorf("files of events: %q", got)
	}
	if !s.Has(&first) || !s.Has(&second) || s.Last().When != "2026-03-03T09:00:00Z" {
		t.Errorf("last %+v", s.Last())
	}
	for _, line := range []string{first.String(), second.String()} {
		if p, ok := ParseSeal(line); !ok || p.String() != line {
			t.Errorf("read again: %q, %v", p.String(), ok)
		}
	}
	// 90 days were in force until the second seal: what they allowed until
	// then stays allowed, and what 30 days do now.
	if got, want := s.Lawful(LogSignins, now, 90), now.AddDate(0, 0, -30); !got.Equal(want) {
		t.Errorf("deleted lawfully up to %v, want %v", got, want)
	}

	// A line of the day after tomorrow: the clock was ahead, or somebody
	// wants the seals to come to count as written.
	ahead := NewSeal(now.AddDate(0, 0, 2), []End{{Log: LogActions, Head: head(20)}})
	add(ahead)
	// What such a seal proves was there now, not in two days: records of
	// now do not go by it before their term.
	if s, err = ReadSeals(dir, now); err != nil || !s.Points(LogActions)[2].At.Equal(now) {
		t.Errorf("the point of a seal ahead: %+v, %v", s.Points(LogActions), err)
	}
	if s, err = ReadSeals(dir, now); err != nil || reason(s.Bad) != Ahead || s.Bad.Date != ahead.When || s.Last().When != second.When {
		t.Errorf("a seal ahead of time: %+v, last %+v, %v", s.Bad, s.Last(), err)
	}
	// The next one is written all the same, and the odd one stays reported.
	third := NewSeal(now, []End{{Log: LogActions, Head: head(10)}})
	add(third)
	if s, err = ReadSeals(dir, now.AddDate(0, 0, 5)); err != nil || reason(s.Bad) != Ahead || s.Last().When != third.When {
		t.Errorf("after the date came: %+v, last %+v, %v", s.Bad, s.Last(), err)
	}
}

// TestSeals_HoursRefused: a line that is not one of this program is
// reported.
func TestSeals_HoursRefused(t *testing.T) {
	t.Parallel()
	good := NewSeal(t0, []End{{Log: LogActions, Head: head(9)}, {Log: LogSignins, First: 3, Head: head(12), Term: "90"}})
	hash := strings.Repeat("ab", 32)
	for name, line := range map[string]string{
		"no log": "2026-03-01T08:00:00Z", "local time": "2026-03-01T08:00:00+02:00 actions:1:" + hash, "no number": "2026-03-01T08:00:00Z actions:x:" + hash,
		"twice": "2026-03-01T08:00:00Z actions:1:" + hash + " actions:2:" + hash, "no name": "2026-03-01T08:00:00Z :1:" + hash,
		"short hash": "2026-03-01T08:00:00Z actions:1:abcd", "first after last": "2026-03-01T08:00:00Z signin_history:9-3:" + hash + ":90",
		"first zero": "2026-03-01T08:00:00Z signin_history:0-3:" + hash + ":90", "parts": "2026-03-01T08:00:00Z signin_history:1-3:" + hash + ":90:1",
	} {
		if p, ok := ParseSeal(line); ok {
			t.Errorf("%s: read as %+v", name, p)
		}
	}
	if p, ok := ParseSeal(good.String()); !ok || p.End(LogSignins).First != 3 || p.End(LogValues) != nil {
		t.Errorf("%+v, %v", p, ok)
	}
}

// TestSeals_DayAhead: a line of a former version with a day to come is
// reported as one with an hour is, and so is one after it with the day it
// was.
func TestSeals_DayAhead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	addSeal(t, dir, "2026-03-01", 7)
	addSeal(t, dir, "2026-03-09", 8)
	now := t0.AddDate(0, 0, 2)
	if s, err := ReadSeals(dir, now); err != nil || reason(s.Bad) != Ahead || s.Bad.Date != "2026-03-09" || s.Last().When != "2026-03-01" {
		t.Errorf("%+v, last %+v, %v", s.Bad, s.Last(), err)
	}
	if s, err := ReadSeals(dir, t0.AddDate(0, 0, 9)); err != nil || s.Bad != nil {
		t.Errorf("once the day came: %+v, %v", s.Bad, err)
	}
}
