package chain

import (
	"encoding/json"
	"testing"
	"time"
)

// cutTo writes the checkpoint of the test log.
func cutTo(t *testing.T, tx logTx, c Cut) {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	tx[chainBucket][keyCut] = raw
}

// TestStage38f_LimitOfTheCheckpoint: how long records may be gone comes
// from the seals. The checkpoint of the log is believed only for what was
// deleted before the first of them.
func TestStage38f_LimitOfTheCheckpoint(t *testing.T) {
	t.Parallel()
	never := t0.AddDate(0, 0, -30) // no term says that a record may go
	whole := testRecords(t, 10)
	sealed, kept := endPoint(t, whole, t0.AddDate(0, 0, 9))
	if st := checked(t, whole, CheckOptions{Points: []Point{sealed}, Kept: kept, Lawful: never}); st.Bad != nil || kept != 1 {
		t.Fatalf("untouched: %+v, first link %d", st.Bad, kept)
	}
	// short is the log after a term that ended before its first seal: the
	// records 0 to 2 and the links up to 4 went.
	short := whole.clone()
	for i := range 3 {
		delete(short[recsBucket], recKey(i))
	}
	if _, err := testLog.Cut(short, t0.AddDate(0, 0, 3), 0); err != nil {
		t.Fatal(err)
	}
	var cut Cut
	if err := json.Unmarshal(short[chainBucket][keyCut], &cut); err != nil || cut.N != 4 {
		t.Fatalf("%+v, %v", cut, err)
	}
	later, first := endPoint(t, short, t0.AddDate(0, 0, 4))
	last := t0.AddDate(1, 0, 0)
	for _, tt := range []struct {
		name   string
		tx     logTx
		cut    *Cut
		gone   []int
		points []Point
		kept   uint64
		lawful time.Time
		want   string
	}{
		{"as the term left it", short, nil, nil, []Point{later}, first, never, ""},
		{"as the term left it, without a seal", short, nil, nil, nil, 0, never, ""},
		{"a checkpoint of nothing", whole, &Cut{Before: last}, []int{2, 3}, []Point{sealed}, 1, never, Missing},
		{"a checkpoint of nothing, without a seal", whole, &Cut{Before: last}, []int{2, 3}, nil, 0, never, Missing},
		{"a checkpoint before the one of the first seal", short, &Cut{Head: Head{N: 3, Hash: cut.Hash}, Before: later.At}, []int{7}, []Point{later}, first, never, Early},
		{"a limit after the first seal", short, &Cut{Head: cut.Head, Before: last}, []int{7}, []Point{later}, first, never, Early},
		{"the limit of the first seal", short, &Cut{Head: cut.Head, Before: later.At}, []int{7}, []Point{later}, first, never, Missing},
		{"a first link nobody sealed", short, nil, []int{4}, nil, first, never, Early},
		{"a term that ended since", whole, nil, []int{0, 1}, []Point{sealed}, 1, t0.AddDate(0, 0, 2), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tx := tt.tx.clone()
			for _, i := range tt.gone {
				delete(tx[recsBucket], recKey(i))
			}
			if tt.cut != nil {
				cutTo(t, tx, *tt.cut)
			}
			if st := checked(t, tx, CheckOptions{Points: tt.points, Kept: tt.kept, Lawful: tt.lawful}); reason(st.Bad) != tt.want {
				t.Errorf("%+v, want %q", st.Bad, tt.want)
			}
		})
	}
}

// TestStage38f_NotesOfTheProgram: a note explains a difference only when
// the program writes such notes in this log, and the check says how many
// records it explained and since when.
func TestStage38f_NotesOfTheProgram(t *testing.T) {
	t.Parallel()
	never := t0.AddDate(0, 0, -30)
	whole := testRecords(t, 8)
	sealed, kept := endPoint(t, whole, t0.AddDate(0, 0, 9))
	blank := func(t *testing.T, tx logTx, key, who string) {
		t.Helper()
		edit(t, tx, key, func(r *logRec) { r.Who, r.Account, r.NameSalt = who, "", nil })
	}
	note := func(t *testing.T, tx logTx, at time.Time, kind string, data any) {
		t.Helper()
		writing(t, tx, func(w *Writer) error { return w.Note(at, kind, data) })
	}
	named, removes, nameless := testLog, testLog, testLog
	removes.Removes, nameless.Forgets = false, nil
	noted := t0.AddDate(0, 0, 10)
	for _, tt := range []struct {
		name   string
		log    *Log
		do     func(t *testing.T, tx logTx)
		want   string
		number uint64
		noted  Noted
	}{
		{"nothing changed", &named, func(*testing.T, logTx) {}, "", 0, Noted{}},
		{"the names taken out", &named, func(t *testing.T, tx logTx) {
			t.Helper()
			blank(t, tx, "001", "")
			blank(t, tx, "003", "")
			note(t, tx, noted, noteForgotten, numbersNote{Numbers: []uint64{3, 5}})
		}, "", 0, Noted{2, noted}},
		{"a word in the place of the names", &named, func(t *testing.T, tx logTx) {
			t.Helper()
			blank(t, tx, "001", "bob")
			note(t, tx, noted, noteForgotten, numbersNote{Numbers: []uint64{3}, As: "named"})
		}, Changed, 3, Noted{}},
		{"such a note without a changed record", &named, func(t *testing.T, tx logTx) {
			t.Helper()
			note(t, tx, noted, noteForgotten, numbersNote{Numbers: []uint64{3}, As: "named"})
		}, Changed, 10, Noted{}},
		{"names taken out of a log that keeps them", &nameless, func(t *testing.T, tx logTx) {
			t.Helper()
			note(t, tx, noted, noteForgotten, numbersNote{Numbers: []uint64{3}})
		}, Changed, 10, Noted{}},
		{"a record removed with a person", &named, func(t *testing.T, tx logTx) {
			t.Helper()
			delete(tx[recsBucket], "002")
			note(t, tx, noted, noteRemoved, numbersNote{Numbers: []uint64{4}})
		}, "", 0, Noted{1, noted}},
		{"a removal in a log that removes nobody", &removes, func(t *testing.T, tx logTx) {
			t.Helper()
			note(t, tx, noted, noteRemoved, numbersNote{Numbers: []uint64{4}})
		}, Changed, 10, Noted{}},
		{"a record of another account key", &named, func(t *testing.T, tx logTx) {
			t.Helper()
			edit(t, tx, "001", func(r *logRec) { r.Account = "key new" })
			edit(t, tx, "003", func(r *logRec) { r.Account = "key newest" })
			note(t, tx, noted, noteMoved, movedNote{Pairs: map[string]string{"key 001": "key new", "key 003": "key 3b"}})
			note(t, tx, noted.Add(time.Hour), noteMoved, movedNote{Pairs: map[string]string{"key 3b": "key newest"}})
		}, "", 0, Noted{2, noted.Add(time.Hour)}},
		{"a note dated before the seal it follows", &named, func(t *testing.T, tx logTx) {
			t.Helper()
			blank(t, tx, "001", "")
			note(t, tx, t0.AddDate(0, 0, 1), noteForgotten, numbersNote{Numbers: []uint64{3}})
		}, "", 0, Noted{1, sealed.At}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tx := whole.clone()
			tt.do(t, tx)
			st, err := tt.log.Check(tx, CheckOptions{Points: []Point{sealed}, Kept: kept, Lawful: never})
			if err != nil {
				t.Fatal(err)
			}
			if reason(st.Bad) != tt.want || st.Bad != nil && st.Bad.Number != tt.number {
				t.Errorf("%+v, want %q of %d", st.Bad, tt.want, tt.number)
			}
			if st.Noted.Records != tt.noted.Records || !st.Noted.At.Equal(tt.noted.At) {
				t.Errorf("noted %+v, want %+v", st.Noted, tt.noted)
			}
		})
	}
}
