package chain

import (
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// lineHash is the hash of the line n of a file in these tests.
func lineHash(n uint64) []byte {
	if n == 0 {
		return nil
	}
	sum := sha256.Sum256([]byte(strconv.FormatUint(n, 10)))
	return sum[:]
}

func lineEnd(n uint64) Head { return Head{N: n, Hash: lineHash(n)} }

// TestStream: links that stand in a file are checked like those of the
// store: each follows the one before, the last is the end, and the points
// match.
func TestStream(t *testing.T) {
	t.Parallel()
	end := lineEnd(5)
	for name, tc := range map[string]struct {
		cut    Head
		head   *Head
		points []Point
		add    func(s *Stream)
		want   string
		number uint64
	}{
		"whole":             {head: &end, points: []Point{{Head: lineEnd(2)}, {Head: end}}},
		"after a cut":       {cut: lineEnd(2), head: &end, points: []Point{{Head: lineEnd(1)}, {Head: lineEnd(2)}, {Head: lineEnd(4)}}},
		"end unknown":       {points: []Point{{Head: lineEnd(3)}}},
		"end elsewhere":     {head: &Head{N: 7, Hash: lineHash(7)}, want: Missing, number: 6},
		"another end":       {head: &Head{N: 5, Hash: lineHash(4)}, want: Changed, number: 5},
		"another point":     {head: &end, points: []Point{{Head: lineEnd(2)}, {Head: Head{N: 4, Hash: lineHash(3)}}}, want: Seal, number: 3},
		"a later point":     {points: []Point{{Head: lineEnd(9)}}, want: Short, number: 6},
		"another cut":       {cut: Head{N: 2, Hash: lineHash(1)}, want: Changed, number: 3},
		"a point of no cut": {cut: Head{N: 2, Hash: lineHash(1)}, points: []Point{{Head: lineEnd(2)}}, want: Seal, number: 2},
		"a line missing": {add: func(s *Stream) {
			s.Add(1, nil, lineHash(1))
			s.Add(3, lineHash(2), lineHash(3))
			s.Add(4, lineHash(3), lineHash(4))
		}, want: Missing, number: 2},
		"a line twice": {add: func(s *Stream) {
			s.Add(1, nil, lineHash(1))
			s.Add(1, nil, lineHash(1))
			s.Add(2, lineHash(1), lineHash(2))
		}, want: Extra, number: 1},
		"a line changed": {add: func(s *Stream) {
			s.Add(1, nil, lineHash(1))
			s.Add(2, lineHash(7), lineHash(2))
		}, want: Changed, number: 1},
		"found by the caller": {add: func(s *Stream) { s.Fail(&Mismatch{Reason: Unreadable, Number: 1}) }, want: Unreadable, number: 1},
	} {
		s := NewStream(tc.cut, tc.head)
		s.Compare(tc.points)
		if tc.add != nil {
			tc.add(s)
		} else {
			for n := tc.cut.N + 1; n <= 5; n++ {
				s.Add(n, lineHash(n-1), lineHash(n))
			}
			if s.Last() != 5 {
				t.Errorf("%s: the last line is %d", name, s.Last())
			}
		}
		got := s.End()
		if reason(got) != tc.want || (tc.number > 0 && got.Number != tc.number) {
			t.Errorf("%s: %+v, want %q at %d", name, got, tc.want, tc.number)
		}
	}
}

// TestStream_Matched: of several lists of points the file matches the one
// it belongs to; a list without a point there tells nothing.
func TestStream_Matched(t *testing.T) {
	t.Parallel()
	other := []Point{{Head: Head{N: 2, Hash: lineHash(9)}}}
	for name, tc := range map[string]struct {
		lists    [][]Point
		want     string
		compared bool
	}{
		"its own":           {[][]Point{{{Head: lineEnd(3)}}}, "", true},
		"its own of two":    {[][]Point{other, {{Head: lineEnd(3)}}}, "", true},
		"of another file":   {[][]Point{other}, Seal, true},
		"none":              {nil, "", false},
		"only a later one":  {[][]Point{{{Head: lineEnd(9)}}}, "", false},
		"a later one after": {[][]Point{{{Head: lineEnd(3)}, {Head: lineEnd(9)}}}, "", true},
	} {
		s := NewStream(Head{}, nil)
		for _, l := range tc.lists {
			s.Compare(l)
		}
		for n := uint64(1); n <= 5; n++ {
			s.Add(n, lineHash(n-1), lineHash(n))
		}
		if bad, compared := s.Matched(); reason(bad) != tc.want || compared != tc.compared {
			t.Errorf("%s: %+v, %v", name, bad, compared)
		}
	}
}

func TestReport_At(t *testing.T) {
	t.Parallel()
	tx := memTx{}
	want := records(t, tx, 0, 4)
	if h, err := HeadOf(tx, "b"); err != nil || h.N != want.N || string(h.Hash) != string(want.Hash) {
		t.Errorf("the end: %+v, %v", h, err)
	}
	w, err := Open(tx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if last, err := w.Cut(t0.AddDate(0, 0, 1)); err != nil || last != 1 {
		t.Fatalf("cut to %d, %v", last, err)
	}
	r, err := Read(tx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if m := r.At(3, Changed); m.Number != 3 || m.Action != "view" || !m.Time.Equal(t0.AddDate(0, 0, 2)) {
		t.Errorf("a link there: %+v", m)
	}
	for _, n := range []uint64{1, 5} {
		if m := r.At(n, Changed); m.Number != n || m.Action != "" || !m.Time.IsZero() {
			t.Errorf("a link not there: %+v", m)
		}
	}
}

// failTx fails its call number at.
type failTx struct {
	memTx
	at, calls int
}

var errDisk = errors.New("disk")

func (f *failTx) fails() bool {
	f.calls++
	return f.calls == f.at
}

func (f *failTx) Get(bucket, key string) ([]byte, error) {
	if f.fails() {
		return nil, errDisk
	}
	return f.memTx.Get(bucket, key)
}

func (f *failTx) Put(bucket, key string, value []byte) error {
	if f.fails() {
		return errDisk
	}
	return f.memTx.Put(bucket, key, value)
}

func (f *failTx) Delete(bucket, key string) error {
	if f.fails() {
		return errDisk
	}
	return f.memTx.Delete(bucket, key)
}

func (f *failTx) ForEach(bucket string, fn func(key string, value []byte) error) error {
	if f.fails() {
		return errDisk
	}
	return f.memTx.ForEach(bucket, fn)
}

// TestWriter_StoreFails: whatever call of the store fails, the writer says
// so: its caller rolls the transaction back, and no record goes without a
// link.
func TestWriter_StoreFails(t *testing.T) {
	t.Parallel()
	run := func(tx Tx) error {
		w, err := Open(tx, "b")
		if err != nil {
			return err
		}
		if err := w.Record(t0.AddDate(0, 0, 3), "view", lineHash(1)); err != nil {
			return err
		}
		if err := w.Note(t0.AddDate(0, 0, 3), "lost", 2); err != nil {
			return err
		}
		if _, err := w.Cut(t0.AddDate(0, 0, 2)); err != nil {
			return err
		}
		return w.Close()
	}
	calls := 0
	for at := 1; ; at++ {
		tx := &failTx{memTx: memTx{}, at: at}
		records(t, tx.memTx, 0, 3)
		err := run(tx)
		if tx.calls < at {
			if err != nil {
				t.Errorf("without a failure: %v", err)
			}
			break
		}
		calls++
		if !errors.Is(err, errDisk) {
			t.Errorf("call %d failed: %v", at, err)
		}
	}
	if calls < 7 {
		t.Errorf("only %d calls of the store", calls)
	}
}

// TestReadSealsFile: a copy of the seals under another name reads like the
// file itself, and one that is not there is an error.
func TestReadSealsFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := ReadSealsFile(dir, "copy", t0); !errors.Is(err, ErrSeals) {
		t.Errorf("no file: %v", err)
	}
	s, err := OpenSeals(dir, t0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.lines.Close() })
	got, err := ReadSealsFile(dir, filepath.Base(SealsFile), t0.Add(time.Minute))
	if err != nil || len(got.Seals) != 0 || got.Bad != nil {
		t.Errorf("an empty file: %+v, %v", got, err)
	}
}
