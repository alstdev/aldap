package chain

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/store"
)

// memTx keeps the records of one bucket.
type memTx map[string][]byte

func (m memTx) Get(_, key string) ([]byte, error) {
	v, ok := m[key]
	if !ok {
		return nil, store.ErrNotFound
	}
	return v, nil
}

func (m memTx) Put(_, key string, value []byte) error {
	m[key] = value
	return nil
}

func (m memTx) Delete(_, key string) error {
	delete(m, key)
	return nil
}

func (m memTx) ForEach(_ string, fn func(key string, value []byte) error) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if err := fn(k, m[k]); err != nil {
			return err
		}
	}
	return nil
}

var t0 = time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)

// records adds n records, one a day from t0.
func records(t *testing.T, tx memTx, from, n int) Head {
	t.Helper()
	w, err := Open(tx, "b")
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		salt, err := Salt()
		if err != nil {
			t.Fatal(err)
		}
		body, err := Body(salt, from+i)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Record(t0.AddDate(0, 0, from+i), "view", body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.Head()
}

func reason(m *Mismatch) string {
	if m == nil {
		return ""
	}
	return m.Reason
}

// TestChain_Points: an end of the chain kept elsewhere matches until the
// links up to it change; links deleted at the end of their term do not
// break it, those deleted before it do.
func TestChain_Points(t *testing.T) {
	t.Parallel()
	points := func(t *testing.T, tx memTx) []Point {
		t.Helper()
		out := make([]Point, 0, 3)
		for i := range 3 {
			out = append(out, Point{Day: t0.AddDate(0, 0, 2*i+1).Format(time.DateOnly), Head: records(t, tx, 2*i, 2)})
		}
		return out
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, tx memTx, p []Point) []Point
		want   string
	}{
		"untouched": {func(_ *testing.T, _ memTx, p []Point) []Point { return p }, ""},
		"another hash": {func(_ *testing.T, _ memTx, p []Point) []Point {
			sum := sha256.Sum256([]byte("x"))
			p[1].Hash = sum[:]
			return p
		}, Seal},
		"the end taken off": {func(t *testing.T, tx memTx, p []Point) []Point {
			t.Helper()
			delete(tx, linkKey(5))
			delete(tx, linkKey(6))
			w := &Writer{tx: tx, bucket: "b", head: p[1].Head}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			return p
		}, Short},
		"a term that ended": {func(t *testing.T, tx memTx, p []Point) []Point {
			t.Helper()
			cut(t, tx, t0.AddDate(0, 0, 3), 3)
			return p
		}, ""},
		"deleted too early": {func(t *testing.T, tx memTx, p []Point) []Point {
			t.Helper()
			cut(t, tx, t0.AddDate(0, 0, 3), 3)
			p[0].Day = t0.AddDate(0, 0, 4).Format(time.DateOnly)
			return p
		}, Early},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tx := memTx{}
			p := tc.change(t, tx, points(t, tx))
			r, err := Read(tx, "b")
			if err != nil {
				t.Fatal(err)
			}
			if r.Bad != nil {
				t.Errorf("the chain itself: %+v", r.Bad)
			}
			if m := r.Hold(p); reason(m) != tc.want {
				t.Errorf("points: %+v, want %q", m, tc.want)
			}
		})
	}
}

func cut(t *testing.T, tx memTx, before time.Time, want uint64) {
	t.Helper()
	w, err := Open(tx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.Cut(before); err != nil || got != want {
		t.Fatalf("cut up to %d, %v; want %d", got, err, want)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestChain_Tampering: a link changed, taken out, added or moved is named.
func TestChain_Tampering(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(tx memTx)
		number uint64
		reason string
	}{
		"untouched":        {func(memTx) {}, 0, ""},
		"changed":          {func(tx memTx) { tx[linkKey(3)] = bytes.Replace(tx[linkKey(3)], []byte("view"), []byte("vIew"), 1) }, 3, Changed},
		"the last changed": {func(tx memTx) { tx[linkKey(6)] = bytes.Replace(tx[linkKey(6)], []byte("view"), []byte("vIew"), 1) }, 6, Changed},
		"taken out":        {func(tx memTx) { delete(tx, linkKey(4)) }, 4, Missing},
		"the last gone":    {func(tx memTx) { delete(tx, linkKey(6)) }, 6, Missing},
		"moved":            {func(tx memTx) { tx[linkKey(2)], tx[linkKey(3)] = tx[linkKey(3)], tx[linkKey(2)] }, 2, Missing},
		"one more":         {func(tx memTx) { tx[linkKey(7)] = bytes.Replace(tx[linkKey(6)], []byte(`"n":6`), []byte(`"n":7`), 1) }, 7, Extra},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tx := memTx{}
			records(t, tx, 0, 6)
			tc.change(tx)
			r, err := Read(tx, "b")
			if err != nil {
				t.Fatal(err)
			}
			if reason(r.Bad) != tc.reason || r.Bad != nil && r.Bad.Number != tc.number {
				t.Errorf("%+v, want %s at %d", r.Bad, tc.reason, tc.number)
			}
		})
	}
	tx := memTx{keyHead: []byte("no JSON")}
	if _, err := Open(tx, "b"); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("a damaged end: %v", err)
	}
	for _, key := range []string{keyHead, keyCut} {
		if r, err := Read(memTx{key: []byte("no JSON")}, "b"); err != nil || reason(r.Bad) != Unreadable || r.Bad.Number != 0 || len(r.Links) != 0 {
			t.Errorf("a damaged %s read: %+v, %v", key, r, err)
		}
	}
}

func head(n uint64) Head {
	sum := sha256.Sum256([]byte{byte(n)})
	return Head{N: n, Hash: sum[:]}
}

func addSeal(t *testing.T, dir, day string, n uint64) {
	t.Helper()
	s, err := OpenSeals(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Add(Point{Day: day, Head: head(n)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("closed twice: %v", err)
	}
}

// TestSeals_Lines: a day is a line with its number and hash; lines are
// added after those there, and a line whose write broke off stays, marked.
func TestSeals_Lines(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if s, err := ReadSeals(dir); err != nil || len(s.Points) != 0 {
		t.Fatalf("without the file: %+v, %v", s, err)
	}
	addSeal(t, dir, "2026-03-01", 7)
	addSeal(t, dir, "2026-03-02", 9)
	path := filepath.Join(dir, SealsFile)
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("2026-03-03 1"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	addSeal(t, dir, "2026-03-03", 12)
	s, err := ReadSeals(dir)
	if err != nil || s.Bad != nil || len(s.Points) != 3 {
		t.Fatalf("%+v, %v", s, err)
	}
	if last, ok := s.Last(); !ok || last.Day != "2026-03-03" || last.N != 12 || !bytes.Equal(last.Hash, head(12).Hash) {
		t.Errorf("last %+v", last)
	}
	if !s.Has(Point{Day: "2026-03-02", Head: head(9)}) || s.Has(Point{Day: "2026-03-02", Head: head(8)}) || s.Has(Point{Day: "2026-03-04", Head: head(9)}) {
		t.Error("the seals there are not told from others")
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "2026-03-03 1 !\n") || strings.Count(string(raw), "\n") != 4 {
		t.Errorf("%v\n%s", err, raw)
	}
}

// TestSeals_Refused: a line that is no seal is reported and hides none of
// the others; a directory that is not there, a link and a file too large
// are not read, and the directory is not created.
func TestSeals_Refused(t *testing.T) {
	t.Parallel()
	good := "2026-03-01 1 " + strings.Repeat("ab", 32) + "\n"
	for name, line := range map[string]string{
		"words": "nothing here\n", "date": "2026-13-01 2 " + strings.Repeat("ab", 32) + "\n", "number": "2026-03-02 x " + strings.Repeat("ab", 32) + "\n",
		"hash": "2026-03-02 2 abcd\n", "zero": "2026-03-02 0 " + strings.Repeat("ab", 32) + "\n", "same day": good, "earlier": "2026-02-01 2 " + strings.Repeat("ab", 32) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, SealsFile), []byte(good+line+strings.Replace(good, "03-01 1", "03-05 5", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := ReadSeals(dir)
			if err != nil || len(s.Points) != 2 || s.Bad == nil || s.Bad.Reason != Damaged || s.Bad.Date != "2026-03-01" {
				t.Errorf("%+v, %v", s, err)
			}
		})
	}
	t.Run("directory", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "gone")
		if _, err := ReadSeals(dir); !errors.Is(err, ErrSeals) {
			t.Errorf("read: %v", err)
		}
		if _, err := OpenSeals(dir); !errors.Is(err, ErrSeals) {
			t.Errorf("opened: %v", err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the directory: %v", err)
		}
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSeals(file); !errors.Is(err, ErrSeals) {
			t.Errorf("a file for a directory: %v", err)
		}
	})
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		dir, other := t.TempDir(), filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(other, []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, filepath.Join(dir, SealsFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenSeals(dir); !errors.Is(err, ErrSeals) {
			t.Errorf("opened: %v", err)
		}
		if raw, err := os.ReadFile(other); err != nil || string(raw) != "kept" {
			t.Errorf("%q, %v", raw, err)
		}
	})
	t.Run("size", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, SealsFile), make([]byte, maxSeals+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSeals(dir); !errors.Is(err, ErrSeals) {
			t.Errorf("read: %v", err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		s, err := OpenSeals(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.lines.f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := s.Add(Point{Day: "2026-03-01", Head: head(1)}); !errors.Is(err, ErrSeals) {
			t.Errorf("added: %v", err)
		}
		if err := s.Close(); !errors.Is(err, ErrSeals) {
			t.Errorf("closed: %v", err)
		}
		if _, ok := s.Last(); ok {
			t.Error("a seal that was not written")
		}
	})
}
