package events

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"aldap/internal/chain"
)

// TestStage38f_UnreadFile (N84): a file of events that does not open or
// breaks off is a mismatch and not an error of the check, and it names the
// file and the first line nobody knows.
func TestStage38f_UnreadFile(t *testing.T) {
	t.Parallel()
	garbage := func([]byte) []byte { return []byte("not a gzip file\n") }
	short := func(raw []byte) []byte { return raw[:len(raw)-20] }
	empty := func([]byte) []byte { return nil }
	for _, tt := range []struct {
		name string
		// file is the number of the rotated file that is damaged.
		file int
		how  func(raw []byte) []byte
		// after: the lines of the files before it are known.
		after bool
	}{
		{"the oldest one is none", 3, garbage, false},
		{"the oldest one is empty", 3, empty, false},
		{"the one in the middle is none", 2, garbage, true},
		{"the newest one breaks off", 1, short, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "events.jsonl")
			s := fileOf(t, path, 900, 3, true)
			n := 0
			for ; s.kept(3) == ""; n++ {
				writeRecs(t, s, n, 1)
			}
			head, _ := s.End()
			seals := sealsOf(t, s.SealName(), "3x0", head)
			if st := fileChecked(t, s, seals); st.Bad != nil || st.Unread != "" {
				t.Fatalf("as written: %+v, %s", st, why(st.Bad))
			}
			name := s.kept(tt.file)
			first, ok, err := firstLink(name)
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, tt.how(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, with := range []*chain.Seals{nil, seals} {
				st := fileChecked(t, s, with)
				if st.Unread != name || st.Bad == nil || st.Bad.Reason != chain.Unreadable {
					t.Fatalf("with seals %v: %+v, %s", with != nil, st, why(st.Bad))
				}
				if known := st.Bad.Number > 0; known != tt.after || known && st.Bad.Number < first.N {
					t.Errorf("with seals %v: %s, the file begins with %d", with != nil, why(st.Bad), first.N)
				}
			}
		})
	}
}

// TestStage38f_UnreadLeftover (N84): a damaged file older than the lines
// that are kept is none of the log; a damaged one among them is.
func TestStage38f_UnreadLeftover(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := fileOf(t, path, 900, 2, true)
	n := 0
	for ; s.kept(2) == "" || n < 12; n++ {
		writeRecs(t, s, n, 1)
	}
	if now, _, err := firstLink(path); err != nil || now.First < 2 {
		t.Fatalf("nothing was deleted yet: %+v, %v", now, err)
	}
	if err := os.WriteFile(path+".3.gz", []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := fileChecked(t, s, nil); st.Bad != nil || st.Unread != "" {
		t.Errorf("a file left from more files: %+v, %s", st, why(st.Bad))
	}
	oldest := s.kept(2)
	if err := os.WriteFile(oldest, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := fileChecked(t, s, nil); st.Unread == "" || st.Bad == nil || st.Bad.Reason != chain.Unreadable {
		t.Errorf("the oldest file kept: %+v, %s", st, why(st.Bad))
	}
}

// TestStage38f_UnreadBeforeMissing (N84): of a line that is gone and a file
// that breaks off the first one is named.
func TestStage38f_UnreadBeforeMissing(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := fileOf(t, path, 1<<20, 3, false)
	writeRecs(t, s, 0, 9)
	s.MaxBytes = 1
	writeRecs(t, s, 9, 1)
	name := s.kept(1)
	lines := fileLines(t, name)
	putLines(t, name, append(lines[:3:3], lines[4:]...))
	if st := fileChecked(t, s, nil); why(st.Bad) != "missing 4-4" {
		t.Fatalf("a line taken out: %s", why(st.Bad))
	}
	// The same file compressed and cut short after that line.
	raw := []byte{}
	for _, l := range append(lines[:3:3], lines[4:]...) {
		raw = append(append(raw, l...), '\n')
	}
	if err := os.Rename(name, name+".plain"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := gzipFile(path+".tmp", name+".gz"); err != nil {
		t.Fatal(err)
	}
	packed, err := os.ReadFile(name + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name+".gz", bytes.Clone(packed[:len(packed)-4]), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := fileChecked(t, s, nil); why(st.Bad) != "missing 4-4" || st.Unread == "" {
		t.Errorf("a line taken out of a file cut short: %+v, %s", st, why(st.Bad))
	}
}
