package events

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
)

// fileOf opens a sink of small files at path.
func fileOf(t *testing.T, path string, size int64, files int, compress bool) *FileSink {
	t.Helper()
	s, err := NewFileSink(path, 1, files, compress)
	if err != nil {
		t.Fatal(err)
	}
	s.MaxBytes = size
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func writeRecs(t *testing.T, s *FileSink, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		if err := s.Write(context.Background(), []Record{rec(i)}); err != nil {
			t.Fatal(err)
		}
	}
}

// sealsOf is a file of seals with one line for each of heads.
func sealsOf(t *testing.T, name string, terms string, heads ...chain.Head) *chain.Seals {
	t.Helper()
	dir := t.TempDir()
	at := time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)
	for i, h := range heads {
		s, err := chain.OpenSeals(dir, at.AddDate(0, 0, 1))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Add(chain.NewSeal(at.Add(time.Duration(i)*time.Hour), []chain.End{{Log: name, Head: h, Term: terms}})); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s, err := chain.ReadSeals(dir, at.AddDate(0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fileChecked(t *testing.T, s *FileSink, seals *chain.Seals) FileState {
	t.Helper()
	st, err := s.Check(seals, func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func why(m *chain.Mismatch) string {
	if m == nil {
		return ""
	}
	return fmt.Sprintf("%s %d-%d", m.Reason, m.Number, m.To)
}

func fileLines(t *testing.T, name string) []string {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

func putLines(t *testing.T, name string, lines []string) {
	t.Helper()
	text := strings.Join(lines, "\n") + "\n"
	if len(lines) == 0 {
		text = ""
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestFileChain_GoesOn is TESTING.md 482 for the file of events: the chain
// goes on through rotations, a restart and other settings, and the lines
// that a rotation deleted are named by the file, not by a mismatch.
func TestFileChain_GoesOn(t *testing.T) {
	t.Parallel()
	for _, compress := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "events.jsonl")
		var heads []chain.Head
		seal := func(s *FileSink) *chain.Seals {
			h, _ := s.End()
			heads = append(heads, h)
			return sealsOf(t, s.SealName(), "3x0", heads...)
		}
		n := 0
		for round := range 5 {
			s := fileOf(t, path, 900, 3, compress) // two or three lines a file
			writeRecs(t, s, n, 4)
			n += 4
			st := fileChecked(t, s, seal(s))
			if st.Bad != nil || st.Last != uint64(n) || st.Older != 0 || st.Lost != 0 {
				t.Fatalf("compressed %v, round %d: %+v, %s", compress, round, st, why(st.Bad))
			}
			if round < 1 && (st.First != 1 || st.Records != n) || round == 4 && st.First == 1 {
				t.Errorf("compressed %v, round %d: from %d on, %d records", compress, round, st.First, st.Records)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		}
		// Anybody can compute the chain anew from the lines alone.
		names, err := filepath.Glob(path + "*")
		if err != nil {
			t.Fatal(err)
		}
		s := fileOf(t, path, 900, 3, compress)
		st, err := CheckFiles(names, seal(s))
		if err != nil || st.Bad != nil || !st.Compared || st.Last != uint64(n) {
			t.Errorf("compressed %v, taken files: %+v, %s, %v", compress, st, why(st.Bad), err)
		}
	}
}

// TestFileChain_Tampering: a line changed, taken out, put in or cut off is
// found by the running program and, but for the end, in files taken from
// the server too.
func TestFileChain_Tampering(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		do   func(lines []string) []string
		want string // of the running program with the seals
		away string // of the files alone, without them
	}{
		{"untouched", func(l []string) []string { return l }, "", ""},
		{"changed", func(l []string) []string {
			l[4] = strings.Replace(l[4], `"level":"low"`, `"level":"high"`, 1)
			return l
		}, "changed 5-0", "changed 5-0"},
		{"the last one changed", func(l []string) []string {
			l[8] = strings.Replace(l[8], `"level":"low"`, `"level":"high"`, 1)
			return l
		}, "changed 9-0", ""},
		{"taken out", func(l []string) []string { return slices.Delete(l, 4, 5) }, "missing 5-5", "missing 5-5"},
		{"the first one taken out", func(l []string) []string { return l[1:] }, "missing 1-1", ""},
		{"the end cut off", func(l []string) []string { return l[:7] }, "missing 8-0", ""},
		{"put in", func(l []string) []string { return slices.Insert(l, 4, `{"schema":"aldap.event.v1","event":"unlock"}`) }, "extra 5-0", "extra 5-0"},
		{"put at the end", func(l []string) []string { return append(l, `{"schema":"aldap.event.v1","event":"unlock"}`) }, "extra 10-0", "extra 10-0"},
		{"twice", func(l []string) []string { return slices.Insert(l, 4, l[3]) }, "extra 4-0", "extra 4-0"},
		{"two in turn", func(l []string) []string { l[3], l[4] = l[4], l[3]; return l }, "missing 4-4", "missing 4-4"},
		{"lost ones claimed", func(l []string) []string {
			l[4] = strings.Replace(l[4], `"chain":{"n":5,`, `"chain":{"n":5,"lost":3,`, 1)
			return l
		}, "changed 5-0", "changed 5-0"},
		{"one put in where others are lost", func(l []string) []string {
			// The seventh line names two lost ones: only a line that broke
			// off may stand before it.
			return slices.Insert(l, 6, `{"schema":"aldap.event.v1","event":"unlock"}`, `{"schema":"aldap.event.v1","event":"unlock"}`)
		}, "extra 7-0", "extra 7-0"},
		{"emptied", func([]string) []string { return []string{} }, "missing 1-9", ""},
		{"put in before a later beginning", func(l []string) []string {
			return append([]string{`{"schema":"aldap.event.v1","event":"unlock"}`}, l[3:]...)
		}, "missing 1-3", "extra 4-0"},
		{"all of it anew", func([]string) []string { return nil }, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "events.jsonl")
			s := fileOf(t, path, 1<<20, 3, false)
			writeRecs(t, s, 0, 6)
			half, _ := s.End()
			s.Lost(2)
			writeRecs(t, s, 6, 3)
			end, term := s.End()
			seals := sealsOf(t, s.SealName(), term, half, end)
			lines := tt.do(fileLines(t, path))
			if lines == nil {
				// Whoever may write the file may write it whole again.
				other := filepath.Join(t.TempDir(), "events.jsonl")
				again := fileOf(t, other, 1<<20, 3, false)
				writeRecs(t, again, 20, 9)
				lines = fileLines(t, other)
				putLines(t, path, lines)
				st, err := CheckFiles([]string{path}, nil)
				if err != nil || st.Bad != nil || st.Compared {
					t.Errorf("without seals: %+v, %v", st, err)
				}
				if st, err = CheckFiles([]string{path}, seals); err != nil || why(st.Bad) != "seal 1-6" || !st.Compared {
					t.Errorf("with the seals: %s, %v", why(st.Bad), err)
				}
				if st := fileChecked(t, s, seals); st.Bad == nil {
					t.Error("the running program takes another file for its own")
				}
				return
			}
			putLines(t, path, lines)
			s.mu.Lock()
			s.size = 1 << 20 // read all that is there
			s.mu.Unlock()
			if st := fileChecked(t, s, seals); why(st.Bad) != tt.want {
				t.Errorf("the running program: %q, want %q", why(st.Bad), tt.want)
			}
			st, err := CheckFiles([]string{path}, nil)
			if err != nil || why(st.Bad) != tt.away {
				t.Errorf("the file alone: %q, want %q, %v", why(st.Bad), tt.away, err)
			}
		})
	}
}

// TestFileChain_Rotated: a rotated file changed, emptied or deleted before
// its time is found; a file more than are kept may go.
func TestFileChain_Rotated(t *testing.T) {
	t.Parallel()
	const mb = 1 << 20
	long := strings.Repeat("x", 300<<10)
	for _, tt := range []struct {
		name string
		do   func(t *testing.T, path string)
		want string
	}{
		{"untouched", func(*testing.T, string) {}, ""},
		{"the oldest deleted", func(t *testing.T, path string) {
			t.Helper()
			remove(t, path+".2")
		}, "missing"},
		{"the one between deleted", func(t *testing.T, path string) {
			t.Helper()
			remove(t, path+".1")
		}, "missing"},
		{"the oldest cut to its last line", func(t *testing.T, path string) {
			t.Helper()
			lines := fileLines(t, path+".2")
			putLines(t, path+".2", lines[len(lines)-1:])
		}, "missing"},
		{"the oldest deleted as if by a rotation", func(t *testing.T, path string) {
			t.Helper()
			// The lines after it are written anew, so the chain holds; the
			// number of the files does not.
			remove(t, path+".2")
			lines := fileLines(t, path)
			lines[0] = strings.Replace(lines[0], `"first":7`, `"first":10`, 1)
			sum := sha256.Sum256([]byte(lines[0]))
			lines[1] = regexp.MustCompile(`"prev":"[0-9a-f]+"`).ReplaceAllString(lines[1], fmt.Sprintf(`"prev":"%x"`, sum))
			putLines(t, path, lines)
		}, "early"},
		{"changed", func(t *testing.T, path string) {
			t.Helper()
			lines := fileLines(t, path+".1")
			lines[0] = strings.Replace(lines[0], `"level":"low"`, `"level":"high"`, 1)
			putLines(t, path+".1", lines)
		}, "changed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "events.jsonl")
			s := fileOf(t, path, mb, 2, false)
			heads := make([]chain.Head, 0, 14)
			for i := range 14 { // three lines a file: five files, three kept
				r := rec(i)
				r.Data["fill"] = long
				if err := s.Write(context.Background(), []Record{r}); err != nil {
					t.Fatal(err)
				}
				h, _ := s.End()
				heads = append(heads, h)
			}
			// The lines of the last file came after the last seal, and the
			// program starts anew: it knows the end from the file alone.
			_ = s.Close()
			tt.do(t, path)
			s = fileOf(t, path, mb, 2, false)
			st := fileChecked(t, s, sealsOf(t, s.SealName(), "2x1", heads[:12]...))
			if got, _, _ := strings.Cut(why(st.Bad), " "); got != tt.want {
				t.Errorf("%q, want %q (%+v)", why(st.Bad), tt.want, st)
			}
		})
	}
}

// TestFileChain_AfterRestart: a program that starts knows the end of the
// chain from the file alone, so only the seals tell of a file written anew;
// files a smaller number of files deleted are no mismatch once more are
// kept.
func TestFileChain_AfterRestart(t *testing.T) {
	t.Parallel()
	path, other := filepath.Join(t.TempDir(), "events.jsonl"), filepath.Join(t.TempDir(), "events.jsonl")
	s, again := fileOf(t, path, 1<<20, 3, false), fileOf(t, other, 1<<20, 3, false)
	writeRecs(t, s, 0, 6)
	writeRecs(t, again, 20, 6)
	end, term := s.End()
	seals := sealsOf(t, s.SealName(), term, end)
	_ = s.Close()
	putLines(t, path, fileLines(t, other))
	s = fileOf(t, path, 1<<20, 3, false)
	if st := fileChecked(t, s, seals); why(st.Bad) != "seal 1-6" {
		t.Errorf("a file written anew: %q", why(st.Bad))
	}

	path = filepath.Join(t.TempDir(), "events.jsonl")
	s = fileOf(t, path, 1<<20, 1, false)
	for i := range 10 { // three lines a file, two files kept
		r := rec(i)
		r.Data["fill"] = strings.Repeat("x", 300<<10)
		if err := s.Write(context.Background(), []Record{r}); err != nil {
			t.Fatal(err)
		}
	}
	end, term = s.End()
	seals = sealsOf(t, s.SealName(), term, end)
	_ = s.Close()
	s = fileOf(t, path, 1<<20, 5, false)
	if st := fileChecked(t, s, seals); st.Bad != nil || st.First == 1 {
		t.Errorf("more files are kept now: %q, from %d on", why(st.Bad), st.First)
	}
	if st := fileChecked(t, s, sealsOf(t, s.SealName(), "5x1", end)); why(st.Bad) != "early 1-6" {
		t.Errorf("as many were kept before: %q", why(st.Bad))
	}
}

func remove(t *testing.T, name string) {
	t.Helper()
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
}

// TestFullFiles: files are deleted by a rotation only when as many as are
// kept are there, each full; the first line of the file naming a later
// start does not make it so.
func TestFullFiles(t *testing.T) {
	t.Parallel()
	const mb = 1 << 20
	same := make([][2]string, 3)
	days := [][2]string{{"2026-01-01", "2026-01-01"}, {"2026-01-02", "2026-01-02"}, {"2026-01-03", "2026-01-03"}}
	for _, tt := range []struct {
		name   string
		sizes  []int64
		firsts []int64
		dates  [][2]string
		terms  []string
		want   bool
	}{
		{"as many and full", []int64{mb, mb, 10}, []int64{9, 9, 9}, same, []string{"2x1"}, true},
		{"one short", []int64{mb, 10}, []int64{9, 9}, same, []string{"2x1"}, false},
		{"one not full", []int64{mb, 100, 10}, []int64{9, 9, 9}, same, []string{"2x1"}, false},
		{"fewer were kept once", []int64{mb, 10}, []int64{9, 9}, same, []string{"1x1", "5x1"}, true},
		{"smaller ones were kept once", []int64{mb, mb, 10}, []int64{9, 9, 9}, same, []string{"2x1", "2x9"}, true},
		{"larger ones now", []int64{mb, mb, 10}, []int64{9, 9, 9}, same, []string{"2x9"}, false},
		{"a term that is none", []int64{mb, mb, 10}, []int64{9, 9, 9}, same, []string{"many", "2x1"}, true},
		{"a file for every day, not full", []int64{mb, 100, 10}, []int64{9, 9, 9}, days, []string{"2x1d"}, true},
		{"one of the same day, not full", []int64{100, 100, 10}, []int64{9, 9, 9}, [][2]string{days[0], {days[0][0], days[0][1]}, days[2]}, []string{"2x1d"}, false},
		{"a file for every day, one short", []int64{100, 10}, []int64{9, 9}, days, []string{"2x1d"}, false},
		{"for every day once", []int64{100, 100, 10}, []int64{9, 9, 9}, days, []string{"2x1", "2x1d"}, true},
		{"never for every day", []int64{100, 100, 10}, []int64{9, 9, 9}, days, []string{"2x1"}, false},
	} {
		if got := fullFiles(tt.sizes, tt.firsts, tt.dates, tt.terms); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
	}
}

// TestFileChain_Lost: records that never reached the file are named by the
// next line and counted; a line whose write broke off is one of them.
func TestFileChain_Lost(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := fileOf(t, path, 1<<20, 3, false)
	writeRecs(t, s, 0, 2)
	s.Lost(3)
	s.Lost(0)
	writeRecs(t, s, 2, 2)
	if st := fileChecked(t, s, nil); st.Bad != nil || st.Lost != 3 || st.Records != 4 || s.Losses() != 3 {
		t.Fatalf("%+v, %d losses", st, s.Losses())
	}
	if lines := fileLines(t, path); !strings.Contains(lines[2], `"lost":3`) || strings.Contains(lines[3], "lost") {
		t.Errorf("%q", lines)
	}
	_ = s.Close()

	// The machine lost power in the middle of a line.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw[:len(raw)-20], 0o600); err != nil {
		t.Fatal(err)
	}
	s = fileOf(t, path, 1<<20, 3, false)
	writeRecs(t, s, 4, 2)
	st := fileChecked(t, s, nil)
	if st.Bad != nil || st.Lost != 4 || st.Last != 5 || s.Losses() != 1 {
		t.Errorf("after half a line: %+v, %s, %d losses", st, why(st.Bad), s.Losses())
	}
	if raw, err = os.ReadFile(path); err != nil || bytes.Count(raw, []byte("\n")) != 6 {
		t.Errorf("%v\n%s", err, raw)
	}
}

// TestFileChain_Older: the lines a version without the chain wrote stay and
// are counted; two of them after the chain began are no such lines.
func TestFileChain_Older(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	old := []string{string(rec(0).JSON()), string(rec(1).JSON())}
	putLines(t, path, old)
	s := fileOf(t, path, 1<<20, 3, false)
	writeRecs(t, s, 2, 2)
	if st := fileChecked(t, s, nil); st.Bad != nil || st.Older != 2 || st.Records != 2 || st.First != 1 {
		t.Fatalf("%+v, %s", st, why(st.Bad))
	}
	lines := fileLines(t, path)
	if lines[0] != old[0] || lines[1] != old[1] {
		t.Errorf("the older lines changed: %q", lines[:2])
	}
	st, err := CheckFiles([]string{path}, nil)
	if err != nil || st.Bad != nil || st.Older != 2 {
		t.Errorf("the file alone: %+v, %v", st, err)
	}
	if st, err := CheckFiles([]string{filepath.Join(t.TempDir(), "none")}, nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file that is not there: %+v, %v", st, err)
	}
	only := filepath.Join(t.TempDir(), "old.jsonl")
	putLines(t, only, old)
	if st, err := CheckFiles([]string{only}, nil); err != nil || st.Bad != nil || st.Records != 0 || st.Older != 2 {
		t.Errorf("older lines alone: %+v, %v", st, err)
	}
}

// TestFileChain_BrokenRotation: the program ended between the compressed
// copy and the deletion of the file; the lines are not there twice.
func TestFileChain_BrokenRotation(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := fileOf(t, path, 1<<20, 3, true)
	writeRecs(t, s, 0, 3)
	_ = s.Close()
	if err := gzipFile(path, path+".1.gz"); err != nil {
		t.Fatal(err)
	}
	s = fileOf(t, path, 1<<20, 3, true)
	writeRecs(t, s, 3, 2)
	if st := fileChecked(t, s, nil); st.Bad != nil || st.Records != 5 || st.Lost != 0 {
		t.Errorf("%+v, %s", st, why(st.Bad))
	}
	if lines := fileLines(t, path); len(lines) != 2 {
		t.Errorf("%d lines in the new file", len(lines))
	}
	_ = s.Close()

	// A copy that is not the file, or not all of it, deletes nothing.
	for name, do := range map[string]func(t *testing.T, path string){
		"other lines": func(t *testing.T, path string) {
			t.Helper()
			other := filepath.Join(t.TempDir(), "events.jsonl")
			writeRecs(t, fileOf(t, other, 1<<20, 3, true), 20, 3)
			if err := gzipFile(other, path+".1.gz"); err != nil {
				t.Fatal(err)
			}
		},
		"broken off": func(t *testing.T, path string) {
			t.Helper()
			if err := gzipFile(path, path+".1.gz"); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path+".1.gz", 60); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "events.jsonl")
			s := fileOf(t, path, 1<<20, 3, true)
			writeRecs(t, s, 0, 3)
			_ = s.Close()
			do(t, path)
			writeRecs(t, fileOf(t, path, 1<<20, 3, true), 3, 1)
			if lines := fileLines(t, path); len(lines) != 4 {
				t.Errorf("%d lines left in the file, want all four", len(lines))
			}
		})
	}
}

// TestFileChain_WhileChecked: no file is rotated under a check, and the
// lines written meanwhile are none of its business.
func TestFileChain_WhileChecked(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := fileOf(t, path, 2000, 4, true)
	// A check holds the files as they are; the next line after it rotates.
	s.mu.Lock()
	s.readers++
	s.mu.Unlock()
	writeRecs(t, s, 0, 20)
	if s.kept(1) != "" {
		t.Error("rotated under a check")
	}
	s.mu.Lock()
	s.readers--
	s.mu.Unlock()
	writeRecs(t, s, 20, 1)
	if s.kept(1) == "" {
		t.Error("not rotated after the check")
	}
	if fileChecked(t, s, nil); s.readers != 0 {
		t.Errorf("%d checks after the only one", s.readers)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 379 {
			_ = s.Write(context.Background(), []Record{rec(21 + i)})
		}
	}()
	for {
		if st := fileChecked(t, s, nil); st.Bad != nil {
			t.Fatalf("%+v, %s", st, why(st.Bad))
		}
		select {
		case <-done:
			if st := fileChecked(t, s, nil); st.Bad != nil || st.Last != 400 {
				t.Errorf("%+v, %s", st, why(st.Bad))
			}
			return
		default:
		}
	}
}

// TestFileChain_Stopped: a check ends when the program stops, and the file
// is rotated again after it.
func TestFileChain_Stopped(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := fileOf(t, path, 2000, 4, true)
	writeRecs(t, s, 0, 4)
	if _, err := s.Check(nil, func() bool { return true }); !errors.Is(err, chain.ErrStopped) {
		t.Errorf("stopped: %v", err)
	}
	writeRecs(t, s, 4, 20)
	if s.kept(1) == "" {
		t.Error("the file is not rotated after the check")
	}
}
