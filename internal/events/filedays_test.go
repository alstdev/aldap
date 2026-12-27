package events

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/config"
)

var fileDay = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

// onDay is the record i of n days after fileDay.
func onDay(n, i int) Record {
	at := fileDay.AddDate(0, 0, n).Add(time.Duration(i) * time.Second)
	return newRecord(Event{Event: BindOK, Data: map[string]any{"i": i}}, at, fmt.Sprintf("%d-%d", n, i), uint64(i), "h")
}

func writeDay(t *testing.T, s *FileSink, day, n int) {
	t.Helper()
	for i := range n {
		if err := s.Write(context.Background(), []Record{onDay(day, i)}); err != nil {
			t.Fatal(err)
		}
	}
}

// filesOf names the files there are, the newest first.
func filesOf(s *FileSink) []string {
	out := []string{filepath.Base(s.Path)}
	for i := 1; s.kept(i) != ""; i++ {
		out = append(out, filepath.Base(s.kept(i)))
	}
	return out
}

func noteOf(id string, at time.Time) func(int) Record {
	return func(n int) Record {
		return newRecord(Event{Event: DataDeleted, Level: LevelMedium, Data: map[string]any{"kind": "events_file", "count": n, "rule": "r"}}, at, id, 1, "h")
	}
}

// TestFileDays: a file for every day; a file goes once every event of it is
// older than the term, also without a new event; the chain goes on over the
// changes of files, a restart included, and a check with the seals finds
// nothing.
func TestFileDays(t *testing.T) {
	t.Parallel()
	for _, compress := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "events.jsonl")
		var days atomic.Int64
		days.Store(2)
		term := func() int { return int(days.Load()) }
		s := fileOf(t, path, 1<<20, 10, compress)
		s.KeepDays(term)
		seen := make([]string, 0, 3)
		for day := range 3 {
			writeDay(t, s, day, 3)
			seen = append(seen, strings.Join(filesOf(s), " "))
		}
		if got := len(filesOf(s)); got != 3 {
			t.Fatalf("compress = %v: files %q, want one for each of three days", compress, seen)
		}
		head, seal := s.End()
		seals := sealsOf(t, s.SealName(), seal, head)

		// The first event of the fourth day: the first day is past the term.
		writeDay(t, s, 3, 1)
		if got := len(filesOf(s)); got != 3 {
			t.Errorf("compress = %v: %d files on the fourth day, want 3", compress, got)
		}
		if st := fileChecked(t, s, seals); st.Bad != nil || st.First != 4 || st.Last != 10 {
			t.Errorf("compress = %v: %q, lines %d-%d, want 4-10", compress, why(st.Bad), st.First, st.Last)
		}
		_ = s.Close()
		s = fileOf(t, path, 1<<20, 10, compress)
		s.KeepDays(term)
		writeDay(t, s, 3, 1)
		if got := len(filesOf(s)); got != 3 {
			t.Errorf("compress = %v: a restart within the day: %d files, want 3", compress, got)
		}

		// No event for a week: everything goes, and the first line says so.
		if err := s.Tidy(fileDay.AddDate(0, 0, 10), noteOf("gone", fileDay.AddDate(0, 0, 10))); err != nil {
			t.Fatal(err)
		}
		lines := fileLines(t, path)
		if got := filesOf(s); len(got) != 1 || len(lines) != 1 || !strings.Contains(lines[0], `"count":3`) {
			t.Errorf("compress = %v: %q with %q, want one file with the deletion of 3", compress, got, lines)
		}
		if st := fileChecked(t, s, seals); st.Bad != nil || st.First != 12 {
			t.Errorf("compress = %v: %q from %d on, want 12", compress, why(st.Bad), st.First)
		}
		// The event of the deletion comes from the bus too.
		r := noteOf("gone", fileDay.AddDate(0, 0, 10))(3)
		if err := s.Write(context.Background(), []Record{r}); err != nil || len(fileLines(t, path)) != 1 {
			t.Errorf("compress = %v: the event of the deletion is there twice (%v)", compress, err)
		}
		_ = s.Close()
		s = fileOf(t, path, 1<<20, 10, compress)
		s.KeepDays(term)
		writeDay(t, s, 11, 2)
		if st := fileChecked(t, s, seals); st.Bad != nil || st.First != 12 || st.Last != 14 {
			t.Errorf("compress = %v: after a restart %q, lines %d-%d, want 12-14", compress, why(st.Bad), st.First, st.Last)
		}

		// A term that is not known deletes nothing, a shorter one does.
		days.Store(-1)
		writeDay(t, s, 60, 1)
		before := len(filesOf(s))
		days.Store(0)
		calls := 0
		if err := s.Tidy(fileDay.AddDate(0, 0, 60), func(n int) Record { calls = n; return noteOf("x", fileDay.AddDate(0, 0, 60))(n) }); err != nil {
			t.Fatal(err)
		}
		if before != 3 || len(filesOf(s)) != 2 || calls != 2 {
			t.Errorf("compress = %v: %d files with an unknown term, then %q, %d told; want 3, today's two, 2", compress, before, filesOf(s), calls)
		}
		if st := fileChecked(t, s, seals); st.Bad != nil {
			t.Errorf("compress = %v: a shorter term: %q", compress, why(st.Bad))
		}
		_ = s.Close()
	}
}

// TestFileDays_Bounds: max_size_mb and max_files stay the upper bound, and a
// file deleted by hand is still found.
func TestFileDays_Bounds(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s := fileOf(t, path, 700, 2, false)
	s.KeepDays(func() int { return 365 })
	for day := range 3 {
		writeDay(t, s, day, 6)
	}
	if got := filesOf(s); len(got) != 3 {
		t.Fatalf("files %q, want the current one and max_files", got)
	}
	for i, l := range fileLines(t, path) {
		if i == 0 && !strings.Contains(l, `"first":`) {
			t.Errorf("the first line does not name the oldest one kept: %s", l)
		}
	}

	s = fileOf(t, filepath.Join(t.TempDir(), "events.jsonl"), 1<<20, 2, false)
	s.KeepDays(func() int { return 365 })
	for day := range 5 {
		writeDay(t, s, day, 2)
	}
	head, seal := s.End()
	seals := sealsOf(t, s.SealName(), seal, head)
	if st := fileChecked(t, s, seals); st.Bad != nil || st.First != 5 {
		t.Errorf("max_files with days: %q from %d on, want 5", why(st.Bad), st.First)
	}
	remove(t, s.kept(2))
	if st := fileChecked(t, s, seals); st.Bad == nil {
		t.Error("a file deleted by hand is not found")
	}
}

// TestFileDays_BySize: without a term the days do not matter.
func TestFileDays_BySize(t *testing.T) {
	t.Parallel()
	s := fileOf(t, filepath.Join(t.TempDir(), "events.jsonl"), 1<<20, 2, false)
	for day := range 5 {
		writeDay(t, s, day, 2)
	}
	if err := s.Tidy(fileDay.AddDate(9, 0, 0), noteOf("x", fileDay)); err != nil {
		t.Fatal(err)
	}
	if got := filesOf(s); len(got) != 1 {
		t.Errorf("files %q, want one", got)
	}
	if _, seal := s.End(); seal != "2x1" {
		t.Errorf("term of the seal %q", seal)
	}
}

// TestTidyFile: the deletion is one event of the bus, and one line of the
// file; without a file, nothing.
func TestTidyFile(t *testing.T) {
	t.Parallel()
	now := fileDay
	b := NewBus(Options{Now: func() time.Time { return now }})
	t.Cleanup(b.Close)
	e := func(n int) Event {
		return Event{Event: DataDeleted, Level: LevelMedium, Data: map[string]any{"kind": "events_file", "count": n, "rule": "r"}}
	}
	if err := b.TidyFile(now, e); err != nil {
		t.Fatal(err)
	}
	var cfg config.Events
	cfg.File.Enabled, cfg.File.Path = true, filepath.Join(t.TempDir(), "events.jsonl")
	cfg.File.MaxSizeMB, cfg.File.MaxFiles = 1, 3
	if err := b.Configure(cfg, ConfigureOptions{FileDays: func() int { return 1 }}); err != nil {
		t.Fatal(err)
	}
	b.Emit(Event{Event: BindOK})
	b.Flush()
	now = now.AddDate(0, 0, 5)
	for range 2 {
		if err := b.TidyFile(now, e); err != nil {
			t.Fatal(err)
		}
	}
	b.Flush()
	if got := b.Last(10); len(got) != 2 || got[1].Event != DataDeleted || got[1].Data["count"] != 1 {
		t.Errorf("events %+v, want the sign-in and one deletion", got)
	}
	if lines := fileLines(t, cfg.File.Path); len(lines) != 1 || !strings.Contains(lines[0], DataDeleted) {
		t.Errorf("lines %q, want the deletion alone", lines)
	}
}
