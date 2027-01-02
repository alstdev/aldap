package applog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// everyLog is a log of EveryMinute with a clock the test moves.
type everyLog struct {
	*slog.Logger
	out *bytes.Buffer
	now time.Time
}

func newEveryLog(s Settings) *everyLog {
	e := &everyLog{out: &bytes.Buffer{}, now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)}
	s.JSON = true
	e.Logger = EveryMinute(New(e.out, s, nil).Logger(), func() time.Time { return e.now })
	return e
}

// take returns the lines written since the last call.
func (e *everyLog) take(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(e.out.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		out = append(out, m)
	}
	e.out.Reset()
	return out
}

// TestEveryMinute_OneLineAMinute: the first line of a text at once, one a
// minute after it, and the next one says exactly how many were left out
// (SPEC §49.4).
func TestEveryMinute_OneLineAMinute(t *testing.T) {
	t.Parallel()
	e := newEveryLog(Settings{})
	start := e.now
	for _, step := range []struct {
		at         time.Duration
		times      int
		lines      int
		suppressed any
	}{
		{0, 1000, 1, nil},
		{59*time.Second + 999*time.Millisecond, 3, 0, nil},
		{time.Minute, 2, 1, float64(1002)},
		{119 * time.Second, 1, 0, nil},
		{2 * time.Minute, 1, 1, float64(2)},
		{3 * time.Minute, 1, 1, nil},
		{time.Hour, 1, 1, nil},
	} {
		e.now = start.Add(step.at)
		for i := range step.times {
			e.Warn("refused", "n", i)
		}
		got := e.take(t)
		if len(got) != step.lines {
			t.Fatalf("after %v: %d lines, want %d", step.at, len(got), step.lines)
		}
		if step.lines == 1 && (got[0]["suppressed"] != step.suppressed || got[0]["n"] != float64(0)) {
			t.Errorf("after %v: %v, want the first line with suppressed = %v", step.at, got[0], step.suppressed)
		}
	}
}

// TestEveryMinute_Kinds: the text is the kind. Another text has a minute of
// its own, another cause or a logger made of this one has not.
func TestEveryMinute_Kinds(t *testing.T) {
	t.Parallel()
	e := newEveryLog(Settings{})
	e.Warn("one", "err", "refused")
	e.Warn("one", "err", "timeout")
	e.Error("one")
	e.With("page", "p").Warn("one")
	e.WithGroup("g").Warn("one", "n", 1)
	e.Warn("two")
	if got := e.take(t); len(got) != 2 || got[0]["err"] != "refused" || got[1]["msg"] != "two" {
		t.Fatalf("lines: %v", got)
	}
	e.now = e.now.Add(time.Minute)
	e.With("page", "p").Warn("one")
	if got := e.take(t); len(got) != 1 || got[0]["suppressed"] != float64(4) || got[0]["page"] != "p" {
		t.Fatalf("after a minute: %v", got)
	}
}

// TestEveryMinute_Level: a line below the level of the log is neither
// written nor counted.
func TestEveryMinute_Level(t *testing.T) {
	t.Parallel()
	e := newEveryLog(Settings{Level: slog.LevelWarn})
	e.Info("seen")
	e.Info("seen")
	e.Warn("seen")
	if got := e.take(t); len(got) != 1 || got[0]["suppressed"] != nil {
		t.Fatalf("lines: %v", got)
	}
}

// TestEveryMinute_People: the line goes through the log it was made of, so
// it names no address of a client (SPEC §47.6).
func TestEveryMinute_People(t *testing.T) {
	t.Parallel()
	e := newEveryLog(Settings{})
	e.Warn("refused", "client", "192.0.2.7", "peer", "192.0.2.8")
	if out := e.out.String(); !strings.Contains(out, "refused") || strings.Contains(out, "192.0.2.") {
		t.Errorf("the line: %s", out)
	}
}

// TestEveryMinute_ClockBack: a clock that was put back holds no line until
// it catches up.
func TestEveryMinute_ClockBack(t *testing.T) {
	t.Parallel()
	e := newEveryLog(Settings{})
	e.Warn("refused")
	e.now = e.now.Add(-24 * time.Hour)
	e.Warn("refused")
	e.Warn("refused")
	if got := e.take(t); len(got) != 2 {
		t.Fatalf("%d lines, want 2", len(got))
	}
	e.now = e.now.Add(time.Minute)
	e.Warn("refused")
	if got := e.take(t); len(got) != 1 || got[0]["suppressed"] != float64(1) {
		t.Fatalf("a minute later: %v", got)
	}
}

// TestEveryMinute_ClockRead is TESTING.md 692: of two lines that come together
// one is written, whichever of them reads the clock first.
func TestEveryMinute_ClockRead(t *testing.T) {
	t.Parallel()
	out := &bytes.Buffer{}
	start := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	reads := 0
	read, goOn := make(chan struct{}), make(chan struct{})
	quiet := EveryMinute(slog.New(slog.NewTextHandler(out, nil)), func() time.Time {
		mu.Lock()
		reads++
		n := reads
		mu.Unlock()
		if n == 1 { // the earlier time is slow to come back
			close(read)
			<-goOn
		}
		return start.Add(time.Duration(n) * time.Millisecond)
	})
	var wg sync.WaitGroup
	wg.Go(func() { quiet.Warn("refused") })
	<-read
	second := make(chan struct{})
	wg.Go(func() { quiet.Warn("refused"); close(second) })
	// With the clock outside the lock the second line is written here, and
	// the first one comes with a time before it.
	select {
	case <-second:
	case <-time.After(100 * time.Millisecond):
	}
	close(goOn)
	wg.Wait()
	if n := strings.Count(out.String(), "refused"); n != 1 {
		t.Errorf("%d lines, want 1:\n%s", n, out)
	}
}

// TestEveryMinute_Together: requests that come together lose no count, and
// the clock of the system is the default one.
func TestEveryMinute_Together(t *testing.T) {
	t.Parallel()
	out := &bytes.Buffer{}
	quiet := EveryMinute(slog.New(slog.NewTextHandler(out, nil)), nil)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			for range 20 {
				quiet.Warn("refused")
			}
		})
	}
	wg.Wait()
	if n := strings.Count(out.String(), "refused"); n != 1 {
		t.Fatalf("%d lines, want 1", n)
	}
	if left := quiet.Handler().(limited).kinds.seen["refused"].left; left != 999 {
		t.Errorf("%d left out, want 999", left)
	}
}
