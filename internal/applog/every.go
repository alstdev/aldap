package applog

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// every is the least time between two lines of one kind of EveryMinute.
const every = time.Minute

// EveryMinute is log for the lines anybody can cause, however often (SPEC
// §49.4): a line of a kind is written at most once a minute, and the next one
// after that says in suppressed how many were left out. The kind of a line is
// its text, whatever its attributes are, so the text is a constant. A nil now
// is the clock of the system.
func EveryMinute(log *slog.Logger, now func() time.Time) *slog.Logger {
	if now == nil {
		now = time.Now
	}
	return slog.New(limited{h: log.Handler(), kinds: &kinds{now: now, seen: map[string]*kind{}}})
}

// limited hands the lines to h as its kinds allow. The loggers made of it
// share them.
type limited struct {
	h     slog.Handler
	kinds *kinds
}

// Enabled implements slog.Handler.
func (l limited) Enabled(ctx context.Context, level slog.Level) bool { return l.h.Enabled(ctx, level) }

// Handle implements slog.Handler.
func (l limited) Handle(ctx context.Context, r slog.Record) error {
	left, ok := l.kinds.take(r.Message)
	if !ok {
		return nil
	}
	if left > 0 {
		r = r.Clone()
		r.AddAttrs(slog.Int64("suppressed", left))
	}
	return l.h.Handle(ctx, r)
}

// WithAttrs implements slog.Handler.
func (l limited) WithAttrs(attrs []slog.Attr) slog.Handler {
	return limited{h: l.h.WithAttrs(attrs), kinds: l.kinds}
}

// WithGroup implements slog.Handler.
func (l limited) WithGroup(name string) slog.Handler {
	return limited{h: l.h.WithGroup(name), kinds: l.kinds}
}

// kinds are the lines written so far, by their text.
type kinds struct {
	now func() time.Time

	mu   sync.Mutex
	seen map[string]*kind
}

type kind struct {
	// at is the time of the last line; left counts those left out since.
	at   time.Time
	left int64
}

// take reports whether a line with the text may be written now, and how many
// were left out before it. A clock that was put back does not hold a line;
// the clock is read under the lock, so a line that came together with another
// one is not taken for such a clock.
func (k *kinds) take(text string) (left int64, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	last := k.seen[text]
	if last == nil {
		k.seen[text] = &kind{at: now}
		return 0, true
	}
	if past := now.Sub(last.at); past >= 0 && past < every {
		last.left++
		return 0, false
	}
	left = last.left
	last.at, last.left = now, 0
	return left, true
}
