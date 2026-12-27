// Package applog is the technical log of a process (SPEC §47.6). Its level
// and its form follow the settings in force while the process runs. Where
// the events are kept in the store, the log names no person, no DN of one
// and no address of a client: what a sign-in, a refusal or an action of an
// administrator says about people stands in its event, and conn_id finds
// the event of a line.
package applog

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
)

// Settings are what the log follows.
type Settings struct {
	Level slog.Level
	JSON  bool
	// People leaves the names of people and the addresses of clients in the
	// lines: only where the log is the only place that keeps them.
	People bool
}

// Log writes the lines of one process. The loggers made of its Handler
// follow every Set.
type Log struct {
	out  io.Writer
	wrap func(slog.Handler) slog.Handler
	cur  atomic.Pointer[slog.Handler]
}

// New is a log to out with the settings s. wrap, when set, adds other
// receivers of the lines, such as the system log.
func New(out io.Writer, s Settings, wrap func(slog.Handler) slog.Handler) *Log {
	l := &Log{out: out, wrap: wrap}
	l.Set(s)
	return l
}

// Set puts s in force for every logger of the log.
func (l *Log) Set(s Settings) {
	o := &slog.HandlerOptions{Level: s.Level}
	var h slog.Handler = slog.NewTextHandler(l.out, o)
	if s.JSON {
		h = slog.NewJSONHandler(l.out, o)
	}
	if l.wrap != nil {
		h = l.wrap(h)
	}
	h = cleaner{h: h, people: s.People}
	l.cur.Store(&h)
}

// Logger is a logger of the log.
func (l *Log) Logger() *slog.Logger { return slog.New(&follower{log: l}) }

// step adds the attributes or the group of a logger to a handler.
type step func(slog.Handler) slog.Handler

// follower hands the lines to the handler in force.
type follower struct {
	log   *Log
	steps []step
	// made is the handler in force with the steps.
	made atomic.Pointer[built]
}

type built struct {
	of *slog.Handler
	h  slog.Handler
}

func (f *follower) handler() slog.Handler {
	cur := f.log.cur.Load()
	if m := f.made.Load(); m != nil && m.of == cur {
		return m.h
	}
	h := *cur
	for _, s := range f.steps {
		h = s(h)
	}
	f.made.Store(&built{of: cur, h: h})
	return h
}

func (f *follower) with(s step) slog.Handler {
	return &follower{log: f.log, steps: append(f.steps[:len(f.steps):len(f.steps)], s)}
}

// Enabled implements slog.Handler.
func (f *follower) Enabled(ctx context.Context, l slog.Level) bool {
	return f.handler().Enabled(ctx, l)
}

// Handle implements slog.Handler.
func (f *follower) Handle(ctx context.Context, r slog.Record) error {
	return f.handler().Handle(ctx, r)
}

// WithAttrs implements slog.Handler.
func (f *follower) WithAttrs(attrs []slog.Attr) slog.Handler {
	return f.with(func(h slog.Handler) slog.Handler { return h.WithAttrs(attrs) })
}

// WithGroup implements slog.Handler.
func (f *follower) WithGroup(name string) slog.Handler {
	return f.with(func(h slog.Handler) slog.Handler { return h.WithGroup(name) })
}
