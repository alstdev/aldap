package events

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/config"
)

// slowSink is a sink whose writes wait until it is let go or its time ends.
type slowSink struct {
	memSink
	started chan struct{}
	gate    chan struct{}
	closed  chan struct{}
	// deaf ignores the end of its time.
	deaf bool
}

func newSlowSink() *slowSink {
	return &slowSink{started: make(chan struct{}, 1000), gate: make(chan struct{}), closed: make(chan struct{})}
}

func (s *slowSink) Write(ctx context.Context, batch []Record) error {
	s.started <- struct{}{}
	if s.deaf {
		ctx = context.Background()
	}
	select {
	case <-s.gate:
		return s.memSink.Write(ctx, batch)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *slowSink) Close() error {
	close(s.closed)
	return nil
}

func emitN(b *Bus, n int) {
	for i := range n {
		b.Emit(Event{Event: Search, Account: fmt.Sprintf("u%d", i)})
	}
}

func within(t *testing.T, limit time.Duration, what string, fn func()) time.Duration {
	t.Helper()
	start, done := time.Now(), make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s takes longer than %s", what, limit)
	}
	return time.Since(start)
}

// TestStage38f_ReplacedSink: a remote sink that is replaced gets what is
// queued for it in the background, within its time; a local one is waited
// for. What a sink had no time for counts as lost.
func TestStage38f_ReplacedSink(t *testing.T) {
	const n = 5
	t.Run("remote, answers later", func(t *testing.T) {
		b := NewBus(Options{Host: "h"})
		s := newSlowSink()
		b.AddSink(s, SinkOptions{Name: "siem", Remote: true})
		emitN(b, n)
		<-s.started
		within(t, 2*time.Second, "the change of the sinks", func() { b.SetSinks(nil) })
		close(s.gate)
		<-s.closed
		if got := s.count(); got != n || b.Dropped()["siem"] != 0 {
			t.Errorf("%d of %d records, lost %v", got, n, b.Dropped())
		}
	})
	t.Run("remote, never answers", func(t *testing.T) {
		b := NewBus(Options{Host: "h", Drain: 50 * time.Millisecond})
		s := newSlowSink()
		b.AddSink(s, SinkOptions{Name: "siem", Remote: true})
		emitN(b, n)
		<-s.started
		b.SetSinks(nil)
		<-s.closed
		waitFor(t, func() bool { return b.Dropped()["siem"] == n })
		waitFor(t, func() bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			return len(b.leaving) == 0 && b.dropped["siem"] == n
		})
	})
	t.Run("local", func(t *testing.T) {
		b := NewBus(Options{Host: "h"})
		s := newSlowSink()
		b.AddSink(s, SinkOptions{Name: "file"})
		emitN(b, n)
		<-s.started
		time.AfterFunc(100*time.Millisecond, func() { close(s.gate) })
		within(t, 5*time.Second, "the change of the sinks", func() { b.SetSinks(nil) })
		if got := s.count(); got != n {
			t.Errorf("%d of %d records before the next sink writes", got, n)
		}
	})
}

// TestStage38f_CloseIsBounded: the end of the bus waits for every sink, the
// ones replaced before too, no longer than Options.Drain together.
func TestStage38f_CloseIsBounded(t *testing.T) {
	const drain = 200 * time.Millisecond
	b := NewBus(Options{Host: "h", Drain: drain})
	before, dead, good, deaf := newSlowSink(), newSlowSink(), &memSink{}, newSlowSink()
	deaf.deaf = true
	defer close(deaf.gate)
	b.AddSink(before, SinkOptions{Name: "before", Remote: true})
	emitN(b, 3)
	<-before.started
	b.SetSinks([]SinkSpec{
		{Sink: dead, Options: SinkOptions{Name: "dead", Remote: true}},
		{Sink: good, Options: SinkOptions{Name: "good"}},
		{Sink: deaf, Options: SinkOptions{Name: "deaf", Remote: true}},
	})
	emitN(b, 4)
	<-dead.started
	<-deaf.started
	took := within(t, drain+closeGrace+2*time.Second, "Close", b.Close)
	if took < drain/2 {
		t.Errorf("Close gave the sinks %s only", took)
	}
	if got := b.Dropped(); got["dead"] != 4+3 || got["before"] != 3 || got["good"] != 0 {
		t.Errorf("lost %v", got) // the first sinks get the records of before
	}
	if got := good.count(); got != 4+3 {
		t.Errorf("the sink that answers has %d records", got)
	}
}

// TestStage38f_DeadWebhook: a receiver that answers 503, the settings of the
// product and a full queue: the end of the bus takes the time it has, not
// the time of every attempt, and every record counts as lost.
func TestStage38f_DeadWebhook(t *testing.T) {
	var posts atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	b := NewBus(Options{Host: "h", Drain: 300 * time.Millisecond})
	w := config.DefaultWebhook()
	w.Name, w.URL = "siem", srv.URL
	if err := b.Configure(config.Events{Webhooks: []config.Webhook{w}}, ConfigureOptions{}); err != nil {
		t.Fatal(err)
	}
	if !b.sinks[0].o.Remote {
		t.Error("a webhook is taken for a local sink")
	}
	n := w.QueueSize + 500
	emitN(b, n)
	waitFor(t, func() bool { return posts.Load() > 0 })
	within(t, 3*time.Second, "Close", b.Close)
	if got := b.Dropped()["siem"]; got != uint64(n) {
		t.Errorf("lost %d of %d records", got, n)
	}
}

// TestStage38f_FlushBarrier: a full queue makes room at the cost of the
// oldest records, never of a caller of Flush.
func TestStage38f_FlushBarrier(t *testing.T) {
	b := NewBus(Options{Host: "h", Drain: 30 * time.Second})
	s := newSlowSink()
	b.AddSink(s, SinkOptions{Name: "s", QueueSize: 2})
	emitN(b, 1)
	<-s.started // the first record is with the sink, the queue is empty
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		b.Flush()
	}()
	r := b.sinks[0]
	waitFor(t, func() bool { return len(r.ch) == 1 })
	emitN(b, 4) // the barrier leaves the queue
	select {
	case <-flushed:
		t.Fatal("Flush returned before the record was written")
	case <-time.After(100 * time.Millisecond):
	}
	close(s.gate)
	select {
	case <-flushed:
	case <-time.After(5 * time.Second):
		t.Fatal("Flush does not return")
	}
	if got := s.count(); got < 1 {
		t.Error("Flush returned before the write")
	}
	b.Close()
	if got := b.Dropped()["s"]; got != 2 {
		t.Errorf("lost %d records, the barrier must not count", got)
	}
}

// TestStage38f_FlushIsBounded: Flush gives up on a sink that does not write,
// with an empty and with a full queue; FlushLocal does not ask a remote one.
func TestStage38f_FlushIsBounded(t *testing.T) {
	for name, n := range map[string]int{"empty queue": 1, "full queue": 3} {
		t.Run(name, func(t *testing.T) {
			b := NewBus(Options{Host: "h", Drain: 300 * time.Millisecond})
			dead, good := newSlowSink(), &memSink{}
			b.AddSink(dead, SinkOptions{Name: "dead", QueueSize: 2, Remote: true})
			b.AddSink(good, SinkOptions{Name: "good"})
			emitN(b, 1)
			<-dead.started
			emitN(b, n-1)
			if took := within(t, 5*time.Second, "FlushLocal", b.FlushLocal); took > 250*time.Millisecond {
				t.Errorf("FlushLocal waited %s", took)
			}
			if got := good.count(); got != n {
				t.Errorf("FlushLocal: %d of %d records in the local sink", got, n)
			}
			emitN(b, 1)
			within(t, 5*time.Second, "Flush", b.Flush)
			if got := good.count(); got != n+1 {
				t.Errorf("Flush: %d of %d records in the local sink", got, n+1)
			}
			b.Close()
		})
	}
}

// TestStage38f_BlockEnds: on_overflow = "block" waits for room; once the
// process stops nothing does.
func TestStage38f_BlockEnds(t *testing.T) {
	b := NewBus(Options{Host: "h", Drain: 50 * time.Millisecond})
	s := newSlowSink()
	b.AddSink(s, SinkOptions{Name: "s", QueueSize: 1, OnOverflow: "block", Remote: true})
	emitN(b, 1)
	<-s.started
	emitN(b, 1)
	waits := make(chan struct{})
	go func() {
		defer close(waits)
		emitN(b, 1)
	}()
	select {
	case <-waits:
		t.Fatal("a full queue does not hold the producer")
	case <-time.After(50 * time.Millisecond):
	}
	b.Ending()
	b.Ending()
	select {
	case <-waits:
	case <-time.After(5 * time.Second):
		t.Fatal("the producer waits although the process stops")
	}
	within(t, 2*time.Second, "an event of the stop", func() { emitN(b, 1) })
	b.Close()
}

// TestStage38f_BlockReplaced: a producer that waits for room does not hold
// the end of the sink it waits for.
func TestStage38f_BlockReplaced(t *testing.T) {
	b := NewBus(Options{Host: "h", Drain: 100 * time.Millisecond})
	s := newSlowSink()
	b.AddSink(s, SinkOptions{Name: "s", QueueSize: 1, OnOverflow: "block", Remote: true})
	emitN(b, 1)
	<-s.started
	emitN(b, 1)
	var wg sync.WaitGroup
	wg.Go(func() { emitN(b, 1) })
	time.Sleep(20 * time.Millisecond)
	b.SetSinks(nil)
	within(t, 5*time.Second, "the producer", wg.Wait)
	<-s.closed
	waitFor(t, func() bool { return b.Dropped()["s"] == 3 })
}

// TestStage38f_DeafSink: a sink that does not heed the end of its time holds
// neither a producer that waits for room nor gets a record after it.
func TestStage38f_DeafSink(t *testing.T) {
	b := NewBus(Options{Host: "h", Drain: 50 * time.Millisecond})
	s := newSlowSink()
	s.deaf = true
	b.AddSink(s, SinkOptions{Name: "s", QueueSize: 1, OnOverflow: "block", Remote: true})
	emitN(b, 1)
	<-s.started
	emitN(b, 1)
	var wg sync.WaitGroup
	wg.Go(func() { emitN(b, 1) })
	r := b.sinks[0]
	waitFor(t, func() bool { return len(r.ch) == 1 })
	time.Sleep(20 * time.Millisecond) // the producer waits
	b.SetSinks(nil)
	within(t, 5*time.Second, "the producer", wg.Wait)
	<-r.ctx.Done()
	close(s.gate)
	<-s.closed
	if n, lost := s.count(), b.Dropped()["s"]; n != 1 || lost != 2 {
		t.Errorf("%d records written, %d lost; the time ended during the first", n, lost)
	}
}

// TestStage38f_PreparedSettings: settings that are not applied change
// nothing and leave the file of events open for the bus; applied, they are
// in force.
func TestStage38f_PreparedSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	b := NewBus(Options{Host: "h"})
	cfg := config.Events{BufferSize: 10, File: config.FileSink{Enabled: true, Path: path, MaxSizeMB: 1, MaxFiles: 2}}
	if err := b.Configure(cfg, ConfigureOptions{}); err != nil {
		t.Fatal(err)
	}
	file := b.File()
	next := cfg
	next.Exclude = []string{Search}
	next.BufferSize = 20
	next.File.MaxFiles = 7
	s, err := b.Prepare(next, ConfigureOptions{})
	if err != nil {
		t.Fatal(err)
	}
	s.Discard()
	s.Discard()
	b.Apply(s) // given up: nothing
	if !b.Accepts(Search) || b.limit != 10 || b.File() != file || file.MaxFiles != 2 || file.uses != 1 {
		t.Errorf("after settings given up: accepts %v, buffer %d, files %d, uses %d", b.Accepts(Search), b.limit, file.MaxFiles, file.uses)
	}
	emitN(b, 1)
	b.Flush()
	if raw, err := os.ReadFile(path); err != nil || strings.Count(string(raw), "\n") != 1 {
		t.Errorf("the file of events: %q, %v", raw, err)
	}
	if s, err = b.Prepare(next, ConfigureOptions{}); err != nil {
		t.Fatal(err)
	}
	if !b.Accepts(Search) {
		t.Error("in force before Apply")
	}
	b.Apply(s)
	s.Discard() // in force: stays
	if b.Accepts(Search) || b.limit != 20 || b.File() != file || file.MaxFiles != 7 || file.uses != 1 || file.f == nil {
		t.Errorf("after Apply: accepts %v, buffer %d, files %d, uses %d", b.Accepts(Search), b.limit, file.MaxFiles, file.uses)
	}
	b.Close()
	var none *Settings
	none.Discard()
}

// TestStage38f_PartialWrite: of a batch a sink wrote in part only the rest
// counts as lost.
func TestStage38f_PartialWrite(t *testing.T) {
	b := NewBus(Options{Host: "h"})
	b.AddSink(partialSink{}, SinkOptions{Name: "s", BatchSize: 5, BatchInterval: time.Minute})
	emitN(b, 5)
	b.Close()
	if got := b.Dropped()["s"]; got != 3 {
		t.Errorf("lost %d records of 5, 2 were written", got)
	}
}

type partialSink struct{}

func (partialSink) Write(context.Context, []Record) error {
	return &PartialError{Written: 2, Err: errors.New("gone")}
}
func (partialSink) Close() error { return nil }

// TestStage38f_RemoteSinks: what delivers over the network is a remote sink,
// and what writes here is not.
func TestStage38f_RemoteSinks(t *testing.T) {
	cfg := config.Events{
		BufferSize: 10,
		Stdout:     config.StdoutSink{Enabled: true},
		File:       config.FileSink{Enabled: true, Path: filepath.Join(t.TempDir(), "events.jsonl"), MaxSizeMB: 1, MaxFiles: 2},
		Syslog:     config.SyslogSink{Enabled: true, Network: "udp", Address: "127.0.0.1:9", Facility: "auth"},
		Webhooks:   []config.Webhook{{Name: "siem", URL: "https://siem.example.org/"}},
	}
	b := NewBus(Options{Host: "h"})
	defer b.Close()
	if err := b.Configure(cfg, ConfigureOptions{Stdout: io.Discard}); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range b.sinks {
		got[r.o.Name] = r.o.Remote
	}
	if want := map[string]bool{"stdout": false, "file": false, "syslog": true, "siem": true}; !maps.Equal(got, want) {
		t.Errorf("remote sinks: %v", got)
	}
}

// TestStage38f_SyslogOutOfTime: syslog stops between two records once its
// time is over, and says how many it wrote.
func TestStage38f_SyslogOutOfTime(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := (&SyslogSink{Network: "udp"}).Write(ctx, []Record{{}, {}})
	if p := (*PartialError)(nil); !errors.As(err, &p) || p.Written != 0 || !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}
