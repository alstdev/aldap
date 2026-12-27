package events

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// stuckSink takes nothing until it is let go.
type stuckSink struct {
	free chan struct{}
	mu   sync.Mutex
	got  int
}

func (s *stuckSink) Write(ctx context.Context, batch []Record) error {
	select {
	case <-s.free:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got += len(batch)
	return nil
}

func (s *stuckSink) Close() error { return nil }

// TestQueue_Bytes: the queue of a receiver that does not answer has a bound
// in bytes, whatever the size of the records; what is above it is dropped or
// waits, and nothing is counted twice.
func TestQueue_Bytes(t *testing.T) {
	long := strings.Repeat("x", 15<<10)
	const records, queue = 1200, 2000 // four times what the bound has room for
	if most := RoomOf(10000); most > 21<<20 {
		t.Errorf("a queue of 10000 records takes up to %d bytes", most)
	}
	for _, overflow := range []string{"drop_oldest", "block"} {
		t.Run(overflow, func(t *testing.T) {
			b := NewBus(Options{Host: "h", BufferSize: 16})
			sink := &stuckSink{free: make(chan struct{})}
			b.AddSink(sink, SinkOptions{Name: "s", QueueSize: queue, OnOverflow: overflow})
			r := b.sinks[0]
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					for range records / 4 {
						b.Emit(Event{Event: AdminAction, Data: map[string]any{"note": long}})
					}
				})
			}
			full := func() bool {
				// Every producer may have one record on its way.
				return r.bytes.Load() > r.most-20<<10
			}
			for end := time.Now().Add(20 * time.Second); !full(); time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("the queue holds %d bytes of %d", r.bytes.Load(), r.most)
				}
			}
			if n := r.bytes.Load(); n > r.most+4*20<<10 || r.most != int64(RoomOf(queue)) {
				t.Errorf("the queue holds %d bytes of %d", n, r.most)
			}
			if overflow != "block" {
				wg.Wait() // nobody waits: every record above the bound is lost by now
			}
			close(sink.free)
			wg.Wait()
			b.Flush()
			sink.mu.Lock()
			got := sink.got
			sink.mu.Unlock()
			if lost := int(r.dropped.Load()); got+lost != records || overflow == "block" && lost > 0 || overflow != "block" && lost == 0 {
				t.Errorf("%d records delivered, %d lost", got, lost)
			}
			if n := r.bytes.Load(); n != 0 {
				t.Errorf("an empty queue holds %d bytes", n)
			}
			b.Close()
		})
	}
}

// TestSubscription_Bytes: the queue of a reader in the process that lags has
// a bound in bytes too, and room again once it read.
func TestSubscription_Bytes(t *testing.T) {
	b := NewBus(Options{Host: "h", BufferSize: 16})
	defer b.Close()
	const queue, records = 2048, 1000
	s := b.Subscribe(queue)
	defer s.Close()
	long := strings.Repeat("x", 15<<10)
	emit := func(n int) {
		for range n {
			b.Emit(Event{Event: AdminAction, Data: map[string]any{"note": long}})
		}
	}
	emit(records)
	held := len(s.C)
	if s.bytes > RoomOf(queue) || held < 200 || held+int(s.Dropped()) != records {
		t.Fatalf("%d records of %d bytes are queued, %d dropped", held, s.bytes, s.Dropped())
	}
	for range 100 {
		<-s.C
	}
	emit(100)
	if n := len(s.C); n != held {
		t.Errorf("after 100 records were read: %d queued, before %d", n, held)
	}
}

// TestBus_Follow: a reader that comes later gets what the bus holds already.
func TestBus_Follow(t *testing.T) {
	b := NewBus(Options{Host: "h"})
	defer b.Close()
	b.Emit(Event{Event: StoreUnlocked})
	b.Emit(Event{Event: BindOK, Account: "alice"})
	s, before := b.Follow(8, StoreUnlocked, Startup)
	defer s.Close()
	b.Emit(Event{Event: Startup})
	if len(before) != 1 || before[0].Event != StoreUnlocked || len(s.C) != 1 {
		t.Errorf("before: %+v, then %d", before, len(s.C))
	}
}
