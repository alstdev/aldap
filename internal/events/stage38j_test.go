package events

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/config"
)

// lineLog is a log the tests read.
type lineLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lineLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lineLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// TestReceiver_ClosedGetsNoQueue is TESTING.md 640: what is queued for a
// receiver of events is discarded once its settings do not say where it keeps
// the data of people; the refusals count it and the log of the server tells
// the number.
func TestReceiver_ClosedGetsNoQueue(t *testing.T) {
	t.Parallel()
	const n = 5
	// closed are the sinks of the configuration that closes the receiver.
	closed := func(table, name string, refused *atomic.Uint64) []SinkSpec {
		return []SinkSpec{{Sink: nowhere{}, Options: SinkOptions{Name: name, Table: table, QueueSize: 1, Refused: func() { refused.Add(1) }}}}
	}
	for _, tt := range []struct {
		name string
		next func(refused *atomic.Uint64) [][]SinkSpec
		// got tells that the receiver keeps its queue.
		got bool
	}{
		{"closed", func(c *atomic.Uint64) [][]SinkSpec { return [][]SinkSpec{closed("events.webhook", "siem", c)} }, false},
		{"taken out, then closed", func(c *atomic.Uint64) [][]SinkSpec {
			return [][]SinkSpec{nil, closed("events.webhook", "siem", c)}
		}, false},
		{"another webhook is closed", func(c *atomic.Uint64) [][]SinkSpec { return [][]SinkSpec{closed("events.webhook", "other", c)} }, true},
		{"the log server of this name is closed", func(c *atomic.Uint64) [][]SinkSpec { return [][]SinkSpec{closed("events.syslog", "siem", c)} }, true},
		{"taken out", func(*atomic.Uint64) [][]SinkSpec { return [][]SinkSpec{nil} }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			log := &lineLog{}
			b := NewBus(Options{Host: "h", Logger: slog.New(slog.NewTextHandler(log, nil))})
			s := newSlowSink()
			b.SetSinks([]SinkSpec{{Sink: s, Options: SinkOptions{Name: "siem", Table: "events.webhook", Remote: true}}})
			emitN(b, n)
			<-s.started
			var refused atomic.Uint64
			for _, next := range tt.next(&refused) {
				within(t, 5*time.Second, "the change of the sinks", func() { b.SetSinks(next) })
			}
			if tt.got {
				close(s.gate)
			}
			<-s.closed
			told := strings.Contains(log.String(), "sink=siem records=5")
			if tt.got {
				if got := s.count(); got != n || refused.Load() != 0 || told {
					t.Errorf("%d of %d records, %d refused: %s", got, n, refused.Load(), log)
				}
				return
			}
			if got := s.count(); got != 0 || refused.Load() != n || b.Dropped()["siem"] != n || !told {
				t.Errorf("%d records, %d of %d refused, lost %v: %s", got, refused.Load(), n, b.Dropped(), log)
			}
			if strings.Contains(log.String(), "u1") {
				t.Errorf("the log has an event: %s", log)
			}
		})
	}
}

// TestReceiver_ClosedWebhook: the receiver answers that it is busy while the
// events gather; after it is closed it answers again and gets none of them.
// The end of the core gives an open receiver its queue, as before.
func TestReceiver_ClosedWebhook(t *testing.T) {
	t.Parallel()
	for _, closes := range []bool{true, false} {
		t.Run(fmt.Sprintf("closed %v", closes), func(t *testing.T) {
			t.Parallel()
			var busy atomic.Bool
			var calls, got atomic.Int64
			busy.Store(true)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if calls.Add(1); busy.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				got.Add(int64(bytes.Count(body, []byte(`"event":"search"`))))
			}))
			t.Cleanup(srv.Close)
			b := NewBus(Options{Host: "h"})
			hook := config.Webhook{Name: "siem", URL: srv.URL, BatchSize: 2, BatchInterval: config.Duration(time.Millisecond), QueueSize: 100, OnOverflow: "drop_oldest",
				Timeout: config.Duration(5 * time.Second), Retry: config.Retry{Max: 1000, Backoff: config.Duration(10 * time.Millisecond), MaxBackoff: config.Duration(20 * time.Millisecond)}}
			cfg := config.Events{BufferSize: 100, Webhooks: []config.Webhook{hook}}
			if err := b.Configure(cfg, ConfigureOptions{}); err != nil {
				t.Fatal(err)
			}
			emitN(b, 7)
			waitFor(t, func() bool { return calls.Load() > 1 })
			if !closes {
				busy.Store(false)
				b.Close()
				if n := got.Load(); n != 7 {
					t.Errorf("the end of the core: the receiver got %d of 7 events", n)
				}
				return
			}
			var refused atomic.Uint64
			o := ConfigureOptions{Refused: func(path string) func() {
				if path != "events.webhook[0]" {
					return nil
				}
				return func() { refused.Add(1) }
			}}
			if err := b.Configure(cfg, o); err != nil {
				t.Fatal(err)
			}
			busy.Store(false)
			n := calls.Load()
			b.Close()
			if calls.Load() != n || got.Load() != 0 || refused.Load() != 7 {
				t.Errorf("after it was closed: %d calls more, %d events, %d of 7 refused", calls.Load()-n, got.Load(), refused.Load())
			}
		})
	}
}
