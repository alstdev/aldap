package events

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/metrics"
)

// closeGrace is how long a sink has to notice that its time is over.
const closeGrace = time.Second

// runner feeds one sink from a queue bounded in records and in bytes.
type runner struct {
	o     SinkOptions
	sink  RecordSink
	kinds map[string]bool
	ch    chan Record
	// bytes is what the queued records take in memory, most its bound;
	// freed tells a producer that waits that a record left the queue.
	bytes   atomic.Int64
	most    int64
	freed   chan struct{}
	dropped atomic.Uint64
	log     *slog.Logger
	// ctx ends when the sink may take no more time: a write in progress
	// is given up, and what is queued counts as lost.
	ctx    context.Context
	cancel context.CancelFunc
	// done is closed once the queue is empty and the sink is closed.
	done chan struct{}
	once sync.Once
	// ending is closed when the process stops: a full queue does not
	// block any more.
	ending <-chan struct{}
	// mu guards closed: offer holds it shared so close never races a send.
	mu     sync.RWMutex
	closed bool
	// marks are the barriers of Flush that left the queue to make room.
	markMu sync.Mutex
	marks  []chan struct{}
	m      *metrics.Metrics
}

func newRunner(sink RecordSink, o SinkOptions, log *slog.Logger, m *metrics.Metrics, ending <-chan struct{}) *runner {
	if o.QueueSize <= 0 {
		o.QueueSize = 10000
	}
	if o.BatchSize <= 0 {
		o.BatchSize = 1
	}
	if o.OnOverflow == "" {
		o.OnOverflow = "drop_oldest"
	}
	r := &runner{o: o, sink: sink, kinds: set(o.Kinds), ch: make(chan Record, o.QueueSize), most: int64(RoomOf(o.QueueSize)), freed: make(chan struct{}, 1), log: log.With("sink", o.Name), done: make(chan struct{}), ending: ending, m: m}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	go r.loop()
	return r
}

func (r *runner) offer(rec Record) {
	if r.kinds != nil && !r.kinds[rec.Event] {
		return
	}
	if r.o.Refused != nil {
		r.o.Refused()
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		r.drop(1)
		return
	}
	if r.o.OnOverflow == "block" && r.block(rec) {
		return
	}
	for !r.put(rec) {
		// Full: drop the oldest pending record and retry. A barrier is no
		// record: what stood before it has left the queue by now, so it
		// is due after the next write.
		select {
		case old := <-r.ch:
			r.left(&old)
			if old.flush != nil {
				r.mark(old.flush)
			} else {
				r.drop(1)
			}
		default:
		}
	}
}

// put queues rec when there is room for it; a record alone always has room.
func (r *runner) put(rec Record) bool {
	size := int64(rec.size)
	if now := r.bytes.Add(size); now > r.most && now > size {
		r.bytes.Add(-size)
		return false
	}
	select {
	case r.ch <- rec:
		return true
	default:
		r.bytes.Add(-size)
		return false
	}
}

// left counts a record that left the queue.
func (r *runner) left(rec *Record) {
	r.bytes.Add(-int64(rec.size))
	select {
	case r.freed <- struct{}{}:
	default:
	}
}

// block waits for room in the queue; false when there is none and the
// process stops or the sink is out of time.
func (r *runner) block(rec Record) bool {
	for !r.put(rec) {
		select {
		case <-r.freed:
		case <-r.ending:
			return false
		case <-r.ctx.Done():
			return false
		}
	}
	// There may be room for another producer that waits.
	select {
	case r.freed <- struct{}{}:
	default:
	}
	return true
}

func (r *runner) mark(c chan struct{}) {
	r.markMu.Lock()
	defer r.markMu.Unlock()
	r.marks = append(r.marks, c)
}

// passed releases the barriers that left the queue.
func (r *runner) passed() {
	r.markMu.Lock()
	marks := r.marks
	r.marks = nil
	r.markMu.Unlock()
	for _, c := range marks {
		close(c)
	}
}

func (r *runner) loop() {
	defer close(r.done)
	defer r.cancel()
	late := r.deliver()
	r.passed()
	if late > 0 {
		r.log.Warn("event sink closed before it took every record", "records", late)
	}
	if err := r.sink.Close(); err != nil {
		r.log.Warn("event sink close failed", "err", err)
	}
}

// deliver writes what is queued until the runner is closed; late are the
// records the sink had no time for.
func (r *runner) deliver() (late int) {
	var batch []Record
	var timer *time.Timer
	var timerC <-chan time.Time
	flush := func() {
		if timer != nil {
			timer.Stop()
			timer, timerC = nil, nil
		}
		late += r.write(batch)
		batch = nil
		r.passed()
	}
	// take adds a queued record to the batch; false once the queue ended.
	take := func(rec Record, ok bool) bool {
		r.left(&rec)
		switch {
		case !ok:
			flush()
			return false
		case rec.flush != nil:
			flush()
			close(rec.flush)
		default:
			batch = append(batch, rec)
		}
		return true
	}
	for {
		select {
		case rec, ok := <-r.ch:
			if !take(rec, ok) {
				return late
			}
			if r.o.BatchInterval > 0 && len(batch) < r.o.BatchSize {
				if len(batch) > 0 && timerC == nil {
					timer = time.NewTimer(r.o.BatchInterval)
					timerC = timer.C
				}
				continue
			}
			// No interval: take what is already queued, then write.
			for more := true; more && len(batch) > 0 && len(batch) < r.o.BatchSize; {
				select {
				case rec, ok := <-r.ch:
					if !take(rec, ok) {
						return late
					}
				default:
					more = false
				}
			}
			flush()
		case <-timerC:
			flush()
		}
	}
}

// write hands a batch to the sink and counts what the sink did not take;
// late are the records it had no time for.
func (r *runner) write(batch []Record) (late int) {
	if len(batch) == 0 {
		return 0
	}
	if r.ctx.Err() != nil {
		r.drop(len(batch))
		return len(batch)
	}
	err := r.sink.Write(r.ctx, batch)
	if err == nil {
		return 0
	}
	lost := len(batch)
	if p := (*PartialError)(nil); errors.As(err, &p) {
		lost -= p.Written
	}
	r.drop(lost)
	r.log.Warn("event sink write failed", "records", lost, "err", err)
	return 0
}

// drop counts n dropped records.
func (r *runner) drop(n int) {
	if n <= 0 {
		return
	}
	r.dropped.Add(uint64(n))
	r.m.Dropped(r.o.Name, float64(n))
	if l, ok := r.sink.(interface{ Lost(n int) }); ok {
		l.Lost(n)
	}
}

// flush waits until the records queued before the call are written, or
// until ctx ends.
func (r *runner) flush(ctx context.Context) {
	mark := make(chan struct{})
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return
	}
	select {
	case r.ch <- Record{flush: mark}:
		r.mu.RUnlock()
	case <-ctx.Done():
		r.mu.RUnlock()
		return
	}
	select {
	case <-mark:
	case <-ctx.Done():
	}
}

// close stops the runner: what is queued is delivered within limit, the
// rest is lost. It does not wait for the end (done, wait).
func (r *runner) close(limit time.Duration) {
	r.once.Do(func() {
		// First the limit: a producer that waits for room holds mu.
		time.AfterFunc(limit, r.cancel)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.closed = true
		close(r.ch)
	})
}

// wait blocks until a runner that is closed has ended. A sink that does
// not heed its limit is left behind.
func (r *runner) wait() {
	select {
	case <-r.done:
		return
	case <-r.ctx.Done():
	}
	t := time.NewTimer(closeGrace)
	defer t.Stop()
	select {
	case <-r.done:
	case <-t.C:
		r.log.Warn("event sink does not end in time")
	}
}
