package events

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/metrics"
)

// Options tune a Bus.
type Options struct {
	// Host is the host field of every record (default os.Hostname).
	Host string
	// BufferSize is the ring buffer capacity (default 100000).
	BufferSize int
	// Include keeps only these kinds (empty = all); Exclude drops these kinds.
	Include, Exclude []string
	// HashAccounts replaces account by sha256(Salt || account) in hex and
	// hides the names of people in data (names.go).
	HashAccounts bool
	Salt         []byte
	Now          func() time.Time
	Logger       *slog.Logger
	// Metrics counts emitted and dropped records (nil = none).
	Metrics *metrics.Metrics
	// Drain bounds how long a sink that is flushed or closed may take to
	// deliver what is queued (default 10 seconds).
	Drain time.Duration
}

// defaultDrain is the default of Options.Drain, the time notifications
// have as well.
const defaultDrain = 10 * time.Second

// RecordSink receives wrapped records in batches from the bus. Write is
// called from the sink's own goroutine; a returned error counts the batch
// as dropped. Close flushes and releases resources.
type RecordSink interface {
	Write(ctx context.Context, batch []Record) error
	Close() error
}

// SinkOptions describe how the bus feeds one sink.
type SinkOptions struct {
	// Name identifies the sink in logs and drop counters.
	Name string
	// Table is the table of the receiver ("events.webhook"): with Name it
	// names the receiver across configurations, for a webhook may be called
	// "syslog".
	Table string
	// Kinds limits the delivered event types (empty = all).
	Kinds []string
	// QueueSize bounds the pending records (default 10000).
	QueueSize int
	// OnOverflow is drop_oldest (default) or block.
	OnOverflow string
	// BatchSize and BatchInterval group records per Write (default 1 record,
	// no wait); a partial batch is written after BatchInterval.
	BatchSize     int
	BatchInterval time.Duration
	// Remote marks a sink that delivers over the network: nothing on the
	// machine waits for it.
	Remote bool
	// Refused marks a receiver that gets nothing (SPEC §47.5): it is called
	// for every event the receiver would have got, and the event is not
	// queued.
	Refused func()
}

// Bus is the process-wide event hub: it wraps events into records, keeps
// the last BufferSize records for the API and fans them out to sinks and
// subscribers without blocking producers.
type Bus struct {
	o   Options
	seq atomic.Uint64
	log *slog.Logger
	// rules are the filters and the hashing in force; Configure replaces
	// them.
	rules atomic.Pointer[rules]

	mu sync.Mutex
	// limit is the capacity of the ring in records, RoomOf bounds what
	// they take; ring grows up to limit as they come.
	limit int
	ring  []Record
	head  int // index of the oldest record
	n     int
	bytes int // of the n records
	sinks []*runner
	subs  map[*Subscription]struct{}
	// leaving are the replaced sinks that still get what is queued for
	// them; dropped accumulates the counters of the ones that ended.
	leaving map[*runner]struct{}
	dropped map[string]uint64
	// connected: the bus had its first sinks (SetSinks).
	connected bool

	// ending is closed once the process stops.
	ending  chan struct{}
	endOnce sync.Once
}

// rules are what of [events] applies to every event.
type rules struct {
	include, exclude map[string]bool
	hash             bool
	salt             []byte
	// random marks a salt drawn for the process.
	random bool
}

// trail are the events of the changes of the configuration in the console:
// no filter leaves them out, so a change of the filters is seen too.
var trail = map[string]bool{ConfigChanged: true, ServerRequest: true}

// NewBus creates a bus without sinks; records are kept in the ring buffer.
func NewBus(o Options) *Bus {
	if o.Host == "" {
		if h, err := os.Hostname(); err == nil {
			o.Host = h
		} else {
			o.Host = "aldap"
		}
	}
	if o.BufferSize <= 0 {
		o.BufferSize = 100000
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Drain <= 0 {
		o.Drain = defaultDrain
	}
	b := &Bus{o: o, log: o.Logger, limit: o.BufferSize, subs: map[*Subscription]struct{}{}, leaving: map[*runner]struct{}{}, dropped: map[string]uint64{}, ending: make(chan struct{})}
	b.rules.Store(&rules{include: set(o.Include), exclude: set(o.Exclude), hash: o.HashAccounts, salt: o.Salt})
	return b
}

// resize changes the capacity of the ring and keeps the newest records.
func (b *Bus) resize(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n <= 0 || n == b.limit {
		return
	}
	keep := min(b.n, n)
	ring := make([]Record, 0, max(keep, min(n, 1024)))
	for i := b.n - keep; i < b.n; i++ {
		ring = append(ring, b.at(i))
	}
	b.ring, b.head, b.n, b.limit, b.bytes = ring, 0, keep, n, 0
	for i := range ring {
		b.bytes += ring[i].size
	}
	for b.n > 1 && b.bytes > RoomOf(n) {
		b.forget()
	}
}

func set(ks []string) map[string]bool {
	if len(ks) == 0 {
		return nil
	}
	m := make(map[string]bool, len(ks))
	for _, k := range ks {
		m[k] = true
	}
	return m
}

// Host returns the host field used by the bus.
func (b *Bus) Host() string { return b.o.Host }

// Seq returns the sequence number of the last emitted record.
func (b *Bus) Seq() uint64 { return b.seq.Load() }

// Wrap builds the record of e without storing or delivering it: the
// envelope fields are filled, the account hashed and password values in
// filters redacted. The sequence number advances.
func (b *Bus) Wrap(e Event) Record {
	ts := b.o.Now()
	id, err := NewULID(ts, nil)
	if err != nil {
		// crypto/rand failures are fatal elsewhere; the record keeps going without an id.
		b.log.Error("ulid generation failed", "err", err)
	}
	r := newRecord(e, ts, id, b.seq.Add(1), b.o.Host)
	redactData(r.Data)
	clipRecord(&r)
	r.Subject = subjectName(&r)
	if ru := b.rules.Load(); ru.hash {
		hideNames(&r, ru.salt)
	}
	return r
}

// AccountHash is the account as the records of the bus name it with
// events.hash_accounts; ok is false when the bus keeps the names.
func (b *Bus) AccountHash(account string) (hash string, ok bool) {
	if b == nil {
		return "", false
	}
	ru := b.rules.Load()
	if !ru.hash {
		return "", false
	}
	return HashAccount(ru.salt, account), true
}

// HashAccount returns hex(sha256(salt || account)) (events.hash_accounts).
func HashAccount(salt []byte, account string) string {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(account))
	return hex.EncodeToString(h.Sum(nil))
}

// Accepts reports whether the include/exclude filter keeps the kind; the
// events of the changes made in the console always pass.
func (b *Bus) Accepts(kind string) bool {
	if trail[kind] {
		return true
	}
	ru := b.rules.Load()
	if ru.include != nil && !ru.include[kind] {
		return false
	}
	return !ru.exclude[kind]
}

// Emit implements Sink: the event is wrapped, stored and delivered.
func (b *Bus) Emit(e Event) {
	if !b.Accepts(e.Event) {
		return
	}
	b.publish(b.Wrap(e))
}

// publish stores r and gives it to the subscribers and the sinks.
func (b *Bus) publish(r Record) {
	b.o.Metrics.Event(r.Event)
	b.mu.Lock()
	b.store(r)
	sinks := b.sinks
	for s := range b.subs {
		s.offer(r)
	}
	b.mu.Unlock()
	for _, s := range sinks {
		s.offer(r)
	}
}

// RoomOf is the room in memory of a ring or a queue of limit records:
// ordinary ones all fit, and long ones push out more than one each (SPEC §9).
func RoomOf(limit int) int { return max(limit, 1024) * 2 << 10 }

// store appends r to the ring buffer and drops the oldest records there is
// no room for; the caller holds mu.
func (b *Bus) store(r Record) {
	for b.n > 0 && (b.n >= b.limit || b.bytes+r.size > RoomOf(b.limit)) {
		b.forget()
	}
	if b.n == len(b.ring) { // full, and below the limit
		ring := make([]Record, min(max(2*b.n, 1024), b.limit))
		for i := range b.n {
			ring[i] = b.at(i)
		}
		b.ring, b.head = ring, 0
	}
	b.ring[(b.head+b.n)%len(b.ring)] = r
	b.n++
	b.bytes += r.size
}

// forget drops the oldest record of the ring; the caller holds mu.
func (b *Bus) forget() {
	b.bytes -= b.ring[b.head].size
	b.ring[b.head] = Record{}
	b.head = (b.head + 1) % len(b.ring)
	b.n--
}

// at is the record i of the ring, 0 the oldest; the caller holds mu.
func (b *Bus) at(i int) Record { return b.ring[(b.head+i)%len(b.ring)] }

// Since returns up to limit records with Seq > seq, oldest first (limit <= 0
// = all). The ring is ordered by seq, so the start is found by binary
// search and only the records returned are copied.
func (b *Bus) Since(seq uint64, limit int) []Record {
	var out []Record
	b.Each(seq, func(r Record) bool {
		out = append(out, r)
		return limit <= 0 || len(out) < limit
	})
	return out
}

// Each calls fn for every record with Seq > seq, oldest first, under the
// bus lock, until fn returns false; fn must be quick and must not call
// back into the bus.
func (b *Bus) Each(seq uint64, fn func(Record) bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	start := sort.Search(b.n, func(i int) bool { return b.at(i).Seq > seq })
	for i := start; i < b.n; i++ {
		if !fn(b.at(i)) {
			return
		}
	}
}

// Count returns how many buffered records have Seq > seq.
func (b *Bus) Count(seq uint64) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.n - sort.Search(b.n, func(i int) bool { return b.at(i).Seq > seq })
}

// Last returns the newest n records, oldest first.
func (b *Bus) Last(n int) []Record {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.n {
		n = b.n
	}
	out := make([]Record, 0, n)
	for i := b.n - n; i < b.n; i++ {
		out = append(out, b.at(i))
	}
	return out
}

// Subscription delivers records to one consumer (API streams, notify).
type Subscription struct {
	C     chan Record
	bus   *Bus
	kinds map[string]bool
	// sizes are what the records in C take in memory, the oldest first, and
	// maybe those of some that left it; bytes is their sum. mu of the bus
	// guards both.
	sizes   []int
	bytes   int
	dropped atomic.Uint64
	closed  atomic.Bool
}

// Subscribe registers a consumer of kinds (none: of every event) with a
// queue of size n and of a bound in bytes (RoomOf); records are dropped (and
// counted) when the consumer lags.
func (b *Bus) Subscribe(n int, kinds ...string) *Subscription {
	s, _ := b.Follow(n, kinds...)
	return s
}

// Follow is Subscribe with the records of kinds the bus holds already, the
// oldest first: none is in both, and none is missing.
func (b *Bus) Follow(n int, kinds ...string) (*Subscription, []Record) {
	if n <= 0 {
		n = 256
	}
	s := &Subscription{C: make(chan Record, n), bus: b, kinds: set(kinds)}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subs[s] = struct{}{}
	var before []Record
	for i := range b.n {
		if r := b.at(i); s.kinds == nil || s.kinds[r.Event] {
			before = append(before, r)
		}
	}
	return s, before
}

func (s *Subscription) offer(r Record) {
	if s.closed.Load() || s.kinds != nil && !s.kinds[r.Event] {
		return
	}
	// The reader takes records out at any time: what is gone is seen here.
	for len(s.sizes) > len(s.C) {
		s.bytes -= s.sizes[0]
		s.sizes = s.sizes[1:]
	}
	if s.bytes > 0 && s.bytes+r.size > RoomOf(cap(s.C)) {
		s.dropped.Add(1)
		return
	}
	select {
	case s.C <- r:
		s.sizes, s.bytes = append(s.sizes, r.size), s.bytes+r.size
	default:
		s.dropped.Add(1)
	}
}

// Dropped returns the records dropped because the consumer lagged.
func (s *Subscription) Dropped() uint64 { return s.dropped.Load() }

// Close unregisters the subscription; C is not closed so a concurrent
// reader never sees a closed channel racing with offer.
func (s *Subscription) Close() {
	if s.closed.Swap(true) {
		return
	}
	s.bus.mu.Lock()
	delete(s.bus.subs, s)
	s.bus.mu.Unlock()
}

// AddSink attaches a sink with its own queue and goroutine.
func (b *Bus) AddSink(sink RecordSink, o SinkOptions) {
	r := newRunner(sink, o, b.log, b.o.Metrics, b.ending)
	b.mu.Lock()
	b.sinks = append(b.sinks, r)
	b.mu.Unlock()
}

// SetSinks replaces the sinks. The previous ones get what is queued for
// them within Options.Drain, and what is left then counts as lost: a local
// sink is waited for, so that the lines of a file stay in order, a remote
// one gets the rest in the background. The first sinks get what the bus
// holds already: an event of the start, sent before the sinks were
// connected, is not missing in the logs.
//
// A receiver that gets nothing any more (SinkOptions.Refused) does not get
// what is queued for it either, not even by an earlier sink that still ends.
func (b *Bus) SetSinks(sinks []SinkSpec) {
	rs := make([]*runner, 0, len(sinks))
	for _, s := range sinks {
		rs = append(rs, newRunner(s.Sink, s.Options, b.log, b.o.Metrics, b.ending))
	}
	b.mu.Lock()
	old := b.sinks
	b.sinks = rs
	for _, r := range old {
		b.leaving[r] = struct{}{}
	}
	type closing struct {
		*runner
		refused func()
		lost    uint64
	}
	var shut []closing
	for r := range b.leaving {
		if refused := shutOff(r, sinks); refused != nil {
			shut = append(shut, closing{r, refused, r.dropped.Load()})
		}
	}
	var early []Record
	if !b.connected && len(rs) > 0 {
		b.connected = true
		for i := range b.n {
			early = append(early, b.at(i))
		}
	}
	b.mu.Unlock()
	for _, r := range shut {
		r.cancel()
	}
	for _, rec := range early {
		for _, r := range rs {
			r.offer(rec)
		}
	}
	for _, r := range old {
		go b.retire(r)
	}
	for _, r := range old {
		if !r.o.Remote {
			r.wait()
		}
	}
	for _, r := range shut {
		r.wait()
		n := r.dropped.Load() - r.lost
		for range n {
			r.refused()
		}
		if n > 0 {
			b.log.Warn("the queued events of a receiver are discarded: its settings do not say where it keeps the data of people", "sink", r.o.Name, "records", n)
		}
	}
}

// shutOff returns what counts the events that r, a sink of the bus or an
// earlier one, does not get any more, for next closes its receiver; nil when
// next does not.
func shutOff(r *runner, next []SinkSpec) func() {
	for i := range next {
		if o := &next[i].Options; o.Table == r.o.Table && o.Name == r.o.Name {
			return o.Refused
		}
	}
	return nil
}

// retire closes a runner the bus no longer feeds and keeps its count of
// lost records.
func (b *Bus) retire(r *runner) {
	r.close(b.o.Drain)
	<-r.done
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.leaving, r)
	b.dropped[r.o.Name] += r.dropped.Load()
}

// SinkSpec pairs a sink with its delivery options.
type SinkSpec struct {
	Sink    RecordSink
	Options SinkOptions
}

// Dropped returns the records dropped per sink name (queue overflow or
// delivery failure), replaced sinks included.
func (b *Bus) Dropped() map[string]uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]uint64, len(b.dropped)+len(b.sinks))
	for k, v := range b.dropped {
		out[k] = v
	}
	for r := range b.leaving {
		out[r.o.Name] += r.dropped.Load()
	}
	for _, r := range b.sinks {
		out[r.o.Name] += r.dropped.Load()
	}
	return out
}

// Flush blocks until every record emitted so far has been handed to the
// sinks (written, or dropped by a failing sink), at most for Options.Drain.
func (b *Bus) Flush() {
	b.flush(func(*runner) bool { return true })
}

// FlushLocal is Flush for the sinks on the machine: the file and the
// standard output. A receiver that is down does not hold it.
func (b *Bus) FlushLocal() {
	b.flush(func(r *runner) bool { return !r.o.Remote })
}

func (b *Bus) flush(which func(*runner) bool) {
	b.mu.Lock()
	sinks := b.sinks
	b.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), b.o.Drain)
	defer cancel()
	var wg sync.WaitGroup
	for _, r := range sinks {
		if which(r) {
			wg.Go(func() { r.flush(ctx) })
		}
	}
	wg.Wait()
}

// Ending says that the process stops: from now on nothing waits for room
// in a full queue, whatever on_overflow says.
func (b *Bus) Ending() {
	b.endOnce.Do(func() { close(b.ending) })
}

// Close closes every sink, the ones replaced before too. What is queued
// is delivered within Options.Drain, the rest counts as lost.
func (b *Bus) Close() {
	b.Ending()
	b.mu.Lock()
	all := append(slices.Collect(maps.Keys(b.leaving)), b.sinks...)
	b.mu.Unlock()
	b.SetSinks(nil)
	for _, r := range all {
		r.wait()
	}
}
