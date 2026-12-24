// Package signin keeps the sign-in history in the store (SPEC §38.5):
// sign-ins into the applications, the user page and the console, their
// refusals, the locks and their removal, for privacy.signin_history_days
// days. It reads the records of the event bus, so the include and
// exclude lists and events.hash_accounts apply to it as to every sink,
// and it writes outside the path of a bind: a full queue or a locked
// store costs records of the history, never a sign-in.
//
// The successful sign-ins of one account into one application from one
// address within an hour of the clock are one record with their count
// (data.count) and the time of the last (data.last); every other record
// is kept on its own. A key of the bucket is the time of the record and
// a random suffix: the keys name nobody.
package signin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Kinds are the events the history keeps.
var Kinds = []string{events.BindOK, events.BindFail, events.BindBlocked, events.WebLoginOK, events.WebLoginFail, events.WebBlocked,
	events.Lock, events.Unlock}

// Results of a record of the history.
const (
	ResultOK      = "ok"
	ResultFail    = "fail"
	ResultBlocked = "blocked"
	ResultLock    = "lock"
	ResultUnlock  = "unlock"
)

// Results lists the results in the order a client shows them.
var Results = []string{ResultOK, ResultFail, ResultBlocked, ResultLock, ResultUnlock}

// ResultOf is the result of an event of Kinds; empty for another kind.
func ResultOf(kind string) string {
	switch kind {
	case events.BindOK, events.WebLoginOK:
		return ResultOK
	case events.BindFail, events.WebLoginFail:
		return ResultFail
	case events.BindBlocked, events.WebBlocked:
		return ResultBlocked
	case events.Lock:
		return ResultLock
	case events.Unlock:
		return ResultUnlock
	}
	return ""
}

// Data keys of a joined record.
const (
	DataCount = "count"
	DataLast  = "last"
)

// Store is what the history needs from internal/store.
type Store interface {
	Locked() bool
	PutMany(bucket string, records map[string][]byte) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
	ForEachRange(bucket, from, to string, reverse bool, fn func(key string, value []byte) error) error
	DeleteBefore(bucket, key string, limit int) (int, error)
}

// Options configure the history.
type Options struct {
	// Now is time.Now when nil.
	Now func() time.Time
	// Days returns privacy.signin_history_days in force; 0 keeps nothing.
	Days   func() int
	Logger *slog.Logger
	// FlushEvery is how often the records reach the store (default 1s).
	FlushEvery time.Duration
	// MaxPending bounds the records waiting for the store (default 10000).
	MaxPending int
}

// History is the sign-in history.
type History struct {
	st  Store
	o   Options
	log *slog.Logger

	mu sync.Mutex
	// pending are the records not yet in the store, by key.
	pending map[string]*events.Record
	// joined are the successful sign-ins of the current hour, by what
	// joins them: the key in the store and the record.
	joined map[string]joinedRecord
	hour   time.Time
	// dropped counts the records lost to a full queue or a locked store.
	dropped uint64
}

type joinedRecord struct {
	key string
	rec *events.Record
}

// New returns the history over st.
func New(st Store, o Options) *History {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Days == nil {
		o.Days = func() int { return 0 }
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.FlushEvery <= 0 {
		o.FlushEvery = time.Second
	}
	if o.MaxPending <= 0 {
		o.MaxPending = 10000
	}
	return &History{st: st, o: o, log: o.Logger, pending: map[string]*events.Record{}, joined: map[string]joinedRecord{}}
}

// Kept reports whether the history is kept: privacy.signin_history_days
// is not 0 and the store is open.
func (h *History) Kept() bool { return h != nil && h.o.Days() > 0 && !h.st.Locked() }

// Run notes the records of sub and writes them every FlushEvery until
// ctx ends; the last ones are written then.
func (h *History) Run(ctx context.Context, sub <-chan events.Record) {
	t := time.NewTicker(h.o.FlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			h.flushLogged()
			return
		case r := <-sub:
			h.Note(r)
		case <-t.C:
			h.flushLogged()
		}
	}
}

func (h *History) flushLogged() {
	if err := h.Flush(); err != nil && !errors.Is(err, store.ErrLocked) {
		h.log.Warn("sign-in history: records not written", "err", err)
	}
}

// Note takes a record of the bus; a kind the history does not keep is
// ignored.
func (h *History) Note(r events.Record) {
	if ResultOf(r.Event) == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.o.Days() <= 0 {
		clear(h.pending)
		clear(h.joined)
		return
	}
	at := r.Time
	if at.IsZero() {
		at = h.o.Now().UTC()
	}
	if hour := at.Truncate(time.Hour); !hour.Equal(h.hour) {
		if hour.After(h.hour) {
			clear(h.joined)
			h.hour = hour
		}
	}
	if ResultOf(r.Event) == ResultOK && at.Truncate(time.Hour).Equal(h.hour) {
		jk := joinKey(&r)
		if j, ok := h.joined[jk]; ok {
			n, _ := j.rec.Data[DataCount].(int) //nolint:errcheck // set below
			j.rec.Data[DataCount] = n + 1
			j.rec.Data[DataLast] = at.Format(time.RFC3339Nano)
			h.pending[j.key] = j.rec
			return
		}
		if len(h.pending) >= h.o.MaxPending {
			h.dropped++
			return
		}
		rec := keptRecord(r, at)
		rec.Data[DataCount] = 1
		rec.Data[DataLast] = at.Format(time.RFC3339Nano)
		key := newKey(at)
		h.joined[jk] = joinedRecord{key: key, rec: rec}
		h.pending[key] = rec
		return
	}
	if len(h.pending) >= h.o.MaxPending {
		h.dropped++
		return
	}
	h.pending[newKey(at)] = keptRecord(r, at)
}

// keptRecord is the record as the history keeps it: no sequence number
// (it belongs to the buffer of the process) and its own copy of data.
func keptRecord(r events.Record, at time.Time) *events.Record {
	c := r
	c.Seq = 0
	c.Time = at
	c.Data = make(map[string]any, len(r.Data)+2)
	for k, v := range r.Data {
		c.Data[k] = v
	}
	return &c
}

// joinKey is what joins successful sign-ins: the kind, the account, the
// application, the address and the data of the event.
func joinKey(r *events.Record) string {
	parts := make([]string, 0, 5+len(r.Data))
	parts = append(parts, r.Event, r.Account, r.AccountHash, r.Profile, r.ClientIP)
	keys := make([]string, 0, len(r.Data))
	for k := range r.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+fmt.Sprint(r.Data[k]))
	}
	return strings.Join(parts, "\x00")
}

// newKey is a key of the bucket for a record of time at.
func newKey(at time.Time) string {
	var b [6]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read returns no error
	return timeKey(at) + "-" + hex.EncodeToString(b[:])
}

// timeKey orders the keys by time: nanoseconds of Unix time in hex.
func timeKey(at time.Time) string {
	n := max(at.UnixNano(), 0)
	return fmt.Sprintf("%016x", n)
}

// Flush writes the records noted since the last flush. While the store is
// locked they wait, up to MaxPending.
func (h *History) Flush() error {
	h.mu.Lock()
	if h.o.Days() <= 0 {
		// The term went to 0 after the records came: none is kept.
		clear(h.pending)
		clear(h.joined)
	}
	if len(h.pending) == 0 || h.st.Locked() {
		h.mu.Unlock()
		if h.st.Locked() {
			return store.ErrLocked
		}
		return nil
	}
	out := make(map[string][]byte, len(h.pending))
	for k, r := range h.pending {
		raw, err := json.Marshal(r)
		if err != nil {
			h.mu.Unlock()
			return fmt.Errorf("sign-in history: %w", err)
		}
		out[k] = raw
	}
	clear(h.pending)
	h.mu.Unlock()
	if err := h.st.PutMany(store.BucketSigninHistory, out); err != nil {
		h.mu.Lock()
		h.dropped += uint64(len(out))
		h.mu.Unlock()
		return fmt.Errorf("sign-in history: %w", err)
	}
	return nil
}

// Dropped counts the records the history lost: a full queue, a locked
// store that stayed locked, a failed write.
func (h *History) Dropped() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped
}

// Query selects records of the history; the zero fields select all.
type Query struct {
	// Since and Until bound the time: Since <= time < Until.
	Since, Until time.Time
	// Accounts are the names of one person, compared without case;
	// Hashes the same names hashed (events.hash_accounts). A record of
	// any of them matches.
	Accounts, Hashes []string
	// Address is one address or a network.
	Address netip.Prefix
	// App is the profile of the sign-in.
	App string
	// Result is one of Results.
	Result string
	// Types narrows the kinds.
	Types []string
	// Limit bounds the answer: the newest Limit records.
	Limit int
	// Keep selects the records a role of the console sees (nil = all).
	Keep func(r *events.Record) bool
}

// Person reports a selection by a person.
func (q *Query) Person() bool { return len(q.Accounts) > 0 || len(q.Hashes) > 0 }

// Match reports whether the record r of the history or of the buffer of
// events passes q.
func (q *Query) Match(r *events.Record) bool {
	res := ResultOf(r.Event)
	if res == "" || (q.Result != "" && res != q.Result) || (len(q.Types) > 0 && !slices.Contains(q.Types, r.Event)) {
		return false
	}
	if q.App != "" && r.Profile != q.App || q.Keep != nil && !q.Keep(r) {
		return false
	}
	if q.Address.IsValid() {
		a, err := netip.ParseAddr(r.ClientIP)
		if err != nil || !q.Address.Contains(a.Unmap()) {
			return false
		}
	}
	if q.Person() && !q.matchPerson(r) {
		return false
	}
	first, last := Span(r)
	return (q.Since.IsZero() || !last.Before(q.Since)) && (q.Until.IsZero() || first.Before(q.Until))
}

func (q *Query) matchPerson(r *events.Record) bool {
	if r.Account != "" {
		for _, a := range q.Accounts {
			if strings.EqualFold(a, r.Account) {
				return true
			}
		}
	}
	return r.AccountHash != "" && slices.Contains(q.Hashes, r.AccountHash)
}

// Span is the time of the first and the last sign-in of a record.
func Span(r *events.Record) (first, last time.Time) {
	first = r.Time
	if first.IsZero() {
		first, _ = time.Parse(time.RFC3339Nano, r.TS) //nolint:errcheck // a record without a time matches no period
	}
	last = first
	if s, ok := r.Data[DataLast].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			last = t
		}
	}
	return first, last
}

// joinSpan is the longest time between the first and the last sign-in of
// a joined record: within an hour of the clock.
const joinSpan = time.Hour

// Recent answers q from the buffer of events b: the newest q.Limit
// records that match, oldest first. A limit of 0 is 1000, as in Find.
func Recent(b *events.Bus, q *Query) []events.Record {
	out := []events.Record{}
	if b == nil {
		return out
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 1000
	}
	b.Each(0, func(rec events.Record) bool {
		if q.Match(&rec) {
			out = append(out, rec)
			if len(out) > limit {
				out = out[1:]
			}
		}
		return true
	})
	return out
}

// Find answers q from the store: the newest q.Limit records, oldest
// first. The records not yet written are included.
func (h *History) Find(q Query) ([]events.Record, error) {
	if q.Limit <= 0 {
		q.Limit = 1000
	}
	var out []events.Record
	err := h.Each(q, func(r *events.Record) bool {
		out = append(out, *r)
		return len(out) < q.Limit
	})
	if err != nil {
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}

// Each calls fn with every record that matches q, the newest first, until
// fn returns false; q.Limit does not apply. The records not yet written
// are included. fn may keep the record.
func (h *History) Each(q Query, fn func(r *events.Record) bool) error {
	from, to := "", ""
	if !q.Since.IsZero() {
		from = timeKey(q.Since.Add(-joinSpan))
	}
	if !q.Until.IsZero() {
		to = timeKey(q.Until)
	}
	h.mu.Lock()
	pending := make(map[string]events.Record, len(h.pending))
	for k, r := range h.pending {
		c := *r
		c.Data = maps.Clone(r.Data) // Note counts on in the record
		pending[k] = c
	}
	h.mu.Unlock()
	// The records waiting for the store are the newest: they go first.
	keys := make([]string, 0, len(pending))
	for k := range pending {
		if k >= from && (to == "" || k < to) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	slices.Reverse(keys)
	for _, k := range keys {
		r := pending[k]
		if q.Match(&r) && !fn(&r) {
			return nil
		}
	}
	return h.st.ForEachRange(store.BucketSigninHistory, from, to, true, func(key string, v []byte) error {
		if _, ok := pending[key]; ok {
			return nil
		}
		var r events.Record
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("sign-in history: record %s: %w", key, err)
		}
		r.Time, _ = time.Parse(time.RFC3339Nano, r.TS) //nolint:errcheck // a record without a time matches no period
		if q.Match(&r) && !fn(&r) {
			return store.ErrStop
		}
		return nil
	})
}

// pruneBatch bounds the records one transaction deletes.
const pruneBatch = 10000

// Prune deletes the records older than days before now; with days 0
// every record. It returns how many went.
func (h *History) Prune(now time.Time, days int) (int, error) {
	cut := "~" // after every key
	if days > 0 {
		cut = timeKey(now.AddDate(0, 0, -days))
	}
	if days <= 0 {
		h.mu.Lock()
		clear(h.pending)
		clear(h.joined)
		h.mu.Unlock()
	}
	total := 0
	for {
		n, err := h.st.DeleteBefore(store.BucketSigninHistory, cut, pruneBatch)
		total += n
		if err != nil {
			return total, fmt.Errorf("sign-in history: %w", err)
		}
		if n < pruneBatch {
			return total, nil
		}
	}
}

// Forget removes the account from the records of a person: the names
// and their hashes go, the rest of each record stays. It returns how
// many records changed.
func (h *History) Forget(q Query) (int, error) {
	if !q.Person() {
		return 0, nil
	}
	done := map[string]bool{}
	h.mu.Lock()
	for k, r := range h.pending {
		if q.matchPerson(r) {
			r.Account, r.AccountHash = "", ""
			done[k] = true
		}
	}
	for k, j := range h.joined {
		if q.matchPerson(j.rec) {
			delete(h.joined, k)
		}
	}
	h.mu.Unlock()
	changed := map[string][]byte{}
	err := h.st.ForEach(store.BucketSigninHistory, func(key string, v []byte) error {
		var r events.Record
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("sign-in history: record %s: %w", key, err)
		}
		if !q.matchPerson(&r) {
			return nil
		}
		r.Account, r.AccountHash = "", ""
		raw, err := json.Marshal(&r)
		if err != nil {
			return err
		}
		changed[key] = raw
		return nil
	})
	if err != nil {
		return len(done), err
	}
	if len(changed) > 0 {
		if err := h.st.PutMany(store.BucketSigninHistory, changed); err != nil {
			return len(done), fmt.Errorf("sign-in history: %w", err)
		}
	}
	for k := range changed {
		done[k] = true
	}
	return len(done), nil
}
