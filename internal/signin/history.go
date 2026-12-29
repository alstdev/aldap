// Package signin keeps the events in the store (SPEC §38.5, §47.6), all of
// one term, privacy.signin_history_days: the sign-in history, which is the
// sign-ins into the applications, the user page and the console, their
// refusals, the locks and their removal, and every other event the page of
// events shows. It reads the records of the event bus, so the include and
// exclude lists and events.hash_accounts apply to it as to every sink,
// and it writes outside the path of a bind: a full queue or a locked
// store costs records, never a sign-in.
//
// The successful sign-ins of one account into one application from one
// address within an hour of the clock are one record with their count
// (data.count) and the time of the last (data.last), and so are the binds
// the limits refused for one reason and the web sign-ins refused for one
// before the password was looked at. Of events of another kind that are the
// same but for their time, the first of an hour is a record of its own and
// the rest are one more. Every other record is kept on its own
// (refusals.go bounds how many of an hour). A key of the bucket is the time
// of the record and a random suffix: the keys name nobody.
//
// A record belongs to the account with the record key the event carried
// (events.Record.Key), whatever name the person signed in with and whoever
// has that name later. A record without one, for example a name no copy of
// the directory knows, is found by its name.
package signin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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

	"aldap/internal/chain"
	"aldap/internal/events"
	"aldap/internal/store"
)

// Kinds are the events of the sign-in history.
var Kinds = []string{events.BindOK, events.BindFail, events.BindBlocked, events.WebLoginOK, events.WebLoginFail, events.WebBlocked,
	events.Lock, events.Unlock}

// Unkept are the kinds that are not kept in the store, each with the
// reason. They stay in the buffer of events and go to the receivers.
var Unkept = map[string]string{
	events.Search:         "one for every search of an application: it is about the work of the application, and nothing on the page of events shows it",
	events.SessionSummary: "one for every connection: it only counts its requests",
	events.ShadowDiff:     "it lists the entries two directories answer differently during a comparison that somebody follows, up to thousands of DNs of people",
}

// Kept are the kinds that are kept in the store.
func Kept() []string {
	return slices.DeleteFunc(events.Kinds(), func(kind string) bool { return Unkept[kind] != "" })
}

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
	// DataOthers marks the refusals of the names that have no record of
	// their own.
	DataOthers = "others"
)

// Store is what the history needs from internal/store.
type Store interface {
	Locked() bool
	DataView(fn func(*store.Tx) error) error
	DataUpdate(fn func(*store.Tx) error) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
	ForEachRange(bucket, from, to string, reverse bool, fn func(key string, value []byte) error) error
	DeleteBefore(bucket, key string, limit int) (int, error)
}

// Options configure the history.
type Options struct {
	// Now is time.Now when nil.
	Now func() time.Time
	// Days returns privacy.signin_history_days in force; 0 keeps nothing,
	// and less than 0 is not known yet: the records wait.
	Days func() int
	// KeyOf finds the record key of the person an event is about, which is
	// no sign-in (events.Record.Subject); nil: none.
	KeyOf  func(r *events.Record) string
	Logger *slog.Logger
	// Missed returns how many records were lost on their way to the
	// history so far (nil: none).
	Missed func() uint64
	// FlushEvery is how often the records reach the store (default 1s).
	FlushEvery time.Duration
	// MaxPending bounds the records waiting for the store (default 10000),
	// MaxPendingBytes the memory they take (default 2 KiB for each).
	MaxPending, MaxPendingBytes int
}

// History is the sign-in history.
type History struct {
	// asked are the readers that wait for the events of before (CatchUp).
	asked chan chan struct{}
	st    Store
	o     Options
	log   *slog.Logger

	// writing is held while records go from pending to the store: a reader
	// that takes it first finds every record in one of the two. It is taken
	// before mu.
	writing sync.Mutex

	mu sync.Mutex
	// pending are the records not yet in the store, by key, and bytes what
	// they take in memory.
	pending map[string]*events.Record
	bytes   int
	// joined are the successful sign-ins, the refusals of the limits and
	// the other events that came again in the current hour, by what joins
	// them: the key in the store and the record. seen is what joins the
	// events that are no sign-ins and have a record of their own.
	joined map[string]joinedRecord
	seen   map[string]bool
	hour   time.Time
	// taken counts the new records of the hour, by their class
	// (refusals.go).
	taken map[string]*taken
	// moved are the account keys of a former scheme with the new ones.
	moved map[string]string
	// dropped counts the records lost to a full queue or a locked store,
	// missed what Options.Missed said last, noted those of both the chain
	// names.
	dropped, missed, noted uint64

	// held are the joined records in the store without a link (chain.go);
	// begun tells that the chain holds the records written before it. Both
	// belong to writing.
	held  map[string]bool
	begun bool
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
	if o.MaxPendingBytes <= 0 {
		o.MaxPendingBytes = events.RoomOf(o.MaxPending)
	}
	return &History{asked: make(chan chan struct{}), st: st, o: o, log: o.Logger, pending: map[string]*events.Record{}, joined: map[string]joinedRecord{}, seen: map[string]bool{}, taken: map[string]*taken{}, held: map[string]bool{}}
}

// Kept reports whether the history is kept: privacy.signin_history_days
// is not 0 and the store is open.
func (h *History) Kept() bool { return h != nil && h.o.Days() > 0 && !h.st.Locked() }

// Run notes the records of logins and of others and writes them every
// FlushEvery until ctx ends; the last ones are written then. The sign-ins
// have a queue of their own: other events take none of its room.
func (h *History) Run(ctx context.Context, logins, others <-chan events.Record) {
	t := time.NewTicker(h.o.FlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case r := <-logins:
					h.Note(r)
					continue
				case r := <-others:
					h.Note(r)
					continue
				default:
				}
				break
			}
			logged(h.log, h.Settle())
			return
		case r := <-logins:
			h.Note(r)
		case r := <-others:
			h.Note(r)
		case done := <-h.asked:
			for range len(logins) {
				h.Note(<-logins)
			}
			for range len(others) {
				h.Note(<-others)
			}
			close(done)
		case <-t.C:
			logged(h.log, h.Flush())
		}
	}
}

// CatchUp waits until the events of before the call are noted, so that who
// reads the store after an action finds the event of it. Without Run, and
// after a second, it goes on without them.
func (h *History) CatchUp(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	done := make(chan struct{})
	select {
	case h.asked <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func logged(log *slog.Logger, err error) {
	if err != nil && !errors.Is(err, store.ErrLocked) {
		log.Warn("sign-in history: records not written", "err", err)
	}
}

// Note takes a record of the bus; a kind that is not kept is ignored.
func (h *History) Note(r events.Record) {
	if Unkept[r.Event] != "" {
		return
	}
	if r.Key == "" && r.Subject != "" && h.o.KeyOf != nil && ResultOf(r.Event) == "" {
		r.Key = h.o.KeyOf(&r)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.follow(&r)
	if h.o.Days() == 0 {
		h.empty()
		return
	}
	at := r.Time
	if at.IsZero() {
		at = h.o.Now().UTC()
	}
	// An event of the hour before may come late. The hour of the counters
	// itself is ahead of the clock only when the clock was put back: they
	// begin anew then, and do not wait until that hour comes again.
	if hour := at.Truncate(time.Hour); hour.After(h.hour) || hour.Before(h.hour) && h.o.Now().Before(h.hour) {
		clear(h.joined)
		clear(h.seen)
		clear(h.taken)
		h.hour = hour
	}
	rec, jk := keptRecord(r, at), ""
	if at.Truncate(time.Hour).Equal(h.hour) {
		jk = h.joins(rec)
	}
	if h.counted(jk, at) {
		return
	}
	if len(h.pending) >= h.o.MaxPending || h.bytes+rec.Size() > h.o.MaxPendingBytes {
		h.dropped++
		return
	}
	if !h.room(rec) {
		if rec, jk = over(rec); h.counted(jk, at) {
			return
		}
	}
	key := newKey(at)
	switch {
	case jk != "":
		rec.Data[DataCount] = 1
		rec.Data[DataLast] = at.Format(time.RFC3339Nano)
		h.joined[jk] = joinedRecord{key: key, rec: rec}
	case ResultOf(rec.Event) == "":
		h.seen[joinKey(rec)] = true
	}
	h.put(key, rec)
}

// counted counts an event at the time at in the record of the hour that
// joins it; false: there is none. The caller holds mu.
func (h *History) counted(jk string, at time.Time) bool {
	j, ok := h.joined[jk]
	if !ok {
		return false
	}
	n, _ := j.rec.Data[DataCount].(int) //nolint:errcheck // set by Note
	j.rec.Data[DataCount] = n + 1
	j.rec.Data[DataLast] = at.Format(time.RFC3339Nano)
	h.put(j.key, j.rec)
	return true
}

// put adds a record to those that wait for the store; the caller holds mu.
func (h *History) put(key string, r *events.Record) {
	if _, there := h.pending[key]; !there {
		h.bytes += r.Size()
	}
	h.pending[key] = r
}

// empty forgets what waits for the store and what joins the records of the
// hour; the caller holds mu.
func (h *History) empty() {
	clear(h.pending)
	h.bytes = 0
	clear(h.joined)
	clear(h.seen)
}

// keptRecord is the record as the store keeps it: no sequence number (it
// belongs to the buffer of the process), of a sign-in only keptData of data,
// and a name of an ordinary length.
func keptRecord(r events.Record, at time.Time) *events.Record {
	c := r
	c.Seq, c.Subject = 0, ""
	c.Time = at
	c.Account = events.ClipText(r.Account, maxName)
	c.Data = make(map[string]any, len(r.Data)+2)
	signIn := ResultOf(r.Event) != ""
	for k, v := range r.Data {
		if !signIn || keptData[k] {
			c.Data[k] = v
		}
	}
	return &c
}

// joinKey is what joins records: the kind, the account, the application,
// the address and the data of the event; of an event that is no sign-in also
// what else stands in it but its time and its connection. It is a hash: the
// data may be long.
func joinKey(r *events.Record) string {
	parts := make([]string, 0, 10+len(r.Data))
	parts = append(parts, r.Event, r.Key, r.Account, r.AccountHash, r.Profile, r.ClientIP, r.Reason)
	signIn := ResultOf(r.Event) != ""
	if !signIn {
		parts = append(parts, r.Level, r.Upstream, r.UpstreamServer)
	}
	keys := make([]string, 0, len(r.Data))
	for k := range r.Data {
		if !signIn || keptData[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+fmt.Sprint(r.Data[k]))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return string(sum[:])
}

// keptData are the fields of data kept of a sign-in. A name is not one of
// them: it stands in account, which Forget clears.
var keptData = map[string]bool{"app": true, "kind": true, "bind_kind": true, "form": true, "ad_data": true, "password": true, "via": true,
	"approval": true, "reason": true, "scope": true, "profile": true, "target": true, "until": true, "source": true, "failures": true,
	DataOthers: true}

// stored is a record in the store: with the key of its account, which the
// JSON of a record leaves out.
type stored struct {
	events.Record
	AccountKey string `json:"account_key,omitempty"`
	// LeftSalt is the salt of the hash of the names that stayed when those
	// of a person were taken out (chain.go).
	LeftSalt []byte `json:"zl,omitempty"`
	// Mark is the link of the record in the chain.
	chain.Mark
}

func encode(r *events.Record) ([]byte, error) {
	return json.Marshal(stored{Record: *r, AccountKey: r.Key})
}

func decode(key string, raw []byte) (events.Record, error) {
	s, err := decodeStored(key, raw)
	return s.Record, err
}

func decodeStored(key string, raw []byte) (stored, error) {
	var s stored
	if err := json.Unmarshal(raw, &s); err != nil {
		return stored{}, fmt.Errorf("sign-in history: record %s: %w", key, err)
	}
	s.Key = s.AccountKey
	s.Time, _ = time.Parse(time.RFC3339Nano, s.TS) //nolint:errcheck // a record without a time matches no period
	return s, nil
}

// RecordAccount returns the account key a stored record names; "" without
// one.
func RecordAccount(raw []byte) (string, error) {
	r, err := decode("", raw)
	return r.Key, err
}

// MovedRecord gives a stored record the account key to.
func MovedRecord(to string) func(raw []byte) ([]byte, error) {
	return func(raw []byte) ([]byte, error) {
		s, err := decodeStored("", raw)
		if err != nil {
			return nil, err
		}
		s.Key, s.AccountKey = to, to
		return json.Marshal(s)
	}
}

// Move gives the records on their way to the store the account keys of a
// new scheme, now and from now on: pairs maps the former keys to the new
// ones. The records already in the store move with the other records of
// the accounts.
func (h *History) Move(pairs map[string]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.moved == nil {
		h.moved = map[string]string{}
	}
	maps.Copy(h.moved, pairs)
	for _, r := range h.pending {
		h.follow(r)
	}
	// A former key joins nothing any more.
	clear(h.joined)
	clear(h.seen)
}

// follow gives r the key its account has after Move; the caller holds mu.
func (h *History) follow(r *events.Record) {
	if to, ok := h.moved[r.Key]; ok && r.Key != "" {
		r.Key = to
	}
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

// Flush writes the records noted since the last flush, each with its link
// in the chain (chain.go). While the store is locked they wait, up to
// MaxPending.
func (h *History) Flush() error {
	h.writing.Lock()
	defer h.writing.Unlock()
	h.mu.Lock()
	h.endHour(h.o.Now())
	if h.o.Missed != nil {
		h.missed = h.o.Missed()
	}
	switch days := h.o.Days(); {
	case days == 0:
		// The term went to 0 after the records came: none is kept.
		h.empty()
	case days < 0:
		h.mu.Unlock()
		return nil
	}
	if h.st.Locked() {
		h.mu.Unlock()
		return store.ErrLocked
	}
	w := batch{open: make(map[string]bool, len(h.joined)), records: make(map[string][]byte, len(h.pending)), lost: h.dropped + h.missed - h.noted}
	for _, j := range h.joined {
		w.open[j.key] = true
	}
	for k, r := range h.pending {
		raw, err := encode(r)
		if err != nil {
			h.mu.Unlock()
			return fmt.Errorf("sign-in history: %w", err)
		}
		w.records[k] = raw
	}
	taken := maps.Clone(h.pending)
	clear(h.pending)
	h.bytes = 0
	h.mu.Unlock()
	if h.begun && len(w.records) == 0 && w.lost == 0 && !h.due(w.open) {
		return nil
	}
	err := h.write(&w)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		for k, r := range taken {
			switch _, newer := h.pending[k]; {
			case newer:
			case w.open[k] || h.held[k]:
				// The count of the record goes on; it is written again.
				h.put(k, r)
			default:
				h.dropped++
			}
		}
		return fmt.Errorf("sign-in history: %w", err)
	}
	h.noted += w.lost
	return nil
}

// endHour ends the hour of the joined records a minute after the clock
// did: a record on its way may still belong to it. The caller holds mu.
func (h *History) endHour(now time.Time) {
	if !now.Before(h.hour.Add(time.Hour + time.Minute)) {
		clear(h.joined)
		clear(h.seen)
	}
}

// Dropped counts the records the history lost: a full queue, a locked
// store that stayed locked, a failed write.
func (h *History) Dropped() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped + h.missed
}

// Query selects records of the history; the zero fields select all.
type Query struct {
	// Since and Until bound the time: Since <= time < Until.
	Since, Until time.Time
	// Accounts are the names of one person, compared without case;
	// Hashes the same names hashed (events.hash_accounts); Keys the record
	// keys of the account, when they are known. A record with a key is of
	// the person when the key is one of Keys, whatever name it has;
	// another record when it has one of the names.
	Accounts, Hashes, Keys []string
	// Keyed leaves the records without a key out: a name alone does not
	// tell whose they are.
	Keyed bool
	// Address is one address or a network.
	Address netip.Prefix
	// App is the profile of the sign-in.
	App string
	// Result is one of Results.
	Result string
	// Types narrows the kinds; without them the sign-ins are selected
	// (Kinds), or the events of every kind with All.
	Types []string
	All   bool
	// Limit bounds the answer: the newest Limit records.
	Limit int
	// Keep selects the records a role of the console sees (nil = all).
	Keep func(r *events.Record) bool
}

// EventsOf selects the events of types, or of every kind without them; false
// when one of them is not kept in the store.
func EventsOf(types []string) (Query, bool) {
	return Query{All: len(types) == 0, Types: types}, !slices.ContainsFunc(types, func(t string) bool { return Unkept[t] != "" })
}

// Person reports a selection by a person.
func (q *Query) Person() bool { return len(q.Accounts) > 0 || len(q.Hashes) > 0 || len(q.Keys) > 0 }

// Match reports whether the record r of the history or of the buffer of
// events passes q.
func (q *Query) Match(r *events.Record) bool {
	res := ResultOf(r.Event)
	if res == "" && len(q.Types) == 0 && !q.All || q.Result != "" && res != q.Result || len(q.Types) > 0 && !slices.Contains(q.Types, r.Event) {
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
	if len(q.Keys) > 0 && r.OfEmergency() {
		return false
	}
	if r.Key != "" && len(q.Keys) > 0 {
		return slices.Contains(q.Keys, r.Key)
	}
	if q.Keyed {
		return false
	}
	if r.Account != "" {
		for _, a := range q.Accounts {
			if strings.EqualFold(a, r.Account) {
				return true
			}
		}
	}
	if r.AccountHash != "" {
		return slices.Contains(q.Hashes, r.AccountHash)
	}
	return r.Account == "" && r.Key == "" && ResultOf(r.Event) == "" && slices.ContainsFunc(events.People(r), q.names)
}

// namedInKey reports a lock of a former version that names the person in
// data.key only.
func (q *Query) namedInKey(r *events.Record) bool {
	name, _ := r.Data["key"].(string) //nolint:errcheck // "" for another type
	return r.Key == "" && r.Account == "" && r.Data["target"] == "account" && slices.ContainsFunc(q.Accounts, func(a string) bool { return strings.EqualFold(a, name) })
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

// CountOf is how many equal events a record joins; 1 for one of its own,
// whatever its data count.
func CountOf(r *events.Record) int {
	if r.Data[DataLast] == nil {
		return 1
	}
	switch c := r.Data[DataCount].(type) {
	case int:
		return max(c, 1)
	case float64:
		return max(int(c), 1)
	}
	return 1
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
	h.writing.Lock()
	h.mu.Lock()
	pending := make(map[string]events.Record, len(h.pending))
	for k, r := range h.pending {
		c := *r
		c.Data = maps.Clone(r.Data) // Note counts on in the record
		pending[k] = c
	}
	h.mu.Unlock()
	h.writing.Unlock()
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
	kinds := q.kinds()
	return h.st.ForEachRange(store.BucketSigninHistory, from, to, true, func(key string, v []byte) error {
		if _, ok := pending[key]; ok || kinds != nil && !kinds[kindOf(v)] {
			return nil
		}
		r, err := decode(key, v)
		if err != nil {
			return err
		}
		if q.Match(&r) && !fn(&r) {
			return store.ErrStop
		}
		return nil
	})
}

// kinds are the kinds of events q may match; nil for all.
func (q *Query) kinds() map[string]bool {
	of := q.Types
	switch {
	case len(of) > 0:
	case q.All:
		return nil
	default:
		of = Kinds
	}
	out := make(map[string]bool, len(of))
	for _, k := range of {
		out[k] = true
	}
	return out
}

// kindOf is the kind of the record with the JSON v, read without decoding
// the rest: a selection of a rare kind passes over every record of the term.
// Only fixed texts stand before the field.
func kindOf(v []byte) string {
	const field = `"event":"`
	_, rest, ok := bytes.Cut(v, []byte(field))
	if !ok {
		return ""
	}
	kind, _, _ := bytes.Cut(rest, []byte(`"`))
	return string(kind)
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
		h.empty()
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
			break
		}
	}
	if err := h.pruneChain(now.AddDate(0, 0, -max(days, 0))); err != nil {
		return total, fmt.Errorf("sign-in history: %w", err)
	}
	return total, nil
}

// names reports a name of the person of q, or its hash.
func (q *Query) names(name string) bool {
	return slices.Contains(q.Hashes, name) || slices.ContainsFunc(q.Accounts, func(a string) bool { return strings.EqualFold(a, name) })
}

// by reports an event about somebody else that the person of q caused, such
// as an action of an administrator.
func (q *Query) by(r *events.Record) bool {
	by, _ := r.Data["by"].(string) //nolint:errcheck // "" for another type
	return by != "" && ResultOf(r.Event) == "" && q.names(by)
}

// forgetPerson removes from r what names the person of q.
func (q *Query) forgetPerson(r *events.Record) {
	if ResultOf(r.Event) == "" {
		about := q.matchPerson(r)
		if about {
			r.Key = ""
		}
		events.TakeNames(r, q.names, about)
		return
	}
	r.Account, r.AccountHash, r.Key = "", "", ""
	for k := range r.Data {
		// Records of former versions hold more than keptData.
		if !keptData[k] && k != DataCount && k != DataLast {
			delete(r.Data, k)
		}
	}
}

// Forget removes the account from the records of a person: the names,
// their hashes and the key go, the rest of each record stays. In an event
// about somebody else that the person caused only their name goes. It returns
// how many records changed.
func (h *History) Forget(q Query) (int, error) {
	if !q.Person() {
		return 0, nil
	}
	h.writing.Lock()
	defer h.writing.Unlock()
	done := map[string]bool{}
	h.mu.Lock()
	for k, r := range h.pending {
		if q.matchPerson(r) || q.by(r) {
			q.forgetPerson(r)
			done[k] = true
		}
	}
	for k, j := range h.joined {
		if q.matchPerson(j.rec) || q.by(j.rec) || done[j.key] {
			delete(h.joined, k)
		}
	}
	h.mu.Unlock()
	var named []string
	err := h.st.ForEach(store.BucketSigninHistory, func(key string, v []byte) error {
		r, err := decode(key, v)
		if err != nil {
			return err
		}
		if q.matchPerson(&r) || q.namedInKey(&r) || q.by(&r) {
			named = append(named, key)
		}
		return nil
	})
	if err != nil {
		return len(done), err
	}
	if len(named) > 0 {
		if err := h.forget(&q, named); err != nil {
			return len(done), fmt.Errorf("sign-in history: %w", err)
		}
	}
	for _, k := range named {
		done[k] = true
	}
	return len(done), nil
}
