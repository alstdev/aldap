// Package changes keeps the log of values (SPEC §42.3): the value of a
// setting before and after a change, who changed it, when and from where,
// for privacy.change_values_days days. A secret is only named: its record
// has no value. The records are sealed with the key of the store; a key
// of the bucket is the time of the record, a number and a random suffix, so
// the keys name nobody and nothing. Every record has a link in the chain of
// the log (SPEC §43.6, internal/chain).
package changes

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// Origins of a change of a setting.
const (
	// OriginConsole: the console, its API or aldapctl gave the value.
	OriginConsole = "console"
	// OriginFile: the value of the console went and the one of the file
	// applies again.
	OriginFile = "file"
)

// ErrInvalid reports a record without what every record has, or a cursor
// that is not one.
var ErrInvalid = errors.New("invalid value")

// Change is one value before and after, as JSON text; empty: none.
type Change struct {
	// Field is the key of the setting.
	Field string `json:"f"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	// Secret marks a value that is never kept: From and To are empty.
	Secret bool `json:"s,omitempty"`
	// Origin says where the value after the change comes from.
	Origin string `json:"o,omitempty"`
}

// Record is one record of the log.
type Record struct {
	// ID is the key of the record: the cursor of Query.Before.
	ID   string    `json:"-"`
	Time time.Time `json:"t"`
	Change
	// By is the account of the administrator, the name of the API token,
	// or ipc for aldapctl on the server.
	By string `json:"by,omitempty"`
	// IP is the address the change came from; empty on the server.
	IP string `json:"ip,omitempty"`
}

// Store is what the log needs from internal/store.
type Store interface {
	DataView(fn func(*store.Tx) error) error
	DataUpdate(fn func(*store.Tx) error) error
	ForEachRange(bucket, from, to string, reverse bool, fn func(key string, value []byte) error) error
	DeleteBefore(bucket, key string, limit int) (int, error)
}

// Log is the log of values.
type Log struct {
	st  Store
	now func() time.Time
	// seq orders the records of the same moment.
	seq atomic.Uint32
	// lost counts the records that were not written, noted those of them
	// the chain names.
	lost, noted atomic.Uint64
}

// stored is a record as the store keeps it.
type stored struct {
	Record
	chain.Mark
}

// linked is the log as its chain sees it. A record names its author by
// name and is deleted at the end of the term only, so all of it is one
// hash.
var linked = chain.Log{
	Records: store.BucketChangeValues, Chain: store.BucketValuesChain,
	Read: func(raw []byte) (chain.Record, error) {
		var s stored
		if err := json.Unmarshal(raw, &s); err != nil {
			return chain.Record{}, fmt.Errorf("log of values: %w", err)
		}
		return chain.Record{Mark: s.Mark, At: s.Time, Kind: s.Field, Fields: s.Record}, nil
	},
	Marked: func(raw []byte, m chain.Mark) ([]byte, error) {
		var s stored
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("log of values: %w", err)
		}
		s.Mark = m
		return json.Marshal(s)
	},
}

// New returns the log over st; now is time.Now when nil.
func New(st Store, now func() time.Time) *Log {
	if now == nil {
		now = time.Now
	}
	return &Log{st: st, now: now}
}

// Add writes the changes by made from ip in one action, all with the same
// time. The values of a secret are dropped, whatever the caller gave.
func (l *Log) Add(by, ip string, list []Change) error {
	if len(list) == 0 {
		return nil
	}
	at := l.now().UTC()
	type rec struct {
		key string
		raw []byte
	}
	out := make([]rec, 0, len(list))
	for _, c := range list {
		if c.Field == "" {
			return fmt.Errorf("log of values: %w: a record needs a field", ErrInvalid)
		}
		if c.Secret {
			c.From, c.To = "", ""
		}
		raw, err := json.Marshal(Record{Time: at, Change: c, By: by, IP: ip})
		if err != nil {
			return fmt.Errorf("log of values: %w", err)
		}
		out = append(out, rec{l.newKey(at), raw})
	}
	lost := l.lost.Load() - l.noted.Load()
	err := l.update(func(tx *store.Tx, w *chain.Writer) error {
		if err := w.Lost(at, lost); err != nil {
			return err
		}
		for _, r := range out {
			if err := linked.Put(tx, w, r.key, r.raw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		l.lost.Add(uint64(len(out)))
		return fmt.Errorf("log of values: %w", err)
	}
	l.noted.Add(lost)
	return nil
}

// update runs fn with the chain of the log, begun over the records already
// there.
func (l *Log) update(fn func(tx *store.Tx, w *chain.Writer) error) error {
	return l.st.DataUpdate(func(tx *store.Tx) error {
		if _, err := linked.Begin(tx, l.now(), 0); err != nil {
			return err
		}
		w, err := linked.Open(tx)
		if err != nil {
			return err
		}
		if err := fn(tx, w); err != nil {
			return err
		}
		return w.Close()
	})
}

// Start begins the chain over the records already there; once begun it
// does nothing.
func (l *Log) Start() error {
	return l.update(func(*store.Tx, *chain.Writer) error { return nil })
}

// Lost counts the records that were not written.
func (l *Log) Lost() uint64 { return l.lost.Load() }

// ChainEnd is the end of the chain for a seal, with the number of the
// first link; false while there is nothing to seal.
func (l *Log) ChainEnd() (first uint64, head chain.Head, ok bool, err error) {
	err = l.st.DataView(func(tx *store.Tx) error {
		first, head, ok, err = linked.End(tx)
		return err
	})
	return first, head, ok, err
}

// Check compares every record of the log with its link (SPEC §43.6).
func (l *Log) Check(o chain.CheckOptions) (chain.State, error) {
	var out chain.State
	err := l.st.DataView(func(tx *store.Tx) (err error) {
		out, err = linked.Check(tx, o)
		return err
	})
	return out, err
}

// newKey is the key of the next record at the time at: records of the same
// moment keep their order.
func (l *Log) newKey(at time.Time) string {
	var b [6]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read returns no error
	return fmt.Sprintf("%s-%08x-%s", timeKey(at), l.seq.Add(1), hex.EncodeToString(b[:]))
}

// timeKey orders the keys by time: nanoseconds of Unix time in hex.
func timeKey(at time.Time) string { return fmt.Sprintf("%016x", max(at.UnixNano(), 0)) }

// Query selects records of the log, the newest first.
type Query struct {
	// Field selects one key and the keys under it.
	Field string
	// Before is the ID of the last record of the previous page.
	Before string
	// Limit bounds the answer (default and maximum MaxLimit).
	Limit int
}

// MaxLimit bounds the records of one answer.
const MaxLimit = 500

// matches reports a field the query selects.
func (q *Query) matches(field string) bool {
	return q.Field == "" || field == q.Field || strings.HasPrefix(field, q.Field+".") || strings.HasPrefix(field, q.Field+"[")
}

// List returns the newest records q selects, the newest first; more
// reports that older ones follow the last.
func (l *Log) List(q Query) (out []Record, more bool, err error) {
	if q.Limit <= 0 || q.Limit > MaxLimit {
		q.Limit = MaxLimit
	}
	if len(q.Before) > 64 || strings.Trim(q.Before, "0123456789abcdef-") != "" {
		return nil, false, fmt.Errorf("log of values: %w: before", ErrInvalid)
	}
	err = l.st.ForEachRange(store.BucketChangeValues, "", q.Before, true, func(key string, v []byte) error {
		var r Record
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("log of values: record %s: %w", key, store.ErrCorrupted)
		}
		if !q.matches(r.Field) {
			return nil
		}
		if len(out) == q.Limit {
			more = true
			return store.ErrStop
		}
		r.ID = key
		out = append(out, r)
		return nil
	})
	return out, more, err
}

// pruneBatch bounds the records one transaction deletes.
const pruneBatch = 10000

// Prune deletes the records older than days before now; with days 0
// every record. It returns how many went.
func (l *Log) Prune(now time.Time, days int) (int, error) {
	cut := "~" // after every key
	if days > 0 {
		cut = timeKey(now.AddDate(0, 0, -days))
	}
	total := 0
	for {
		n, err := l.st.DeleteBefore(store.BucketChangeValues, cut, pruneBatch)
		total += n
		if err != nil {
			return total, fmt.Errorf("log of values: %w", err)
		}
		if n < pruneBatch {
			break
		}
	}
	err := l.st.DataUpdate(func(tx *store.Tx) error {
		_, err := linked.Cut(tx, now.AddDate(0, 0, -max(days, 0)), 0)
		return err
	})
	if err != nil {
		return total, fmt.Errorf("log of values: %w", err)
	}
	return total, nil
}
