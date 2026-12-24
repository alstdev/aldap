// Package changes keeps the log of values (SPEC §42.3): the value of a
// setting before and after a change, who changed it, when and from where,
// for privacy.change_values_days days. A secret is only named: its record
// has no value. The records are sealed with the key of the store; a key
// of the bucket is the time of the record, a number and a random suffix, so
// the keys name nobody and nothing.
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
	PutMany(bucket string, records map[string][]byte) error
	ForEachRange(bucket, from, to string, reverse bool, fn func(key string, value []byte) error) error
	DeleteBefore(bucket, key string, limit int) (int, error)
}

// Log is the log of values.
type Log struct {
	st  Store
	now func() time.Time
	// seq orders the records of the same moment.
	seq atomic.Uint32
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
	out := make(map[string][]byte, len(list))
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
		out[l.newKey(at)] = raw
	}
	if err := l.st.PutMany(store.BucketChangeValues, out); err != nil {
		return fmt.Errorf("log of values: %w", err)
	}
	return nil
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
			return total, nil
		}
	}
}
