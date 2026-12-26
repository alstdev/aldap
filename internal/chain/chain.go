// Package chain ties the records of a log to one another (SPEC §42.4). A
// link holds the number of its record, the hash of the record and the hash
// of the link before it, so a record changed, taken out or moved later no
// longer matches the links after it. The hash of the last link, kept
// outside the store as a seal, holds everything before it.
//
// A link names nobody: what it keeps of a record is its time, its action
// and a salted hash. The salt stays with the record, so the hash of a
// record that is gone tells nothing about it.
package chain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"aldap/internal/store"
)

// Tx is what a chain needs of a transaction of internal/store.
type Tx interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// Keys of the records of a chain bucket that are not links. They stand
// after every link: the keys of links are hexadecimal.
const (
	keyHead = "head"
	keyCut  = "start"
	// keyOlder is there while the records older than the chain are being
	// linked (Log.Begin).
	keyOlder = "older"
	// keyHeld starts the key of a record that gets its link later
	// (Log.Hold).
	keyHeld = "held/"
)

// special reports a key of a chain bucket that is no link; all of them
// stand after the links.
func special(key string) bool {
	return key == keyHead || key == keyCut || key == keyOlder || strings.HasPrefix(key, keyHeld)
}

// errStop ends a walk.
var errStop = errors.New("stop")

// Link is one link of a chain.
type Link struct {
	N uint64    `json:"n"`
	T time.Time `json:"t"`
	// Kind is the action of the record, or what a note says.
	Kind string `json:"k"`
	// Ref is the key of the record in its bucket (Log). The hash of the
	// link leaves it out and Body holds it: when the record is deleted
	// with a person, the key goes too and the chain holds.
	Ref string `json:"r,omitempty"`
	// Prev is the hash of the link before; empty for the first link.
	Prev []byte `json:"p,omitempty"`
	// Body is the hash of the record (Body); empty for a note.
	Body []byte `json:"b,omitempty"`
	// Data is what a note keeps, itself a part of the chain.
	Data json.RawMessage `json:"d,omitempty"`
}

// Note reports whether the link is a note of the chain itself, without a
// record.
func (l *Link) Note() bool { return len(l.Body) == 0 }

// Hash is the hash of the link.
func (l *Link) Hash() []byte {
	h := sha256.New()
	var fixed [16]byte
	binary.BigEndian.PutUint64(fixed[:8], l.N)
	binary.BigEndian.PutUint64(fixed[8:], uint64(l.T.UnixNano()))
	part(h, []byte("aldap log link 1"))
	part(h, fixed[:])
	part(h, []byte(l.Kind))
	part(h, l.Prev)
	part(h, l.Body)
	part(h, l.Data)
	return h.Sum(nil)
}

// part writes b with its length, so that no two lists of parts give the
// same bytes.
func part(h interface{ Write([]byte) (int, error) }, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	_, _ = h.Write(n[:]) //nolint:errcheck // a hash never fails
	_, _ = h.Write(b)    //nolint:errcheck // a hash never fails
}

// Salt returns the salt of one record.
func Salt() ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("chain: %w", err)
	}
	return salt, nil
}

// Body is the hash of a record: v as JSON with the salt of the record.
func Body(salt []byte, v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("chain: %w", err)
	}
	h := sha256.New()
	part(h, []byte("aldap log record 1"))
	part(h, salt)
	part(h, raw)
	return h.Sum(nil), nil
}

// Head is the end of a chain: the number and the hash of its last link.
type Head struct {
	N    uint64 `json:"n"`
	Hash []byte `json:"h"`
}

// Cut is the checkpoint a chain keeps of the links deleted at the end of
// their term: the last of them and the time all of them are older than.
type Cut struct {
	Head
	Before time.Time `json:"before"`
}

// Writer adds links to a chain inside one transaction.
type Writer struct {
	tx     Tx
	bucket string
	head   Head
	found  bool
}

// Open reads the end of the chain of bucket.
func Open(tx Tx, bucket string) (*Writer, error) {
	w := &Writer{tx: tx, bucket: bucket}
	found, err := read(tx, bucket, keyHead, &w.head)
	w.found = found
	return w, err
}

// read reads the record key of a chain bucket into v; false: there is
// none.
func read(tx Tx, bucket, key string, v any) (bool, error) {
	raw, err := tx.Get(bucket, key)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return false, fmt.Errorf("chain: %w", store.ErrCorrupted)
	}
	return true, nil
}

// HeadOf returns the end of the chain of bucket.
func HeadOf(tx Tx, bucket string) (Head, error) {
	w, err := Open(tx, bucket)
	if err != nil {
		return Head{}, err
	}
	return w.head, nil
}

// Started reports whether the chain has begun.
func (w *Writer) Started() bool { return w.found }

// Head is the end of the chain with the links added so far.
func (w *Writer) Head() Head { return w.head }

// Next is the number the next link gets.
func (w *Writer) Next() uint64 { return w.head.N + 1 }

// Record adds the link of a record with the hash body.
func (w *Writer) Record(at time.Time, kind string, body []byte) error {
	return w.add(Link{T: at, Kind: kind, Body: body})
}

// Note adds a note of the chain itself: data must name nobody.
func (w *Writer) Note(at time.Time, kind string, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("chain: %w", err)
	}
	return w.add(Link{T: at, Kind: kind, Data: raw})
}

func (w *Writer) add(l Link) error {
	l.N, l.Prev, l.T = w.Next(), w.head.Hash, l.T.UTC()
	raw, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("chain: %w", err)
	}
	if err := w.tx.Put(w.bucket, linkKey(l.N), raw); err != nil {
		return err
	}
	w.head = Head{N: l.N, Hash: l.Hash()}
	return nil
}

// Close writes the end of the chain; every writer that added links needs
// it before its transaction ends.
func (w *Writer) Close() error {
	raw, err := json.Marshal(w.head)
	if err != nil {
		return fmt.Errorf("chain: %w", err)
	}
	return w.tx.Put(w.bucket, keyHead, raw)
}

func linkKey(n uint64) string { return fmt.Sprintf("%016x", n) }

// Cut deletes the links at the beginning of the chain older than before
// and keeps the checkpoint. It returns the number of the last link
// deleted; 0: none was. A link is deleted only when every link before it
// is: after a clock set back or ahead the chain keeps more, never less.
func (w *Writer) Cut(before time.Time) (uint64, error) {
	last, _, err := w.cut(before, 0)
	return last, err
}

// cut is Cut for at most limit links (0: all); more tells that others are
// older than before too.
func (w *Writer) cut(before time.Time, limit int) (upTo uint64, more bool, err error) {
	var last Head
	var keys []string
	err = w.tx.ForEach(w.bucket, func(key string, value []byte) error {
		if special(key) {
			return errStop
		}
		var l Link
		if err := json.Unmarshal(value, &l); err != nil {
			return fmt.Errorf("chain: %w", store.ErrCorrupted)
		}
		if !l.T.Before(before) {
			return errStop
		}
		if limit > 0 && len(keys) == limit {
			more = true
			return errStop
		}
		last = Head{N: l.N, Hash: l.Hash()}
		keys = append(keys, key)
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return 0, false, err
	}
	if len(keys) == 0 {
		return 0, false, nil
	}
	for _, k := range keys {
		if err := w.tx.Delete(w.bucket, k); err != nil {
			return 0, false, err
		}
	}
	raw, err := json.Marshal(Cut{Head: last, Before: before.UTC()})
	if err != nil {
		return 0, false, fmt.Errorf("chain: %w", err)
	}
	return last.N, more, w.tx.Put(w.bucket, keyCut, raw)
}
