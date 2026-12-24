package chain

// This file: the check of a chain, of its records and of its seals.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"aldap/internal/store"
)

// Reasons of a mismatch.
const (
	// Changed: the record or its link is not the one that was written.
	Changed = "changed"
	// Missing: a record or a link is gone.
	Missing = "missing"
	// Extra: a record that no link names.
	Extra = "extra"
	// Seal: the records up to the seal are not those it was made of.
	Seal = "seal"
	// Short: the log ends before the seal does.
	Short = "short"
	// Early: records were deleted before their term.
	Early = "early"
	// Damaged: a line of the file of the seals is not a seal.
	Damaged = "damaged"
	// Gone: the last seal written is not in the file.
	Gone = "gone"
	// Unreadable: the end or the checkpoint of the chain does not open.
	Unreadable = "unreadable"
)

// Mismatch is where a chain does not hold.
type Mismatch struct {
	Reason string `json:"reason"`
	// Number is the first record that does not match; To, for a seal, the
	// last one it may be. 0 for a record without a number.
	Number uint64 `json:"number"`
	To     uint64 `json:"to,omitempty"`
	// Time and Action are those of the link; zero without one.
	Time   time.Time `json:"time,omitzero"`
	Action string    `json:"action,omitempty"`
	// Date is the day of the seal.
	Date string `json:"date,omitempty"`
}

// First returns the mismatch with the lower number; nil when both are.
func First(a, b *Mismatch) *Mismatch {
	if a == nil || b != nil && b.Number < a.Number {
		return b
	}
	return a
}

// Report is a chain read from the store.
type Report struct {
	Cut   Cut
	Head  Head
	Links []Link
	// Bad is the first link that does not follow the one before; the
	// links after it are read all the same.
	Bad *Mismatch

	hashes [][]byte
}

// Read reads the chain of bucket and checks that every link follows the
// one before and that the chain ends where it says. A chain that has not
// begun is empty; one whose end or checkpoint does not open is a mismatch
// without a number.
func Read(tx Tx, bucket string) (*Report, error) {
	r := &Report{}
	_, cutErr := read(tx, bucket, keyCut, &r.Cut)
	_, headErr := read(tx, bucket, keyHead, &r.Head)
	for _, err := range []error{cutErr, headErr} {
		if errors.Is(err, store.ErrCorrupted) {
			return &Report{Bad: &Mismatch{Reason: Unreadable}}, nil
		}
		if err != nil {
			return nil, err
		}
	}
	stop := errors.New("stop")
	next := r.Cut.N + 1
	err := tx.ForEach(bucket, func(key string, value []byte) error {
		if key == keyHead || key == keyCut {
			return stop
		}
		var l Link
		if err := json.Unmarshal(value, &l); err != nil {
			return fmt.Errorf("chain: %w", store.ErrCorrupted)
		}
		if l.N != next || key != linkKey(next) {
			r.bad(&Mismatch{Reason: Missing, Number: next})
			return stop
		}
		next++
		r.Links = append(r.Links, l)
		r.hashes = append(r.hashes, l.Hash())
		return nil
	})
	switch {
	case errors.Is(err, store.ErrCorrupted):
		// A link that does not open is as good as gone.
		r.bad(&Mismatch{Reason: Missing, Number: next})
	case err != nil && !errors.Is(err, stop):
		return nil, err
	}
	r.follow()
	return r, nil
}

func (r *Report) bad(m *Mismatch) { r.Bad = First(r.Bad, m) }

// follow checks the hashes of the links read.
func (r *Report) follow() {
	links, last := r.Links, r.Cut.N+uint64(len(r.Links))
	if r.Head.N >= r.Cut.N && r.Head.N < last {
		// The chain ends before these links: they are none of it.
		r.bad(r.At(r.Head.N+1, Extra))
		links, last = links[:r.Head.N-r.Cut.N], r.Head.N
	}
	prev := r.Cut.Hash
	for i := range links {
		if bytes.Equal(links[i].Prev, prev) {
			prev = r.hashes[i]
			continue
		}
		// Either the link before is not the one this link followed, or
		// this link is another one. When the next link follows this one,
		// this one is as it was written.
		at := i
		if i > 0 && (i+1 == len(links) || bytes.Equal(links[i+1].Prev, r.hashes[i])) {
			at = i - 1
		}
		r.bad(r.At(links[at].N, Changed))
		return
	}
	switch {
	case r.Bad != nil:
	case r.Head.N > last:
		r.bad(&Mismatch{Reason: Missing, Number: last + 1})
	case r.Head.N < last, !bytes.Equal(r.Head.Hash, prev):
		r.bad(r.At(last, Changed))
	}
}

// At is a mismatch of the link n with its time and action.
func (r *Report) At(n uint64, reason string) *Mismatch {
	m := &Mismatch{Reason: reason, Number: n}
	if l := r.link(n); l != nil {
		m.Time, m.Action = l.T, l.Kind
	}
	return m
}

func (r *Report) link(n uint64) *Link {
	if n <= r.Cut.N || n > r.Cut.N+uint64(len(r.Links)) {
		return nil
	}
	return &r.Links[n-r.Cut.N-1]
}

// Point is an end of the chain kept somewhere else: a seal.
type Point struct {
	// Day is the day the point was made (time.DateOnly).
	Day string
	Head
}

// Hold compares the chain with the points, the oldest first, and returns
// the first that does not match. Points of links deleted at the end of
// their term match when the deletion took no record written after its
// limit.
func (r *Report) Hold(points []Point) *Mismatch {
	good, last := r.Cut.N, r.Cut.N+uint64(len(r.Links))
	limit := r.Cut.Before.UTC().Format(time.DateOnly)
	for _, p := range points {
		hash := r.Cut.Hash
		switch {
		case p.N < r.Cut.N:
			if p.Day >= limit {
				return &Mismatch{Reason: Early, Number: p.N + 1, To: r.Cut.N, Date: p.Day}
			}
			continue
		case p.N > last:
			return &Mismatch{Reason: Short, Number: last + 1, To: p.N, Date: p.Day}
		case p.N > r.Cut.N:
			hash = r.hashes[p.N-r.Cut.N-1]
		}
		if !bytes.Equal(hash, p.Hash) {
			return &Mismatch{Reason: Seal, Number: min(good+1, p.N), To: p.N, Date: p.Day}
		}
		good = p.N
	}
	return nil
}
