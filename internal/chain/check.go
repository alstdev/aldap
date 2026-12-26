package chain

// This file: the check of a chain, of its records and of its seals.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	// Ahead: a seal has a date later than now or than the seals after it.
	Ahead = "ahead"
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

// First returns the mismatch with the lower number, or the one that names
// the record when the other names only the records of a seal it is among;
// nil when both are.
func First(a, b *Mismatch) *Mismatch {
	switch {
	case a == nil:
		return b
	case b == nil, b.among(a):
		return a
	case a.among(b), b.Number < a.Number:
		return b
	}
	return a
}

// among reports a mismatch of a seal, m, among whose records x is.
func (m *Mismatch) among(x *Mismatch) bool {
	return m.Reason == Seal && x.Reason != Seal && m.Number <= x.Number && x.Number <= m.To
}

// Walked is what a walk over a chain found.
type Walked struct {
	Cut  Cut
	Head Head
	// Last is the number of the last link there.
	Last uint64
	// Bad is the first link that does not follow the one before; the
	// links after it are read all the same.
	Bad *Mismatch
}

func (w *Walked) bad(m *Mismatch) { w.Bad = First(w.Bad, m) }

// Walk reads the chain of bucket, the oldest link first, gives every link
// with its hash to each and checks that every link follows the one before
// and that the chain ends where it says. A chain that has not begun is
// empty; one whose end or checkpoint does not open is a mismatch without a
// number. The link belongs to the caller; an error of each ends the walk.
func Walk(tx Tx, bucket string, each func(l *Link, hash []byte) error) (*Walked, error) {
	w := &Walked{}
	_, cutErr := read(tx, bucket, keyCut, &w.Cut)
	_, headErr := read(tx, bucket, keyHead, &w.Head)
	for _, err := range []error{cutErr, headErr} {
		if errors.Is(err, store.ErrCorrupted) {
			return &Walked{Bad: &Mismatch{Reason: Unreadable}}, nil
		}
		if err != nil {
			return nil, err
		}
	}
	w.Last = w.Cut.N
	f := follower{w: w, prev: w.Cut.Hash, before: &Mismatch{Reason: Changed, Number: w.Cut.N}}
	var broken error
	err := tx.ForEach(bucket, func(key string, value []byte) error {
		if special(key) {
			return errStop
		}
		l := &Link{}
		if err := json.Unmarshal(value, l); err != nil {
			return fmt.Errorf("chain: %w", store.ErrCorrupted)
		}
		if l.N != w.Last+1 || key != linkKey(l.N) {
			w.bad(&Mismatch{Reason: Missing, Number: w.Last + 1})
			return errStop
		}
		w.Last++
		hash := l.Hash()
		f.link(l, hash)
		if broken = each(l, hash); broken != nil {
			return errStop
		}
		return nil
	})
	switch {
	case broken != nil:
		return nil, broken
	case errors.Is(err, store.ErrCorrupted):
		// A link that does not open is as good as gone.
		w.bad(&Mismatch{Reason: Missing, Number: w.Last + 1})
	case err != nil && !errors.Is(err, errStop):
		return nil, err
	}
	f.end()
	return w, nil
}

// follower checks the hashes of the links of a walk.
type follower struct {
	w *Walked
	// endless: where the chain ends is not known.
	endless bool
	// prev is the hash the next link names, before the mismatch of the
	// link it is the hash of; first: no link was read yet.
	prev   []byte
	before *Mismatch
	first  bool
	some   bool
	// doubt is a link that does not follow the one before, with its hash:
	// the next link tells which of the two was changed.
	doubt     *Mismatch
	doubtHash []byte
	found     bool
}

func (f *follower) link(l *Link, hash []byte) {
	w := f.w
	if !f.endless && w.Head.N >= w.Cut.N && l.N > w.Head.N {
		// The chain ends before these links: they are none of it.
		w.bad(mismatchAt(l, Extra))
		return
	}
	switch {
	case f.found:
	case f.doubt != nil:
		// When this link follows the one in doubt, that one is as it was
		// written, and the one before it is not.
		if bytes.Equal(l.Prev, f.doubtHash) && !f.first {
			w.bad(f.before)
		} else {
			w.bad(f.doubt)
		}
		f.found = true
	case bytes.Equal(l.Prev, f.prev):
		f.prev, f.before = hash, mismatchAt(l, Changed)
	default:
		f.doubt, f.doubtHash, f.first = mismatchAt(l, Changed), hash, !f.some
	}
	f.some = true
}

func (f *follower) end() {
	w := f.w
	last := w.Last
	if !f.endless && w.Head.N >= w.Cut.N && w.Head.N < last {
		last = w.Head.N
	}
	switch {
	case f.found:
	case f.doubt != nil && f.first:
		w.bad(f.doubt)
	case f.doubt != nil:
		w.bad(f.before)
	case w.Bad != nil || f.endless:
	case w.Head.N > last:
		w.bad(&Mismatch{Reason: Missing, Number: last + 1})
	case w.Head.N < last, !bytes.Equal(w.Head.Hash, f.prev):
		w.bad(f.before)
	}
}

// mismatchAt is a mismatch of the link l.
func mismatchAt(l *Link, reason string) *Mismatch {
	return &Mismatch{Reason: reason, Number: l.N, Time: l.T, Action: l.Kind}
}

// Report is a chain read from the store.
type Report struct {
	Walked
	Links []Link

	hashes [][]byte
}

// Read reads the whole chain of bucket (Walk).
func Read(tx Tx, bucket string) (*Report, error) {
	r := &Report{}
	w, err := Walk(tx, bucket, func(l *Link, hash []byte) error {
		r.Links, r.hashes = append(r.Links, *l), append(r.hashes, hash)
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.Walked = *w
	return r, nil
}

// At is a mismatch of the link n with its time and action.
func (r *Report) At(n uint64, reason string) *Mismatch {
	if n <= r.Cut.N || n > r.Cut.N+uint64(len(r.Links)) {
		return &Mismatch{Reason: reason, Number: n}
	}
	return mismatchAt(&r.Links[n-r.Cut.N-1], reason)
}

// Lag is how much later than the time of a record its link may be written:
// a record joined for an hour gets its link when the hour is over. The
// check forgives as much in the times it compares, small steps of the
// clock included.
const Lag = 2 * time.Hour

// Point is an end of the chain kept somewhere else: a seal.
type Point struct {
	// Day is when the point was made, as its file writes it.
	Day string
	// At is that time; zero: the beginning of Day.
	At time.Time
	Head
}

func (p *Point) at() time.Time {
	if !p.At.IsZero() || p.Day == "" {
		return p.At
	}
	at, _ := time.Parse(time.DateOnly, p.Day) //nolint:errcheck // a day that is none is the zero time
	return at
}

// Hold compares the chain with the points and returns the first that does
// not match. lawful is the time the records may be deleted up to, by the
// rule the caller computes: what the checkpoint of the chain says of itself
// proves nothing. Points of links deleted by the rule match.
func (r *Report) Hold(points []Point, lawful time.Time) *Mismatch {
	h := newHolder(r.Cut, points, lawful)
	for i := range r.Links {
		h.link(r.Links[i].N, r.hashes[i])
	}
	return h.end(r.Last)
}

// holder compares the links of a chain, one after another, with points.
type holder struct {
	// points are the points still to compare, by number; good is the
	// number of the last one that matched.
	points []Point
	good   uint64
	// compared counts the points compared with a hash.
	compared int
	bad      *Mismatch
}

func newHolder(cut Cut, points []Point, lawful time.Time) *holder {
	h := &holder{points: slices.Clone(points), good: cut.N}
	slices.SortStableFunc(h.points, func(a, b Point) int { return cmp.Compare(a.N, b.N) })
	limit := cut.Before
	if lawful.Before(limit) {
		limit = lawful
	}
	for len(h.points) > 0 && h.points[0].N < cut.N {
		if p := &h.points[0]; h.bad == nil && !p.at().Add(-Lag).Before(limit) {
			h.bad = &Mismatch{Reason: Early, Number: p.N + 1, To: cut.N, Date: p.Day}
		}
		h.points = h.points[1:]
	}
	if h.bad == nil && cut.N > 0 && cut.Before.After(lawful.Add(Lag)) {
		h.bad = &Mismatch{Reason: Early, Number: cut.N}
	}
	h.link(cut.N, cut.Hash)
	return h
}

// link compares the points of the link n.
func (h *holder) link(n uint64, hash []byte) {
	for len(h.points) > 0 && h.points[0].N == n {
		p := &h.points[0]
		h.compared++
		switch {
		case h.bad != nil:
		case !bytes.Equal(hash, p.Hash):
			h.bad = &Mismatch{Reason: Seal, Number: min(h.good+1, p.N), To: p.N, Date: p.Day}
		default:
			h.good = p.N
		}
		h.points = h.points[1:]
	}
}

// end returns the first mismatch; last is the last link there.
func (h *holder) end(last uint64) *Mismatch {
	if h.bad == nil && len(h.points) > 0 {
		p := &h.points[0]
		return &Mismatch{Reason: Short, Number: last + 1, To: p.N, Date: p.Day}
	}
	return h.bad
}

// Stream checks links that stand elsewhere than in a bucket: the lines of
// a file, each with its number and the hash of the line before.
type Stream struct {
	w Walked
	f follower
	// holds compare the links with the points of several logs.
	holds []*holder
	// stopped: a number is missing, and nothing after it is compared.
	stopped bool
}

// NewStream starts at the link after cut; head is where the chain ends,
// nil when that is not known.
func NewStream(cut Head, head *Head) *Stream {
	s := &Stream{w: Walked{Cut: Cut{Head: cut}, Last: cut.N}}
	s.f = follower{w: &s.w, prev: cut.Hash, before: &Mismatch{Reason: Changed, Number: cut.N}, endless: head == nil}
	if head != nil {
		s.w.Head = *head
	}
	return s
}

// Compare compares the links with points too. The links before the first
// one are gone by a rule of the caller.
func (s *Stream) Compare(points []Point) {
	h := &holder{good: s.w.Cut.N}
	for _, p := range points {
		if p.N >= s.w.Cut.N {
			h.points = append(h.points, p)
		}
	}
	slices.SortStableFunc(h.points, func(a, b Point) int { return cmp.Compare(a.N, b.N) })
	h.link(s.w.Cut.N, s.w.Cut.Hash)
	s.holds = append(s.holds, h)
}

// Add gives the next link with its number, the hash it names of the one
// before and its own.
func (s *Stream) Add(n uint64, prev, hash []byte) {
	switch {
	case s.stopped:
		return
	case n > s.w.Last+1:
		s.Fail(&Mismatch{Reason: Missing, Number: s.w.Last + 1, To: n - 1})
		s.stopped = true
		return
	case n <= s.w.Last:
		s.Fail(&Mismatch{Reason: Extra, Number: n})
		s.stopped = true
		return
	}
	s.w.Last = n
	s.f.link(&Link{N: n, Prev: prev}, hash)
	for _, h := range s.holds {
		h.link(n, hash)
	}
}

// Last is the number of the last link given.
func (s *Stream) Last() uint64 { return s.w.Last }

// Fail adds a mismatch the caller found.
func (s *Stream) Fail(m *Mismatch) { s.w.bad(m) }

// Failed reports whether a mismatch was found already.
func (s *Stream) Failed() bool { return s.w.Bad != nil }

// End returns the first mismatch: of the links, else of the points given
// to Compare.
func (s *Stream) End() *Mismatch {
	s.f.end()
	bad := s.w.Bad
	for _, h := range s.holds {
		bad = First(bad, h.end(s.w.Last))
	}
	return bad
}

// Matched is End for links of which some may be later or earlier than the
// points, and which only one of the lists of points belongs to: it tells
// too whether a point of that list was compared.
func (s *Stream) Matched() (bad *Mismatch, compared bool) {
	s.f.end()
	for _, h := range s.holds {
		if h.compared == 0 {
			continue
		}
		if h.bad == nil {
			return s.w.Bad, true
		}
		bad, compared = h.bad, true
	}
	return First(s.w.Bad, bad), compared
}
