package chain

// This file: a log whose records stand in a bucket of their own (SPEC
// §43.6): the sign-in history and the logs of values. The link of a record
// holds its key, so the check reads one record at a time, however long the
// log is. The hash of a record holds what names people as a salted hash of
// its own: an anonymisation takes the names and that salt away, a note of
// the chain says from which records, and the chain still holds.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"aldap/internal/store"
)

// Kinds of the notes of a Log.
const (
	// noteStart ends the records written before the chain began.
	noteStart = "start"
	// noteRemoved names records deleted before their term, with the
	// person they were about.
	noteRemoved = "removed"
	// noteForgotten names records the names were taken out of.
	noteForgotten = "forgotten"
	// noteMoved holds the pairs of a move of the account keys.
	noteMoved = "moved"
	// noteLost counts records that were never written.
	noteLost = "lost"
)

// notePart bounds the records and pairs one note holds.
const notePart = 1000

type startNote struct {
	Records int `json:"records"`
}

type numbersNote struct {
	Numbers []uint64 `json:"numbers"`
	// As stands in the place of the names of noteForgotten.
	As string `json:"as,omitempty"`
}

type movedNote struct {
	Pairs map[string]string `json:"pairs"`
}

type lostNote struct {
	Count uint64 `json:"count"`
}

// LogTx is what a Log needs of a transaction of internal/store.
type LogTx interface {
	Tx
	Keys(bucket string) ([]string, error)
	Count(bucket string) (int, error)
	ForEachFrom(bucket, from string, fn func(key string, value []byte) error) error
}

// Mark is what a record keeps of its link; it stands in the JSON of the
// record.
type Mark struct {
	// N is the number of the link; 0: the record has none yet.
	N    uint64 `json:"n,omitempty"`
	Salt []byte `json:"z,omitempty"`
	// NameHash is the hash of the names with NameSalt; a record whose
	// names are gone has no NameSalt.
	NameSalt []byte `json:"zn,omitempty"`
	NameHash []byte `json:"hn,omitempty"`
}

// Record is a record as the chain sees it.
type Record struct {
	Mark Mark
	At   time.Time
	Kind string
	// Fields is what of the record never changes, as JSON.
	Fields any
	// Names is what names people in the record while it belongs to the
	// account key account, as JSON; nil: nothing does.
	Names func(account string) any
	// Account is the key of the account the record belongs to now.
	Account string
	// Left is what stands in the place of the names once they are gone.
	Left string
}

// Log is a log with a chain.
type Log struct {
	// Records and Chain are its buckets.
	Records, Chain string
	// Read reads a stored record.
	Read func(value []byte) (Record, error)
	// Marked returns the stored record value with the mark m.
	Marked func(value []byte, m Mark) ([]byte, error)
	// Removes tells that records go with the person they are about
	// (Remove); in any other log a record that is gone early is missing,
	// whatever a note says.
	Removes bool
	// Forgets reports whether as is what an anonymisation leaves in the
	// place of the names of a record; nil: no name is ever taken out.
	Forgets func(as string) bool
}

// body is the hash of the record key.
func body(key string, r *Record) ([]byte, error) {
	return Body(r.Mark.Salt, struct {
		Key      string `json:"key"`
		Fields   any    `json:"fields"`
		NameHash []byte `json:"names,omitempty"`
	}{key, r.Fields, r.Mark.NameHash})
}

// Open opens the chain of the log.
func (l *Log) Open(tx Tx) (*Writer, error) { return Open(tx, l.Chain) }

// End is the end of the chain for a seal, with the first link there; false
// while the chain has not begun or its older records are still being
// linked.
func (l *Log) End(tx Tx) (first uint64, head Head, ok bool, err error) {
	w, err := l.Open(tx)
	if err != nil || !w.Started() {
		return 0, Head{}, false, err
	}
	var o older
	if going, err := read(tx, l.Chain, keyOlder, &o); going || err != nil {
		return 0, Head{}, false, err
	}
	var cut Cut
	if _, err := read(tx, l.Chain, keyCut, &cut); err != nil {
		return 0, Head{}, false, err
	}
	return cut.N + 1, w.head, true, nil
}

// Put stores value under key with the next link of w.
func (l *Log) Put(tx Tx, w *Writer, key string, value []byte) error {
	r, err := l.Read(value)
	if err != nil {
		return err
	}
	r.Mark = Mark{N: w.Next()}
	if r.Mark.Salt, err = Salt(); err != nil {
		return err
	}
	if r.Names != nil {
		if r.Mark.NameSalt, err = Salt(); err != nil {
			return err
		}
		if r.Mark.NameHash, err = Body(r.Mark.NameSalt, r.Names(r.Account)); err != nil {
			return err
		}
	}
	sum, err := body(key, &r)
	if err != nil {
		return err
	}
	raw, err := l.Marked(value, r.Mark)
	if err != nil {
		return err
	}
	if err := tx.Put(l.Records, key, raw); err != nil {
		return err
	}
	return w.add(Link{T: r.At, Kind: r.Kind, Ref: key, Body: sum})
}

// Hold stores value under key without a link: the record still changes. It
// gets its link from Settle.
func (l *Log) Hold(tx Tx, key string, value []byte) error {
	if err := tx.Put(l.Records, key, value); err != nil {
		return err
	}
	return tx.Put(l.Chain, keyHeld+key, []byte("{}"))
}

// Settle gives the held record key its link; value is the record now, nil:
// as it is stored. A record that is gone meanwhile gets none.
func (l *Log) Settle(tx Tx, w *Writer, key string, value []byte) error {
	if err := tx.Delete(l.Chain, keyHeld+key); err != nil {
		return err
	}
	stored, err := tx.Get(l.Records, key)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if value == nil {
		value = stored
	}
	return l.Put(tx, w, key, value)
}

// Held lists the keys of the held records.
func (l *Log) Held(tx LogTx) ([]string, error) {
	var out []string
	err := tx.ForEachFrom(l.Chain, keyHeld, func(key string, _ []byte) error {
		rest, ok := strings.CutPrefix(key, keyHeld)
		if !ok {
			return errStop
		}
		out = append(out, rest)
		return nil
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	return out, err
}

// Lost notes that n records of the log were not written.
func (w *Writer) Lost(now time.Time, n uint64) error {
	if n == 0 {
		return nil
	}
	return w.Note(now, noteLost, lostNote{Count: n})
}

// Lost is how many records ln says were not written.
func (ln *Link) Lost() (uint64, error) {
	if ln.Kind != noteLost || !ln.Note() {
		return 0, nil
	}
	var n lostNote
	err := json.Unmarshal(ln.Data, &n)
	return n.Count, err
}

// older is the state of Begin between its transactions.
type older struct {
	// Key is the last record linked, Records how many were.
	Key     string `json:"key"`
	Records int    `json:"records"`
}

// Begin links the records written before the log had a chain, in the order
// of their keys and at most limit of them (0: all); it is done when it
// reports true, and then does nothing more.
func (l *Log) Begin(tx LogTx, now time.Time, limit int) (done bool, err error) {
	w, err := l.Open(tx)
	if err != nil {
		return false, err
	}
	var o older
	going, err := read(tx, l.Chain, keyOlder, &o)
	if err != nil || w.Started() && !going {
		return !going, err
	}
	type found struct {
		key   string
		value []byte
	}
	var batch []found
	read := 0
	err = tx.ForEachFrom(l.Records, o.Key+"\x00", func(key string, value []byte) error {
		if limit > 0 && read == limit {
			return errStop
		}
		read++
		o.Key = key
		// The records written meanwhile have their link or get it later.
		if r, err := l.Read(value); err != nil {
			return err
		} else if r.Mark.N > 0 {
			return nil
		}
		if _, err := tx.Get(l.Chain, keyHeld+key); !errors.Is(err, store.ErrNotFound) {
			return err
		}
		batch = append(batch, found{key, bytes.Clone(value)})
		return nil
	})
	done = err == nil
	if err != nil && !errors.Is(err, errStop) {
		return false, err
	}
	for i := range batch {
		if err := l.Put(tx, w, batch[i].key, batch[i].value); err != nil {
			return false, err
		}
	}
	o.Records += len(batch)
	if done {
		if going {
			if err := tx.Delete(l.Chain, keyOlder); err != nil {
				return false, err
			}
		}
		if err := w.Note(now, noteStart, startNote{Records: o.Records}); err != nil {
			return false, err
		}
		return true, w.Close()
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return false, fmt.Errorf("chain: %w", err)
	}
	if err := tx.Put(l.Chain, keyOlder, raw); err != nil {
		return false, err
	}
	return false, w.Close()
}

// Cut deletes the links of the records older than before, at most limit of
// them (0: all); more tells that others are older too. The records go
// before their links do.
func (l *Log) Cut(tx Tx, before time.Time, limit int) (more bool, err error) {
	w, err := l.Open(tx)
	if err != nil {
		return false, err
	}
	_, more, err = w.cut(before, limit)
	return more, err
}

// Forget takes the names out of the records keys: strip returns a stored
// record without them. A record that is gone is left out. It returns how
// many were changed.
func (l *Log) Forget(tx Tx, w *Writer, now time.Time, keys []string, strip func(value []byte) ([]byte, error)) (int, error) {
	noted := map[string][]uint64{}
	n := 0
	for _, key := range keys {
		value, err := tx.Get(l.Records, key)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return n, err
		}
		r, err := l.Read(value)
		if err != nil {
			return n, err
		}
		if value, err = strip(value); err != nil {
			return n, err
		}
		if r.Mark.N > 0 {
			after, err := l.Read(value)
			if err != nil {
				return n, err
			}
			r.Mark.NameSalt = nil
			if value, err = l.Marked(value, r.Mark); err != nil {
				return n, err
			}
			noted[after.Left] = append(noted[after.Left], r.Mark.N)
		}
		if err := tx.Put(l.Records, key, value); err != nil {
			return n, err
		}
		n++
	}
	for _, as := range slices.Sorted(maps.Keys(noted)) {
		if err := w.numbers(now, noteForgotten, as, noted[as]); err != nil {
			return n, err
		}
	}
	return n, nil
}

// Remove deletes the records keys before their term, with the person they
// are about; their links no longer have the key, which may name the person.
func (l *Log) Remove(tx Tx, w *Writer, now time.Time, keys []string) error {
	var gone []uint64
	for _, key := range keys {
		// A record that does not open goes too: its link stays, and the
		// check names it.
		var r Record
		value, err := tx.Get(l.Records, key)
		if err == nil {
			r, err = l.Read(value)
		}
		if err != nil && !errors.Is(err, store.ErrCorrupted) {
			return err
		}
		if err := tx.Delete(l.Records, key); err != nil {
			return err
		}
		if err != nil || r.Mark.N == 0 {
			continue
		}
		gone = append(gone, r.Mark.N)
		var ln Link
		ok, err := readLink(tx, l.Chain, r.Mark.N, &ln)
		if err != nil {
			return err
		}
		if ok && ln.Ref == key {
			ln.Ref = ""
			raw, err := json.Marshal(ln)
			if err != nil {
				return fmt.Errorf("chain: %w", err)
			}
			if err := tx.Put(l.Chain, linkKey(ln.N), raw); err != nil {
				return err
			}
		}
	}
	return w.numbers(now, noteRemoved, "", gone)
}

func readLink(tx Tx, bucket string, n uint64, l *Link) (bool, error) {
	return read(tx, bucket, linkKey(n), l)
}

// numbers notes the numbers of records.
func (w *Writer) numbers(now time.Time, kind, as string, numbers []uint64) error {
	slices.Sort(numbers)
	for part := range slices.Chunk(numbers, notePart) {
		if err := w.Note(now, kind, numbersNote{Numbers: part, As: as}); err != nil {
			return err
		}
	}
	return nil
}

// Moved notes that the records of the accounts of pairs moved from the
// former account key to the new one.
func (l *Log) Moved(w *Writer, now time.Time, pairs map[string]string) error {
	for part := range slices.Chunk(slices.Sorted(maps.Keys(pairs)), notePart) {
		note := movedNote{Pairs: make(map[string]string, len(part))}
		for _, from := range part {
			note.Pairs[from] = pairs[from]
		}
		if err := w.Note(now, noteMoved, note); err != nil {
			return err
		}
	}
	return nil
}

// CheckOptions are what a check of a Log compares it with.
type CheckOptions struct {
	// Points are the ends of the chain in the seals; Kept is the first
	// link the first of them had (Seals.Kept); 0: there is none. What was
	// deleted before is known from the checkpoint of the chain alone.
	Points []Point
	Kept   uint64
	// Lawful is the time the records may be deleted up to.
	Lawful time.Time
	// Stopped ends the check with ErrStopped when it reports true: the
	// program stops, and a check of a large log takes long. nil: never.
	Stopped func() bool
}

// lawful is the time the records may be deleted up to. The seals do not
// know the terms the log had before the first of them, only its checkpoint
// does. It counts as long as it is the one the first seal was made with: it
// ends right before the first link of that seal, and its limit is not later
// than the seal. Without a seal nothing tells which checkpoint is true.
func (o *CheckOptions) lawful(cut *Cut) time.Time {
	limit := cut.Before
	switch {
	case cut.N == 0:
		// Every checkpoint the program writes ends a link.
		return o.Lawful
	case o.Kept == 0:
	case cut.N+1 != o.Kept || len(o.Points) == 0:
		return o.Lawful
	default:
		if at := o.Points[0].at(); at.Before(limit) {
			limit = at
		}
	}
	if limit.After(o.Lawful) {
		return limit
	}
	return o.Lawful
}

// ErrStopped is a check that was ended before it read everything.
var ErrStopped = errors.New("the check was stopped")

// State is what a check of a Log found.
type State struct {
	Head Head
	// Records counts the records there, Held those of them without a link
	// yet.
	Records, Held int
	// Removed counts the records deleted with a person, Lost those the
	// log says were never written.
	Removed int
	Lost    uint64
	// Noted are the records that match only because of a note.
	Noted Noted
	// Bad is the first record that does not match; Account the key of its
	// account when the record is there.
	Bad     *Mismatch
	Account string
}

// Check reads the whole log and compares every record with its link, every
// link with the one before and the chain with the seals.
func (l *Log) Check(tx LogTx, o CheckOptions) (State, error) {
	c := &logCheck{l: l, tx: tx, o: &o, accounts: map[uint64]string{}}
	var cut Cut
	if _, err := read(tx, l.Chain, keyCut, &cut); err != nil && !errors.Is(err, store.ErrCorrupted) {
		return State{}, err
	}
	o.Lawful = o.lawful(&cut)
	hold := newHolder(cut, o.Points, o.Lawful)
	w, err := Walk(tx, l.Chain, func(ln *Link, hash []byte) error {
		if o.Stopped != nil && o.Stopped() {
			return ErrStopped
		}
		hold.link(ln.N, hash)
		if ln.Note() {
			c.note(ln)
			return nil
		}
		return c.record(ln)
	})
	if err != nil {
		return State{}, err
	}
	if err := c.extras(w); err != nil {
		return State{}, err
	}
	c.out.Head = w.Head
	c.fail(w.Bad, "")
	c.fail(hold.end(w.Last), "")
	if c.last > 0 {
		c.out.Noted.At = NotedAt(c.notes.at[c.last], c.last, o.Points)
	}
	return c.out, nil
}

// Noted counts the records of a log that do not match by themselves: a
// later note of the chain says that the names were taken out, that the
// record went with its person or that it moved to another account key.
// Whoever has the store and its key can write such a note too, so a check
// shows how many there are. At is when the last of these notes was written,
// at the earliest.
type Noted struct {
	Records int
	At      time.Time
}

// NotedAt is when the note n of a chain, dated at, was written at the
// earliest: the last seal without it is older.
func NotedAt(at time.Time, n uint64, points []Point) time.Time {
	for i := range points {
		if p := &points[i]; p.N < n && p.at().After(at) {
			at = p.at()
		}
	}
	return at
}

// logCheck is one check of a Log.
type logCheck struct {
	l   *Log
	tx  LogTx
	o   *CheckOptions
	out State
	// linked counts the records that have their link.
	linked int
	// notes are the notes that explain a difference; read when the first
	// one is needed.
	notes *noted
	// last is the number of the last note a record matches by.
	last uint64
	// accounts are the accounts of the records that do not match.
	accounts map[uint64]string
}

// excused counts a record that matches by the note n.
func (c *logCheck) excused(n uint64) {
	c.out.Noted.Records++
	c.last = max(c.last, n)
}

// noted is what the notes of a chain say, each with the number of the note.
type noted struct {
	removed   map[uint64]uint64
	forgotten map[uint64]forgotten
	moves     []moved
	// at are the times of the notes.
	at map[uint64]time.Time
}

type forgotten struct {
	n  uint64
	as string
}

type moved struct {
	n      uint64
	former map[string][]string
}

// fail keeps the mismatch with the lowest number.
func (c *logCheck) fail(m *Mismatch, account string) {
	if m == nil || First(c.out.Bad, m) != m {
		return
	}
	c.out.Bad, c.out.Account = m, account
}

func (c *logCheck) note(ln *Link) {
	var err error
	switch ln.Kind {
	case noteLost:
		var n uint64
		n, err = ln.Lost()
		c.out.Lost += n
	case noteRemoved, noteForgotten:
		_, err = c.l.numbers(ln)
	case noteMoved:
		var n movedNote
		err = json.Unmarshal(ln.Data, &n)
	}
	if err != nil {
		// Not a note this program wrote.
		c.fail(mismatchAt(ln, Changed), "")
	}
}

// errNote is a note the program does not write in this log.
var errNote = errors.New("chain: no note of this log")

// numbers reads the note ln, noteRemoved or noteForgotten.
func (l *Log) numbers(ln *Link) (n numbersNote, err error) {
	if err := json.Unmarshal(ln.Data, &n); err != nil {
		return n, err
	}
	if ln.Kind == noteRemoved && !l.Removes || ln.Kind == noteForgotten && (l.Forgets == nil || !l.Forgets(n.As)) {
		return n, errNote
	}
	return n, nil
}

// explain reads the notes of the chain.
func (c *logCheck) explain() (*noted, error) {
	if c.notes != nil {
		return c.notes, nil
	}
	n := &noted{removed: map[uint64]uint64{}, forgotten: map[uint64]forgotten{}, at: map[uint64]time.Time{}}
	_, err := Walk(c.tx, c.l.Chain, func(ln *Link, _ []byte) error {
		if !ln.Note() {
			return nil
		}
		n.at[ln.N] = ln.T
		// A note this program did not write explains nothing; note reports
		// it.
		switch ln.Kind {
		case noteRemoved, noteForgotten:
			x, err := c.l.numbers(ln)
			if err != nil {
				return nil //nolint:nilerr // see above
			}
			for _, i := range x.Numbers {
				if ln.Kind == noteRemoved {
					n.removed[i] = ln.N
				} else {
					n.forgotten[i] = forgotten{ln.N, x.As}
				}
			}
		case noteMoved:
			var x movedNote
			_ = json.Unmarshal(ln.Data, &x) //nolint:errcheck // see above
			m := moved{n: ln.N, former: make(map[string][]string, len(x.Pairs))}
			for from, to := range x.Pairs {
				m.former[to] = append(m.former[to], from)
			}
			n.moves = append(n.moves, m)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.notes = n
	return n, nil
}

// record compares the record of the link ln.
func (c *logCheck) record(ln *Link) error {
	if ln.Ref == "" {
		return c.gone(ln)
	}
	value, err := c.tx.Get(c.l.Records, ln.Ref)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return c.gone(ln)
	case errors.Is(err, store.ErrCorrupted):
		// A record that does not open is as good as gone.
		c.linked++
		c.fail(mismatchAt(ln, Missing), "")
		return nil
	case err != nil:
		return err
	}
	c.linked++
	r, err := c.l.Read(value)
	if err != nil {
		// No record of this program: a mismatch, not an error of the check.
		c.fail(mismatchAt(ln, Changed), r.Account)
		return nil //nolint:nilerr // told as a mismatch
	}
	if r.Mark.N != ln.N {
		c.fail(mismatchAt(ln, Changed), r.Account)
		return nil
	}
	ok, err := c.matches(ln, &r)
	if err != nil {
		return err
	}
	if !ok {
		c.fail(mismatchAt(ln, Changed), r.Account)
	}
	return nil
}

// gone is a link without its record.
func (c *logCheck) gone(ln *Link) error {
	if ln.T.Before(c.o.Lawful.Add(Lag)) {
		return nil
	}
	n, err := c.explain()
	if err != nil {
		return err
	}
	if by := n.removed[ln.N]; by > ln.N {
		c.out.Removed++
		c.excused(by)
		return nil
	}
	c.fail(mismatchAt(ln, Missing), "")
	return nil
}

// matches reports whether r is the record ln was written for.
func (c *logCheck) matches(ln *Link, r *Record) (bool, error) {
	sum, err := body(ln.Ref, r)
	if err != nil || !bytes.Equal(sum, ln.Body) {
		return false, err
	}
	if r.Names == nil {
		return len(r.Mark.NameHash) == 0, nil
	}
	if len(r.Mark.NameSalt) == 0 {
		n, err := c.explain()
		if err != nil {
			return false, err
		}
		f, there := n.forgotten[ln.N]
		if !there || f.n <= ln.N || f.as != r.Left {
			return false, nil
		}
		c.excused(f.n)
		return true, nil
	}
	named := func(account string) (bool, error) {
		sum, err := Body(r.Mark.NameSalt, r.Names(account))
		return bytes.Equal(sum, r.Mark.NameHash), err
	}
	if ok, err := named(r.Account); ok || err != nil {
		return ok, err
	}
	n, err := c.explain()
	if err != nil {
		return false, err
	}
	type account struct {
		key string
		// by is the note that moved the record from key.
		by uint64
	}
	accounts := []account{{key: r.Account}}
	for _, m := range slices.Backward(n.moves) {
		if m.n < ln.N {
			break
		}
		for _, a := range accounts {
			for _, former := range m.former[a.key] {
				accounts = append(accounts, account{former, max(a.by, m.n)})
			}
		}
	}
	for _, a := range accounts[1:] {
		ok, err := named(a.key)
		if ok {
			c.excused(a.by)
		}
		if ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

// extras looks for records no link names. A log whose older records are
// still being linked has such records.
func (c *logCheck) extras(w *Walked) error {
	total, err := c.tx.Count(c.l.Records)
	if err != nil {
		return err
	}
	c.out.Records = total
	list, err := c.l.Held(c.tx)
	if errors.Is(err, store.ErrCorrupted) {
		c.fail(&Mismatch{Reason: Unreadable}, "")
		return nil
	}
	if err != nil {
		return err
	}
	held, err := c.held(list)
	if err != nil {
		return err
	}
	c.out.Held = len(held)
	var o older
	going, err := read(c.tx, c.l.Chain, keyOlder, &o)
	if errors.Is(err, store.ErrCorrupted) {
		c.fail(&Mismatch{Reason: Unreadable}, "")
		return nil
	}
	if err != nil || going || w.Head.N == 0 && w.Last == 0 || total == c.linked+c.out.Held {
		return err
	}
	keys, err := c.tx.Keys(c.l.Records)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if held[key] {
			continue
		}
		r, err := c.stored(key)
		if err != nil {
			return err
		}
		if r == nil {
			r = &Record{}
		}
		if r.Mark.N > 0 {
			var ln Link
			if ok, err := readLink(c.tx, c.l.Chain, r.Mark.N, &ln); err == nil && ok && ln.Ref == key {
				continue
			}
		}
		c.fail(&Mismatch{Reason: Extra, Number: r.Mark.N, Time: r.At, Action: r.Kind}, r.Account)
	}
	return nil
}

// held returns those records of list that are there and have no link yet.
func (c *logCheck) held(list []string) (map[string]bool, error) {
	out := make(map[string]bool, len(list))
	for _, key := range list {
		r, err := c.stored(key)
		if err != nil {
			return nil, err
		}
		if r != nil && r.Mark.N == 0 {
			out[key] = true
		}
	}
	return out, nil
}

// stored reads the record key; nil: it is not there or does not open.
func (c *logCheck) stored(key string) (*Record, error) {
	value, err := c.tx.Get(c.l.Records, key)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrCorrupted) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r, err := c.l.Read(value)
	if err != nil {
		return nil, nil //nolint:nilerr // no record of this program
	}
	return &r, nil
}
