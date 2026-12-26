package privacy

// This file: the chain of the log of actions with personal data and its
// check (SPEC §42.4). Every entry has a number and a link in the chain
// (internal/chain), written in one transaction with it. The link names
// nobody, so it stays when the entry goes: at the end of the term of its
// year, when a checkpoint takes the place of the links, or with an account
// without traces (SPEC §32.3), when a note of the chain names the numbers.
// The hash of an entry is taken over the account key the entry was written
// with, a stable identifier; when the records of the accounts move to new
// keys (SPEC §16.1), the entry names the new key only and a note of the
// chain keeps the pairs.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// Kinds of the notes of the chain.
const (
	// noteStart ends the entries written before the chain began.
	noteStart = "start"
	// noteRemoved names the entries of accounts without traces.
	noteRemoved = "removed"
	// noteMoved holds the pairs of a move of the account keys.
	noteMoved = "moved"
	// noteDirectory holds the end of the chain of the history of the own
	// directory. Former versions wrote it before every seal; now a seal
	// holds the ends of all logs (SPEC §43.6).
	noteDirectory = "directory"
)

// movedPairs is how many pairs one noteMoved holds at most.
const movedPairs = 200

type startNote struct {
	Entries int `json:"entries"`
}

type removedNote struct {
	Numbers []uint64 `json:"numbers"`
}

type movedNote struct {
	Pairs map[string]string `json:"pairs"`
}

// logRecord is an entry as the store keeps it.
type logRecord struct {
	LogEntry
	// N is the number of its link; 0 for an entry the chain does not hold.
	N    uint64 `json:"n,omitempty"`
	Salt []byte `json:"z,omitempty"`
}

// body is the hash of the entry written with the account key subject.
func (r *logRecord) body(subject string) ([]byte, error) {
	return chain.Body(r.Salt, struct {
		Subject string   `json:"s"`
		Entry   LogEntry `json:"e"`
	}{subject, r.LogEntry})
}

// keyed is an entry of the account key.
type keyed struct {
	key string
	e   LogEntry
}

// add writes entries and their links in one transaction.
func (l *Log) add(entries []keyed) error {
	lost := l.lost.Load() - l.noted.Load()
	err := l.st.DataUpdate(func(tx *store.Tx) error {
		w, err := l.open(tx)
		if err != nil {
			return err
		}
		if err := w.Lost(l.now(), lost); err != nil {
			return err
		}
		for i := range entries {
			k, err := entryKey(entries[i].key, entries[i].e.Time)
			if err != nil {
				return err
			}
			if err := link(tx, w, k, &logRecord{LogEntry: entries[i].e}); err != nil {
				return err
			}
		}
		return w.Close()
	})
	if err == nil {
		l.noted.Add(lost)
	}
	return err
}

// link gives r the next number and writes it under key with its link.
func link(tx *store.Tx, w *chain.Writer, key string, r *logRecord) error {
	salt, err := chain.Salt()
	if err != nil {
		return err
	}
	r.N, r.Salt = w.Next(), salt
	subject, _ := SplitLogKey(key)
	body, err := r.body(subject)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := tx.Put(store.BucketPrivacyLog, key, raw); err != nil {
		return err
	}
	return w.Record(r.Time, r.Action, body)
}

// open opens the chain and begins it over the entries already there, the
// oldest first.
func (l *Log) open(tx *store.Tx) (*chain.Writer, error) {
	w, err := chain.Open(tx, store.BucketPrivacyChain)
	if err != nil || w.Started() {
		return w, err
	}
	type old struct {
		key string
		r   logRecord
	}
	var olds []old
	err = tx.ForEach(store.BucketPrivacyLog, func(k string, v []byte) error {
		o := old{key: k}
		if err := json.Unmarshal(v, &o.r); err != nil {
			return fmt.Errorf("privacy: log: %w", store.ErrCorrupted)
		}
		olds = append(olds, o)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(olds, func(a, b old) int { return a.r.Time.Compare(b.r.Time) })
	for i := range olds {
		if err := link(tx, w, olds[i].key, &olds[i].r); err != nil {
			return nil, err
		}
	}
	return w, w.Note(l.now(), noteStart, startNote{Entries: len(olds)})
}

// Start begins the chain over the entries already there; once begun it
// does nothing.
func (l *Log) Start() error {
	if l == nil {
		return nil
	}
	return l.st.DataUpdate(func(tx *store.Tx) error {
		w, err := l.open(tx)
		if err != nil {
			return err
		}
		return w.Close()
	})
}

// deleteUpTo deletes the entries with the numbers up to last.
func deleteUpTo(tx *store.Tx, last uint64) (int, error) {
	var keys []string
	err := tx.ForEach(store.BucketPrivacyLog, func(k string, v []byte) error {
		var r logRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("privacy: log: %w", store.ErrCorrupted)
		}
		if r.N <= last {
			keys = append(keys, k)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, k := range keys {
		if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
			return 0, err
		}
	}
	return len(keys), nil
}

// forget deletes the entries of those of keys whose only entries are the
// automatic collection, notes their numbers in the chain and returns their
// accounts.
func (l *Log) forget(keys []string) ([]string, error) {
	var gone []string
	err := l.st.DataUpdate(func(tx *store.Tx) error {
		gone = nil
		w, err := l.open(tx)
		if err != nil {
			return err
		}
		var del []string
		var note removedNote
		for _, key := range keys {
			mine, numbers, err := onlyCollected(tx, key)
			if err != nil {
				return err
			}
			if len(mine) > 0 {
				del, note.Numbers, gone = append(del, mine...), append(note.Numbers, numbers...), append(gone, key)
			}
		}
		if len(del) == 0 {
			return w.Close()
		}
		for _, k := range del {
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				return err
			}
		}
		slices.Sort(note.Numbers)
		if err := w.Note(l.now(), noteRemoved, note); err != nil {
			return err
		}
		return w.Close()
	})
	return gone, err
}

// onlyCollected returns the entries of key when all of them are the
// automatic collection.
func onlyCollected(tx *store.Tx, key string) (keys []string, numbers []uint64, err error) {
	only := true
	err = tx.ForEachPrefix(store.BucketPrivacyLog, logPrefix(key), func(k string, v []byte) error {
		var r logRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("privacy: log: %w", store.ErrCorrupted)
		}
		only = only && r.Action == ActCollect
		keys, numbers = append(keys, k), append(numbers, r.N)
		return nil
	})
	if err != nil || !only {
		return nil, nil, err
	}
	return keys, numbers, nil
}

// Moved notes in the chain that the entries of the accounts of pairs moved
// from the former account key to the new one, in the transaction tx that
// moved them (SPEC §16.1).
func (l *Log) Moved(tx *store.Tx, pairs map[string]string) error {
	if l == nil || len(pairs) == 0 {
		return nil
	}
	w, err := l.open(tx)
	if err != nil {
		return err
	}
	note := movedNote{Pairs: map[string]string{}}
	for from, to := range pairs {
		note.Pairs[from] = to
		if len(note.Pairs) == movedPairs {
			if err := w.Note(l.now(), noteMoved, note); err != nil {
				return err
			}
			clear(note.Pairs)
		}
	}
	if len(note.Pairs) > 0 {
		if err := w.Note(l.now(), noteMoved, note); err != nil {
			return err
		}
	}
	return w.Close()
}

// Head returns the end of the chain for a seal.
func (l *Log) Head() (chain.Head, error) {
	var head chain.Head
	err := l.st.DataView(func(tx *store.Tx) error {
		var err error
		head, err = chain.HeadOf(tx, store.BucketPrivacyChain)
		return err
	})
	return head, err
}

// LogState is what a check of the log found.
type LogState struct {
	// Entries counts the entries in the log, Removed those of accounts
	// without traces.
	Entries, Removed int
	// Lost counts the entries the chain says were never written.
	Lost uint64
	Head chain.Head
	// Noted are the entries that match only because of a note.
	Noted chain.Noted
	// Directory are the ends of the chain of the history of the own
	// directory the notes of former versions hold, the oldest first.
	Directory []chain.Point
	// Bad is the first entry that does not match; Key the account key of
	// the entry when it is there.
	Bad *chain.Mismatch
	Key string
}

// Check reads the whole log and compares every entry with its link, every
// link with the one before and the chain with the seals.
func (l *Log) Check(seals []chain.Point) (LogState, error) {
	var out LogState
	err := l.st.DataView(func(tx *store.Tx) error {
		out = LogState{}
		rep, err := chain.Read(tx, store.BucketPrivacyChain)
		if err != nil {
			return err
		}
		c := logCheck{rep: rep, recs: map[uint64]*placed{}, removed: map[uint64]uint64{}, at: map[uint64]time.Time{}}
		c.notes(&out)
		if err := c.entries(tx, &out); err != nil {
			return err
		}
		if err := c.compare(); err != nil {
			return err
		}
		if out.Noted.Records = c.excused; c.last > 0 {
			out.Noted.At = chain.NotedAt(c.at[c.last], c.last, seals)
		}
		out.Head = rep.Head
		out.Bad = chain.First(c.bad, chain.First(rep.Bad, rep.Hold(seals, RetentionCut(l.now()))))
		if out.Bad != nil && out.Bad.To == 0 {
			out.Key = c.keyOf(out.Bad.Number)
		}
		return nil
	})
	return out, err
}

// placed is an entry found in the log.
type placed struct {
	account string
	rec     logRecord
}

// move is a noteMoved with its number: the former account keys by the new
// one.
type move struct {
	n      uint64
	former map[string][]string
}

// logCheck is one check of the log.
type logCheck struct {
	rep  *chain.Report
	recs map[uint64]*placed
	// removed maps the number of a removed entry to that of the note.
	removed map[uint64]uint64
	moves   []move
	bad     *chain.Mismatch
	// at are the times of the notes, last is the last of them an entry
	// matches by, excused counts these entries.
	at      map[uint64]time.Time
	last    uint64
	excused int
	// extra is the account key of an entry without a link.
	extra string
}

func (c *logCheck) fail(m *chain.Mismatch) { c.bad = chain.First(c.bad, m) }

// notes reads the notes of the chain.
func (c *logCheck) notes(out *LogState) {
	for i := range c.rep.Links {
		ln := &c.rep.Links[i]
		if !ln.Note() {
			continue
		}
		c.at[ln.N] = ln.T
		var err error
		switch ln.Kind {
		case noteRemoved:
			var note removedNote
			err = json.Unmarshal(ln.Data, &note)
			for _, n := range note.Numbers {
				c.removed[n] = ln.N
			}
			out.Removed += len(note.Numbers)
		case noteMoved:
			var note movedNote
			err = json.Unmarshal(ln.Data, &note)
			m := move{n: ln.N, former: make(map[string][]string, len(note.Pairs))}
			for from, to := range note.Pairs {
				m.former[to] = append(m.former[to], from)
			}
			c.moves = append(c.moves, m)
		case noteDirectory:
			p := chain.Point{Day: ln.T.Format(time.DateOnly)}
			err = json.Unmarshal(ln.Data, &p.Head)
			out.Directory = append(out.Directory, p)
		default:
			var n uint64
			n, err = ln.Lost()
			out.Lost += n
		}
		if err != nil {
			// Not a note this program wrote.
			c.fail(c.rep.At(ln.N, chain.Changed))
		}
	}
}

// entries reads the entries of the log. One that does not open is as good
// as gone: its link finds it missing.
func (c *logCheck) entries(tx *store.Tx, out *LogState) error {
	keys, err := tx.Keys(store.BucketPrivacyLog)
	if err != nil {
		return err
	}
	for _, k := range keys {
		raw, err := tx.Get(store.BucketPrivacyLog, k)
		if err != nil && !errors.Is(err, store.ErrCorrupted) {
			return err
		}
		out.Entries++
		var r logRecord
		if err != nil || json.Unmarshal(raw, &r) != nil {
			continue
		}
		account, _ := SplitLogKey(k)
		if c.recs[r.N] != nil || r.N == 0 {
			c.fail(&chain.Mismatch{Reason: chain.Extra, Number: r.N, Time: r.Time, Action: r.Action})
			c.extra = account
			continue
		}
		c.recs[r.N] = &placed{account: account, rec: r}
	}
	return nil
}

// compare compares every link with its entry.
func (c *logCheck) compare() error {
	for i := range c.rep.Links {
		ln := &c.rep.Links[i]
		r := c.recs[ln.N]
		switch {
		case ln.Note() && r != nil:
			c.fail(c.rep.At(ln.N, chain.Extra))
		case ln.Note():
		case r == nil:
			// Only the automatic collection of an account goes before its
			// term, and a later note of the chain says so.
			by := c.removed[ln.N]
			if by <= ln.N || ln.Kind != ActCollect {
				c.fail(c.rep.At(ln.N, chain.Missing))
				continue
			}
			c.excuse(by)
		default:
			ok, err := c.matches(ln, r)
			if err != nil {
				return err
			}
			if !ok {
				c.fail(c.rep.At(ln.N, chain.Changed))
			}
		}
	}
	first, last := c.rep.Cut.N+1, c.rep.Cut.N+uint64(len(c.rep.Links))
	for n := range c.recs {
		if n < first || n > last {
			c.fail(&chain.Mismatch{Reason: chain.Extra, Number: n})
		}
	}
	return nil
}

// matches reports whether the entry r is the one its link was written for:
// with the account key it stands under or with one that moved there since.
func (c *logCheck) matches(ln *chain.Link, r *placed) (bool, error) {
	type subject struct {
		key string
		// by is the note that moved the entry from key; 0: it stands there.
		by uint64
	}
	subjects := []subject{{key: r.account}}
	for _, m := range slices.Backward(c.moves) {
		if m.n < ln.N {
			break
		}
		for _, s := range subjects {
			for _, former := range m.former[s.key] {
				subjects = append(subjects, subject{former, max(s.by, m.n)})
			}
		}
	}
	for _, s := range subjects {
		body, err := r.rec.body(s.key)
		if err != nil {
			return false, err
		}
		if bytes.Equal(body, ln.Body) {
			if s.by > 0 {
				c.excuse(s.by)
			}
			return true, nil
		}
	}
	return false, nil
}

// excuse counts an entry that matches by the note n.
func (c *logCheck) excuse(n uint64) {
	c.excused++
	c.last = max(c.last, n)
}

// keyOf is the account key of the entry n; "" without one.
func (c *logCheck) keyOf(n uint64) string {
	if r := c.recs[n]; r != nil {
		return r.account
	}
	if c.bad != nil && c.bad.Reason == chain.Extra && c.bad.Number == n {
		return c.extra
	}
	return ""
}

// nameSubject starts the account key of an entry of a person known only by
// the name typed or recorded: no copy holds the account.
const nameSubject = "name:"

// NameKey is the key of the entries of a person no copy of the directory
// holds, from a keyed hash of the name (mac): the log does not keep the
// name itself.
func NameKey(mac []byte) string { return nameSubject + fmt.Sprintf("%x", mac) }

// IsNameKey reports whether key is one of NameKey.
func IsNameKey(key string) bool { return strings.HasPrefix(key, nameSubject) }
