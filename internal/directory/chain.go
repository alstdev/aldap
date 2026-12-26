package directory

// This file: the chain of the history of the own directory (SPEC §42.4).
// The history is a part of the log of actions with personal data (SPEC
// §27.6): it is only added to, and every record has a number and a link in
// the chain (internal/chain), written in one transaction with it. The end
// of this chain goes into the chain of the log, so one seal holds both.
//
// The hash of a record names its author by the entryUUID when the author
// is a user of the directory, and holds a salted hash of the login instead
// of the login. The anonymisation puts the entryUUID in the place of the
// login and drops the salt, and the chain still holds.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// Kinds of the notes of the chain.
const (
	// noteStart ends the records written before the chain began.
	noteStart = "start"
	// noteAuthor names the records whose author became an entryUUID though
	// no user had the login when they were written.
	noteAuthor = "author"
)

type authorNote struct {
	ID      string   `json:"id"`
	Numbers []uint64 `json:"numbers"`
}

// histRecord is a history record as the store keeps it.
type histRecord struct {
	Change
	// N is the number of its link; 0 for a record the chain does not hold.
	N    uint64 `json:"n,omitempty"`
	Salt []byte `json:"z,omitempty"`
	// Author is the entryUUID of the user By names; "" for another author
	// (the API, the system). NameHash is the hash of By with NameSalt; an
	// anonymised author has no NameSalt.
	Author   string `json:"author,omitempty"`
	NameSalt []byte `json:"name_salt,omitempty"`
	NameHash []byte `json:"name_hash,omitempty"`
}

// body is the hash of the record of the entry id.
func (r *histRecord) body(id string) ([]byte, error) {
	return chain.Body(r.Salt, struct {
		ID       string    `json:"id"`
		At       time.Time `json:"at"`
		Action   string    `json:"action"`
		Fields   []string  `json:"fields"`
		Author   string    `json:"author,omitempty"`
		NameHash []byte    `json:"name_hash"`
	}{id, r.At, r.Action, r.Fields, r.Author, r.NameHash})
}

// history adds records to the history and to its chain in one transaction.
type history struct {
	tx *store.DirTx
	w  *chain.Writer
	// author returns the entryUUID of the user with a login, or "".
	author func(login string) string
}

// openHistory opens the chain of the history; the first time it begins the
// chain over the records already there, the oldest first. The caller holds
// mu and calls close before the transaction ends.
func (d *Directory) openHistory(tx *store.DirTx, now time.Time) (*history, error) {
	w, err := chain.Open(tx, store.BucketDirChain)
	if err != nil {
		return nil, err
	}
	h := &history{tx: tx, w: w, author: d.authorOf}
	if w.Started() {
		return h, nil
	}
	type old struct {
		id, key, seq string
		r            histRecord
	}
	var olds []old
	err = tx.ForEach(store.BucketDirHistory, func(k string, v []byte) error {
		o := old{key: k}
		var ok bool
		if o.id, o.seq, ok = strings.Cut(k, "/"); !ok || json.Unmarshal(v, &o.r) != nil {
			return errHistoryRecord()
		}
		olds = append(olds, o)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(olds, func(a, b old) int { return strings.Compare(a.seq, b.seq) })
	for i := range olds {
		if err := h.put(olds[i].key, olds[i].id, olds[i].r.Change); err != nil {
			return nil, err
		}
	}
	return h, w.Note(now, noteStart, map[string]int{"records": len(olds)})
}

func errHistoryRecord() error { return fmt.Errorf("history record: %w", store.ErrCorrupted) }

// authorOf returns the entryUUID of the user with a login, or "". The
// caller holds mu.
func (d *Directory) authorOf(login string) string {
	if login == "" {
		return ""
	}
	return d.uids[fold(login)]
}

// put writes a record of the entry id under key with its link.
func (h *history) put(key, id string, c Change) error {
	salt, err := chain.Salt()
	if err != nil {
		return err
	}
	name, err := chain.Salt()
	if err != nil {
		return err
	}
	r := histRecord{Change: c, N: h.w.Next(), Salt: salt, Author: h.author(c.By), NameSalt: name}
	if r.NameHash, err = chain.Body(name, c.By); err != nil {
		return err
	}
	body, err := r.body(id)
	if err != nil {
		return err
	}
	if err := putJSON(h.tx, store.BucketDirHistory, key, r); err != nil {
		return err
	}
	return h.w.Record(c.At, c.Action, body)
}

func (h *history) close() error { return h.w.Close() }

// replaceAuthors replaces, in every history record, the login of an author
// that is a key of authors (folded) by its value, the entryUUID.
func (h *history) replaceAuthors(authors map[string]string, now time.Time) error {
	if len(authors) == 0 {
		return nil
	}
	ids := map[string]bool{}
	for _, id := range authors {
		ids[id] = true
	}
	todo := map[string]histRecord{}
	noted := map[string][]uint64{}
	err := h.tx.ForEach(store.BucketDirHistory, func(k string, v []byte) error {
		var r histRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return errHistoryRecord()
		}
		id := r.Author
		if id == "" && r.By != "" {
			if id = authors[fold(r.By)]; id != "" {
				noted[id] = append(noted[id], r.N)
			}
		}
		if ids[id] && r.By != id {
			r.By, r.NameSalt = id, nil
			todo[k] = r
		}
		return nil
	})
	if err != nil {
		return err
	}
	for k, r := range todo {
		if err := putJSON(h.tx, store.BucketDirHistory, k, r); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(noted)) {
		slices.Sort(noted[id])
		if err := h.w.Note(now, noteAuthor, authorNote{ID: id, Numbers: noted[id]}); err != nil {
			return err
		}
	}
	return nil
}

// startHistory begins the chains of the history and of the log of values;
// once begun it does nothing. The caller holds mu.
func (d *Directory) startHistory() error {
	return d.st.DirectoryUpdate(func(tx *store.DirTx) error {
		now := d.o.Now().UTC()
		h, err := d.openHistory(tx, now)
		if err != nil {
			return err
		}
		w, err := valuesWriter(tx, now)
		if err != nil {
			return err
		}
		return errors.Join(w.Close(), h.close())
	})
}

// HistoryHead returns the end of the chain of the history.
func (d *Directory) HistoryHead() (chain.Head, error) {
	var head chain.Head
	err := d.st.DirectoryView(func(tx *store.DirTx) error {
		w, err := chain.Open(tx, store.BucketDirChain)
		if err == nil {
			head = w.Head()
		}
		return err
	})
	return head, err
}

// HistoryState is what a check of the history found.
type HistoryState struct {
	// Records counts the records of the history.
	Records int
	// Bad is the first record that does not match; ID the entryUUID of its
	// entry when the record is there.
	Bad *chain.Mismatch
	ID  string
	// Noted are the records whose author only a note explains.
	Noted chain.Noted
}

// CheckHistory reads the whole history and compares every record with its
// link, every link with the one before and the chain with its ends kept
// elsewhere; lawful is the time the records may be deleted up to
// (PruneHistory).
func (d *Directory) CheckHistory(ends []chain.Point, lawful time.Time) (HistoryState, error) {
	var out HistoryState
	err := d.st.DirectoryView(func(tx *store.DirTx) error {
		rep, err := chain.Read(tx, store.BucketDirChain)
		if err != nil {
			return err
		}
		c := historyCheck{rep: rep, bodies: map[uint64][]byte{}, ids: map[uint64]string{}, noted: map[uint64]notedAuthor{}}
		erased, err := erasedUsers(tx)
		if err != nil {
			return err
		}
		c.notes(erased)
		n, err := c.records(tx)
		if err != nil {
			return err
		}
		c.compare()
		out = HistoryState{Records: n, Bad: chain.First(c.bad, chain.First(rep.Bad, rep.Hold(ends, lawful))), Noted: c.excused}
		if c.last != nil {
			out.Noted.At = chain.NotedAt(c.last.T, c.last.N, ends)
		}
		if out.Bad != nil && out.Bad.To == 0 {
			out.ID = c.ids[out.Bad.Number]
		}
		return nil
	})
	return out, err
}

// historyCheck is one check of the history: the hash and the entry of
// every record by its number.
type historyCheck struct {
	rep    *chain.Report
	bodies map[uint64][]byte
	ids    map[uint64]string
	// noted are the entryUUIDs notes gave to the authors of records.
	noted map[uint64]notedAuthor
	bad   *chain.Mismatch
	// excused counts the records with such an author, last is the last
	// note that named one of them.
	excused chain.Noted
	last    *chain.Link
}

// notedAuthor is the author the note gave a record.
type notedAuthor struct {
	id   string
	note *chain.Link
}

func (c *historyCheck) fail(m *chain.Mismatch) { c.bad = chain.First(c.bad, m) }

// notes reads the notes of the chain; erased tells the entryUUIDs of the
// users anonymised for good.
func (c *historyCheck) notes(erased func(id string) bool) {
	for i := range c.rep.Links {
		ln := &c.rep.Links[i]
		if !ln.Note() || ln.Kind != noteAuthor {
			continue
		}
		var note authorNote
		if err := json.Unmarshal(ln.Data, &note); err != nil || !erased(note.ID) {
			// Not a note this program wrote.
			c.fail(c.rep.At(ln.N, chain.Changed))
			continue
		}
		for _, n := range note.Numbers {
			if n < ln.N {
				c.noted[n] = notedAuthor{note.ID, ln}
			}
		}
	}
}

// records reads the records and returns how many there are. One that does
// not open is as good as gone: its link finds it missing.
func (c *historyCheck) records(tx *store.DirTx) (int, error) {
	keys, err := tx.Keys(store.BucketDirHistory)
	if err != nil {
		return 0, err
	}
	for _, k := range keys {
		raw, err := tx.Get(store.BucketDirHistory, k)
		if err != nil && !errors.Is(err, store.ErrCorrupted) {
			return 0, err
		}
		var r histRecord
		if err != nil || json.Unmarshal(raw, &r) != nil {
			continue
		}
		id, _, _ := strings.Cut(k, "/")
		if _, twice := c.bodies[r.N]; twice || r.N == 0 {
			c.fail(&chain.Mismatch{Reason: chain.Extra, Number: r.N, Time: r.At, Action: r.Action})
			c.ids[r.N] = id
			continue
		}
		body, err := r.body(id)
		if err != nil {
			return 0, err
		}
		holds, err := c.nameHolds(&r)
		if err != nil {
			return 0, err
		}
		if !holds {
			body = nil
		}
		c.bodies[r.N], c.ids[r.N] = body, id
	}
	return len(keys), nil
}

// nameHolds reports whether By is the author the record was written with,
// or the entryUUID a note gave it. A record that knew the entryUUID of its
// author needs no note.
func (c *historyCheck) nameHolds(r *histRecord) (bool, error) {
	if len(r.NameSalt) > 0 {
		h, err := chain.Body(r.NameSalt, r.By)
		return bytes.Equal(h, r.NameHash), err
	}
	if r.Author != "" || r.By == "" {
		return r.By != "" && r.By == r.Author, nil
	}
	a := c.noted[r.N]
	if a.id != r.By {
		return false, nil
	}
	c.excused.Records++
	if c.last == nil || c.last.N < a.note.N {
		c.last = a.note
	}
	return true, nil
}

// compare compares every link with its record.
func (c *historyCheck) compare() {
	for i := range c.rep.Links {
		ln := &c.rep.Links[i]
		body, there := c.bodies[ln.N]
		switch {
		case ln.Note() && there:
			c.fail(c.rep.At(ln.N, chain.Extra))
		case ln.Note():
		case !there:
			c.fail(c.rep.At(ln.N, chain.Missing))
		case !bytes.Equal(body, ln.Body):
			c.fail(c.rep.At(ln.N, chain.Changed))
		}
	}
	first, last := c.rep.Cut.N+1, c.rep.Cut.N+uint64(len(c.rep.Links))
	for n := range c.bodies {
		if n < first || n > last {
			c.fail(&chain.Mismatch{Reason: chain.Extra, Number: n})
		}
	}
}
