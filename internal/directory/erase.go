package directory

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// This file: the end of an entry in the own directory (SPEC §27.5). The
// planned deletion asks which users cannot sign in and since when, then
// anonymises a user and purges a group marked for deletion once their
// terms end; the history goes by the term of the log of actions with
// personal data (§27.6).

// metaTombstones is the record of BucketDirMeta that lists the entries
// removed from the directory.
const metaTombstones = "tombstones"

// Tombstone is what stays of an entry removed from the directory: its
// entryUUID and the year its access ended (SPEC §27.5). Its number stays
// retired in the numbers of the directory.
type Tombstone struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Year int    `json:"year"`
}

// NoAccess is a user that cannot sign in: disabled, past its end or marked
// for deletion. Since is when the access ended, as far as the directory
// knows: the mark, the last disable or the end; zero when the history of
// the disable is gone.
type NoAccess struct {
	ID     string
	Login  string
	Name   string
	Marked bool
	Since  time.Time
}

// NoAccess lists the users that cannot sign in at now, by entryUUID.
func (d *Directory) NoAccess(now time.Time) ([]NoAccess, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil, ErrUnavailable
	}
	var out []NoAccess
	for _, e := range d.entries {
		if e.Kind != KindUser {
			continue
		}
		n := NoAccess{ID: e.ID, Login: e.Name, Name: e.User.DisplayName}
		if n.Name == "" {
			n.Name = e.User.CN
		}
		switch {
		case e.marked():
			n.Marked, n.Since = true, *e.Deleted
		case hasAccess(e.User, now):
			continue
		case e.User.Expires != nil && !now.Before(*e.User.Expires):
			n.Since = *e.User.Expires
		}
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b NoAccess) int { return strings.Compare(a.ID, b.ID) })
	err := d.st.DirectoryView(func(tx *store.DirTx) error {
		for i := range out {
			if out[i].Marked || !d.entries[out[i].ID].User.Disabled {
				continue
			}
			at, err := disabledAt(tx, out[i].ID)
			if err != nil {
				return err
			}
			if !at.IsZero() && (out[i].Since.IsZero() || at.Before(out[i].Since)) {
				out[i].Since = at
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	return out, nil
}

// disabledAt is the time of the last disable of the user id: its last
// history record that disabled it, or created it disabled. Zero: no such
// record is left.
func disabledAt(tx *store.DirTx, id string) (time.Time, error) {
	var at time.Time
	err := tx.ForEachPrefix(store.BucketDirHistory, id+"/", func(_ string, v []byte) error {
		var c Change
		if err := json.Unmarshal(v, &c); err != nil {
			return fmt.Errorf("history record: %w", store.ErrCorrupted)
		}
		switch {
		case c.Action == ActionDisable, c.Action == ActionCreate && slices.Contains(c.Fields, "disabled"):
			at = c.At
		case c.Action == ActionEnable:
			at = time.Time{}
		}
		return nil
	})
	return at, err
}

// Anonymise removes the user id from the directory (SPEC §27.5): its
// entry, its memberships and its records in the log of values go; its
// entryUUID stays with the year its access ended (closed), its uidNumber is
// never given again, and its history stays for its own term, with the login
// of the user as the author of a record replaced by the entryUUID. A user
// that can sign in is refused with ErrConflict; a user already anonymised
// is not an error.
func (d *Directory) Anonymise(id string, closed time.Time) error {
	evs, err := func() ([]events.Event, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.loaded {
			return nil, ErrUnavailable
		}
		e := d.entries[id]
		if e == nil {
			if d.erased(id) {
				return nil, nil
			}
			return nil, ErrNotFound
		}
		if e.Kind != KindUser {
			return nil, ErrNotFound
		}
		if !e.marked() && hasAccess(e.User, d.o.Now()) {
			return nil, ErrConflict
		}
		return d.eraseLocked([]*entry{e}, closed)
	}()
	d.emit(evs)
	if err == nil && evs == nil {
		d.changed()
	}
	return err
}

// LostAccess reports whether the user id is marked for deletion or cannot
// sign in, or is no longer in the directory: the condition of Anonymise.
func (d *Directory) LostAccess(id string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.loaded {
		return false, ErrUnavailable
	}
	e := d.entries[id]
	return e == nil || e.Kind != KindUser || e.marked() || !hasAccess(e.User, d.o.Now()), nil
}

// PurgeGroups removes the groups marked for deletion at or before before:
// after privacy.grace_days nothing brings them back (SPEC §27.5). The
// group of directory.posix.primary_group cannot be marked, so it is never
// purged. It returns the number of groups removed.
func (d *Directory) PurgeGroups(before time.Time) (int, error) {
	n := 0
	evs, err := func() ([]events.Event, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.loaded {
			return nil, ErrUnavailable
		}
		var gone []*entry
		for _, e := range d.entries {
			if e.Kind == KindGroup && e.marked() && !e.Deleted.After(before) {
				gone = append(gone, e)
			}
		}
		if len(gone) == 0 {
			return nil, nil
		}
		slices.SortFunc(gone, func(a, b *entry) int { return strings.Compare(a.ID, b.ID) })
		n = len(gone)
		return d.eraseLocked(gone, time.Time{})
	}()
	d.emit(evs)
	if err == nil && n > 0 && evs == nil {
		d.changed()
	}
	if err != nil {
		n = 0
	}
	return n, err
}

// erased reports whether id has a tombstone. The caller holds mu.
func (d *Directory) erased(id string) bool {
	var tombs []Tombstone
	err := d.st.DirectoryView(func(tx *store.DirTx) error { return readMeta(tx, metaTombstones, &tombs) })
	return err == nil && slices.ContainsFunc(tombs, func(t Tombstone) bool { return t.ID == id })
}

// erasedUsers tells which entryUUID is of a user anonymised for good: it
// has a tombstone and no entry. Only such a one stands in the place of a
// login in the logs.
func erasedUsers(tx *store.DirTx) (func(id string) bool, error) {
	var tombs []Tombstone
	if err := readMeta(tx, metaTombstones, &tombs); err != nil {
		return nil, err
	}
	erased := make(map[string]bool, len(tombs))
	for _, t := range tombs {
		if t.Kind != KindUser {
			continue
		}
		switch _, err := tx.Get(store.BucketDirEntries, t.ID); {
		case errors.Is(err, store.ErrNotFound):
			erased[t.ID] = true
		case err != nil && !errors.Is(err, store.ErrCorrupted):
			return nil, err
		}
	}
	return func(id string) bool { return erased[id] }, nil
}

// Tombstones lists the entries removed from the directory.
func (d *Directory) Tombstones() ([]Tombstone, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var tombs []Tombstone
	err := d.st.DirectoryView(func(tx *store.DirTx) error { return readMeta(tx, metaTombstones, &tombs) })
	if errors.Is(err, store.ErrLocked) {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return tombs, err
}

// tombstone is what stays of e: the year of closed (the year of its mark
// when closed is zero, else now); its number is retired and the login of
// a user is mapped to its entryUUID in authors.
func (d *Directory) tombstone(e *entry, closed time.Time, nums *numbers, authors map[string]string) Tombstone {
	year := closed
	if year.IsZero() && e.Deleted != nil {
		year = *e.Deleted
	}
	if year.IsZero() {
		year = d.o.Now()
	}
	if e.Kind == KindUser {
		d.space(nums, true).retire(e.User.UIDNumber)
		authors[fold(e.Name)] = e.ID
	} else {
		d.space(nums, false).retire(e.Group.GIDNumber)
	}
	return Tombstone{ID: e.ID, Kind: e.Kind, Year: year.UTC().Year()}
}

// leaveGroups adds to c the groups that hold the entries gone, without
// them. The caller holds mu.
func (d *Directory) leaveGroups(c *change, gone []*entry, ids map[string]bool) {
	holders := map[string]bool{}
	for _, e := range gone {
		for _, g := range d.memberOf[e.ID] {
			if !ids[g] {
				holders[g] = true
			}
		}
	}
	for _, g := range slices.Sorted(maps.Keys(holders)) {
		n := d.entries[g].clone()
		n.Group.Members = slices.DeleteFunc(n.Group.Members, func(m string) bool { return ids[m] })
		d.touch(n)
		c.put = append(c.put, n)
		c.record(n, ActionUpdate, []string{"member"}, By)
	}
}

// eraseLocked removes the entries gone from the directory and from the
// groups that hold them, in one transaction: their history stays, each
// gets a tombstone with the year of closed (the year of its mark when
// closed is zero) and their numbers are retired. The login of a user as
// the author of a history record becomes its entryUUID. The groups that
// held them get a history record and an event. The caller holds mu.
func (d *Directory) eraseLocked(gone []*entry, closed time.Time) ([]events.Event, error) {
	nums := d.nums.clone()
	c := change{nums: &nums}
	ids := map[string]bool{}
	authors := map[string]string{}
	tombs := make([]Tombstone, 0, len(gone))
	for _, e := range gone {
		ids[e.ID] = true
		tombs = append(tombs, d.tombstone(e, closed, &nums, authors))
	}
	d.leaveGroups(&c, gone, ids)
	d.eraseNotes(&c, gone, ids)
	now := d.o.Now().UTC()
	st := state{Seeded: true, Seq: d.seq, numbers: nums}
	err := d.st.DirectoryUpdate(func(tx *store.DirTx) error {
		h, err := d.openHistory(tx, now)
		if err != nil {
			return err
		}
		if err := writeEntries(h, c, &st, now); err != nil {
			return err
		}
		if err := eraseValues(tx, ids, authors, now); err != nil {
			return err
		}
		if err := h.replaceAuthors(authors, now); err != nil {
			return err
		}
		if err := h.close(); err != nil {
			return err
		}
		for _, e := range gone {
			if err := tx.Delete(store.BucketDirEntries, e.ID); err != nil {
				return err
			}
		}
		all := make([]Tombstone, 0, len(tombs))
		if err := readMeta(tx, metaTombstones, &all); err != nil {
			return err
		}
		if err := putJSON(tx, store.BucketDirMeta, metaTombstones, append(all, tombs...)); err != nil {
			return err
		}
		return putJSON(tx, store.BucketDirMeta, metaState, &st)
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	d.seq, d.nums = st.Seq, st.numbers
	for id := range ids {
		delete(d.entries, id)
	}
	for _, e := range c.put {
		d.entries[e.ID] = e
	}
	d.reindex()
	evs := make([]events.Event, 0, len(c.evs))
	for _, p := range c.evs {
		evs = append(evs, events.Event{Event: events.DirChanged, Level: events.LevelLow, Data: map[string]any{
			"kind": p.kind, "action": p.action, "target": d.dnOf(d.entries[p.id]), "fields": p.fields, "by": p.by,
		}})
	}
	if len(evs) == 0 {
		return nil, nil
	}
	return evs, nil
}

// PruneHistory deletes the history records made before before: the
// history is part of the log of actions with personal data and has its
// term (SPEC §27.6); the chain keeps a checkpoint in their place (SPEC
// §42.4). It returns the number of records deleted.
func (d *Directory) PruneHistory(before time.Time) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.loaded {
		return 0, ErrUnavailable
	}
	n := 0
	err := d.st.DirectoryUpdate(func(tx *store.DirTx) error {
		n = 0
		h, err := d.openHistory(tx, d.o.Now().UTC())
		if err != nil {
			return err
		}
		last, err := h.w.Cut(before)
		if err != nil {
			return err
		}
		if last > 0 {
			if n, err = deleteHistory(tx, last); err != nil {
				return err
			}
		}
		return h.close()
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return 0, err
	}
	return n, nil
}

// deleteHistory deletes the history records with the numbers up to last.
func deleteHistory(tx *store.DirTx, last uint64) (int, error) {
	var old []string
	err := tx.ForEach(store.BucketDirHistory, func(k string, v []byte) error {
		var r histRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return errHistoryRecord()
		}
		if r.N <= last {
			old = append(old, k)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, k := range old {
		if err := tx.Delete(store.BucketDirHistory, k); err != nil {
			return 0, err
		}
	}
	return len(old), nil
}
