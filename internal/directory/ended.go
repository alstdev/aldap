package directory

import (
	"slices"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// This file: whose access ended, for the list outside the store (SPEC
// §42.12), and the same said again to a directory restored from an older
// backup.

// Ended is a user whose access ended by a decision: marked for deletion,
// disabled, past an end date, or erased from the directory.
type Ended struct {
	ID string
	// Deleted is when the user was marked for deletion; zero: it is not.
	Deleted  time.Time
	Disabled bool
	// Expires is the end date of the access; zero: none.
	Expires time.Time
	// Gone: the user is no longer in the directory.
	Gone bool
}

// Access lists every user of the directory, and those erased from it, with
// what ended their access.
func (d *Directory) Access() ([]Ended, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil, ErrUnavailable
	}
	out := make([]Ended, 0, len(d.entries))
	for _, e := range d.entries {
		if e.Kind != KindUser {
			continue
		}
		x := Ended{ID: e.ID, Disabled: e.User.Disabled}
		if e.marked() {
			x.Deleted = *e.Deleted
		}
		if e.User.Expires != nil {
			x.Expires = *e.User.Expires
		}
		out = append(out, x)
	}
	var tombs []Tombstone
	if err := d.st.DirectoryView(func(tx *store.DirTx) error { return readMeta(tx, metaTombstones, &tombs) }); err != nil {
		return nil, err
	}
	for _, t := range tombs {
		if t.Kind == KindUser {
			out = append(out, Ended{ID: t.ID, Gone: true})
		}
	}
	return out, nil
}

// Repeated counts the users EndAccess changed: marked for deletion,
// disabled, and given an earlier end date.
type Repeated struct {
	Deleted, Disabled, Expired int
}

// EndAccess disables and marks for deletion again the users of list the
// directory still lets in: it was restored from a backup older than those
// decisions. A mark takes its former date, so the term to undo it is not
// counted anew. A user erased since (Gone) is marked at Deleted when the
// directory still let it in; one that could not sign in already is left to
// the planned deletion, which counts its term. An end date comes back when it is
// earlier than the one of the directory: a date moved later since the
// backup gives nobody more access. A user marked for deletion is disabled
// and gets its end date, too: it comes back that way when its mark is taken
// away.
func (d *Directory) EndAccess(list []Ended) (Repeated, error) {
	var n Repeated
	evs, err := func() ([]events.Event, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.loaded {
			return nil, ErrUnavailable
		}
		list = slices.Clone(list)
		slices.SortFunc(list, func(a, b Ended) int { return strings.Compare(a.ID, b.ID) })
		out := map[string]bool{} // had no access before this call
		for _, x := range list {
			if e := d.entries[x.ID]; e != nil && e.Kind == KindUser {
				out[x.ID] = !hasAccess(e.User, d.o.Now())
			}
		}
		var all []events.Event
		each := func(count *int, step func(c *change, e *entry, x *Ended)) error {
			var c change
			for i := range list {
				if e := d.entries[list[i].ID]; e != nil && e.Kind == KindUser {
					step(&c, e, &list[i])
				}
			}
			evs, err := d.commitSome(c)
			if err == nil {
				*count, all = len(c.put), append(all, evs...)
			}
			return err
		}
		if err := each(&n.Disabled, func(c *change, e *entry, x *Ended) {
			if x.Disabled && !e.User.Disabled {
				d.disableIn(c, e, By)
			}
		}); err != nil {
			return all, err
		}
		if err := each(&n.Expired, func(c *change, e *entry, x *Ended) {
			if !x.Expires.IsZero() && (e.User.Expires == nil || x.Expires.Before(*e.User.Expires)) {
				d.expireIn(c, e, x.Expires.UTC(), By)
			}
		}); err != nil {
			return all, err
		}
		return all, each(&n.Deleted, func(c *change, e *entry, x *Ended) {
			if !x.Deleted.IsZero() && !e.marked() && (!x.Gone || !out[x.ID]) {
				d.markAt(c, e, x.Deleted.UTC(), By)
			}
		})
	}()
	d.emit(evs)
	return n, err
}

// expireIn puts the end date at of the access of e into the change c.
func (d *Directory) expireIn(c *change, e *entry, at time.Time, by string) {
	n := e.clone()
	n.User.Expires = &at
	d.touch(n)
	c.put = append(c.put, n)
	c.record(n, ActionUpdate, []string{"expires"}, by)
}

// commitSome is commit for a change that may be empty. The caller holds mu.
func (d *Directory) commitSome(c change) ([]events.Event, error) {
	if len(c.put) == 0 {
		return nil, nil
	}
	return d.commit(c)
}
