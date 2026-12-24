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
// disabled, or erased from the directory.
type Ended struct {
	ID string
	// Deleted is when the user was marked for deletion; zero: it is not.
	Deleted  time.Time
	Disabled bool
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

// EndAccess disables and marks for deletion again the users of list the
// directory still lets in: it was restored from a backup older than those
// decisions. A mark takes its former date, so the term to undo it is not
// counted anew. A user erased without a mark (Gone) is marked at Deleted
// when it can sign in; one that cannot is left to the planned deletion. It
// returns how many users it marked and disabled.
func (d *Directory) EndAccess(list []Ended) (deleted, disabled int, err error) {
	evs, err := func() ([]events.Event, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.loaded {
			return nil, ErrUnavailable
		}
		list = slices.Clone(list)
		slices.SortFunc(list, func(a, b Ended) int { return strings.Compare(a.ID, b.ID) })
		// First the disabled ones: a user marked for deletion comes back
		// disabled, too, when its mark is taken away.
		var off, mark change
		for _, x := range list {
			if e := d.endable(x.ID); e != nil && x.Disabled && !e.User.Disabled {
				d.disableIn(&off, e, By)
			}
		}
		evs, err := d.commitSome(off)
		if err != nil {
			return nil, err
		}
		disabled = len(off.put)
		for _, x := range list {
			e := d.endable(x.ID)
			if e != nil && !x.Deleted.IsZero() && (!x.Gone || hasAccess(e.User, d.o.Now())) {
				d.markAt(&mark, e, x.Deleted.UTC(), By)
			}
		}
		more, err := d.commitSome(mark)
		if err == nil {
			deleted = len(mark.put)
		}
		return append(evs, more...), err
	}()
	d.emit(evs)
	return deleted, disabled, err
}

// endable is the user id when it is not marked for deletion. The caller
// holds mu.
func (d *Directory) endable(id string) *entry {
	e := d.entries[id]
	if e == nil || e.Kind != KindUser || e.marked() {
		return nil
	}
	return e
}

// commitSome is commit for a change that may be empty. The caller holds mu.
func (d *Directory) commitSome(c change) ([]events.Event, error) {
	if len(c.put) == 0 {
		return nil, nil
	}
	return d.commit(c)
}
