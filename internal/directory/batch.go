package directory

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// batch collects the changes of Batch: they are applied in memory at once
// and written to the store in one transaction at the end. undo restores
// the state before each change, for a savepoint or the whole batch.
type batch struct {
	changes []change
	evs     []events.Event
	undo    []undoRec
	// last are the actions and fields of the last change, for Tx.
	last Applied
	// refused is the first change refused with ErrRole.
	refused error
}

// undoRec is the state before one change: the entries it put or deleted
// (nil for an entry it created), the numbers and the field definitions,
// and the lengths of changes and evs.
type undoRec struct {
	old     map[string]*entry
	nums    numbers
	fields  map[string]*Field
	changes int
	evs     int
}

// ErrBatchDone refuses a call of a Tx after its Batch returned.
var ErrBatchDone = errors.New("the import transaction is closed")

// Applied tells what one call of a Tx changed: the actions of the history
// (create, update, rename, move, enable, disable) and the names of the
// fields; both empty when the entry already was as asked.
type Applied struct {
	ID      string
	Actions []string
	Fields  []string
}

// Changed reports whether the call changed the entry.
func (a Applied) Changed() bool { return len(a.Actions) > 0 }

// Tx changes the directory inside Batch. Its calls make the same checks as
// the calls of Directory and see the changes made before them; nothing is
// stored, and no event is sent, before Batch returns without an error. The
// reads of a Tx see the directory as it was when fn started.
type Tx struct {
	d    *Directory
	by   string
	done bool
}

// batchTries bounds the plans of one Batch: a directory that changes during
// each of them is ErrBatchChanged.
const batchTries = 3

// ErrBatchChanged reports that the directory changed during every plan of a
// Batch; nothing is kept.
var ErrBatchChanged = errors.New("the directory changed meanwhile")

// Batch runs fn over a copy of the directory in memory, so that sign-ins,
// the console and the API go on meanwhile. The changes fn makes through
// the Tx are written in one transaction when fn returns nil; when fn or
// the write fails, the directory is as before and no event is sent. When
// the directory itself changed while fn ran, fn runs again over the new
// one; after batchTries runs the error is ErrBatchChanged. An import uses
// Batch to check a whole file against the directory (fn returns an error
// to keep nothing) and to apply it.
func (d *Directory) Batch(by string, fn func(tx *Tx) error) error {
	return d.runBatch(by, false, fn)
}

func (d *Directory) runBatch(by string, guarded bool, fn func(tx *Tx) error) error {
	for range batchTries {
		w, gen, err := d.fork(guarded)
		if err != nil {
			return err
		}
		b, err := w.collect(by, fn)
		if err != nil {
			return err
		}
		done, err := d.adopt(w, b, gen)
		if err != nil {
			return err
		}
		if done {
			d.emit(b.evs)
			return nil
		}
	}
	return ErrBatchChanged
}

// fork returns a copy of the directory in memory and its generation. The
// entries, the lists of the indexes and the field definitions are shared:
// a change replaces them and never edits them.
func (d *Directory) fork(guarded bool) (*Directory, uint64, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil, 0, ErrUnavailable
	}
	w := &Directory{o: d.o, loaded: true, guarded: guarded, seq: d.seq, nums: d.nums.clone(), fields: maps.Clone(d.fields),
		entries: maps.Clone(d.entries), uids: maps.Clone(d.uids), mails: maps.Clone(d.mails), groups: maps.Clone(d.groups),
		memberOf: maps.Clone(d.memberOf), ous: maps.Clone(d.ous), kids: maps.Clone(d.kids), uidNums: maps.Clone(d.uidNums), gidNums: maps.Clone(d.gidNums),
		sources: maps.Clone(d.sources)}
	w.o.OnChange, w.o.Events = nil, events.Discard
	return w, d.gen, nil
}

// collect runs fn over the copy w and returns its changes.
func (d *Directory) collect(by string, fn func(tx *Tx) error) (*batch, error) {
	b := &batch{}
	d.batch = b
	tx := &Tx{d: d, by: by}
	defer func() { tx.done = true }()
	err := fn(tx)
	if b.refused != nil {
		// The caller may not make one of the changes: fn may have gone on
		// without it, the batch does not.
		err = b.refused
	}
	return b, err
}

// adopt writes the changes of the copy w and takes its state over; false
// when the directory is no longer of the generation gen.
func (d *Directory) adopt(w *Directory, b *batch, gen uint64) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case !d.loaded:
		return false, ErrUnavailable
	case d.gen != gen:
		return false, nil
	case len(b.changes) == 0:
		return true, nil
	}
	seq, err := d.flush(b, w.nums)
	if err != nil {
		return false, err
	}
	d.seq, d.nums, d.fields, d.entries = seq, w.nums, w.fields, w.entries
	d.reindex()
	return true, nil
}

// stage applies c in memory inside a batch and keeps it for flush. The
// caller holds mu.
func (d *Directory) stage(c change) {
	b := d.batch
	u := undoRec{old: map[string]*entry{}, nums: d.nums, fields: d.fields, changes: len(b.changes), evs: len(b.evs)}
	targets := map[string]string{}
	for _, id := range c.del {
		if e := d.entries[id]; e != nil {
			targets[id] = d.dnOf(e)
		}
	}
	for _, id := range c.del {
		if _, seen := u.old[id]; !seen {
			u.old[id] = d.entries[id]
		}
		if e := d.entries[id]; e != nil {
			d.unindex(e)
			delete(d.entries, id)
		}
	}
	for _, e := range c.put {
		if _, seen := u.old[e.ID]; !seen {
			u.old[e.ID] = d.entries[e.ID]
		}
		if old := d.entries[e.ID]; old != nil {
			d.unindex(old)
		}
		d.entries[e.ID] = e
		d.index(e)
	}
	if c.nums != nil {
		d.nums = *c.nums
	}
	if c.defs != nil {
		d.fields = c.defs
	}
	b.undo = append(b.undo, u)
	b.changes = append(b.changes, c)
	b.last = Applied{}
	for _, p := range c.evs {
		target := targets[p.id]
		if e := d.entries[p.id]; e != nil {
			target = d.dnOf(e)
		}
		if p.target != "" {
			target = p.target
		}
		b.evs = append(b.evs, events.Event{Event: events.DirChanged, Level: events.LevelLow, Data: map[string]any{
			"kind": p.kind, "action": p.action, "target": target, "fields": p.fields, "by": p.by,
		}})
		b.last.ID = p.id
		if !slices.Contains(b.last.Actions, p.action) {
			b.last.Actions = append(b.last.Actions, p.action)
		}
		for _, f := range p.fields {
			if !slices.Contains(b.last.Fields, f) {
				b.last.Fields = append(b.last.Fields, f)
			}
		}
	}
}

// rollback undoes the changes of b from the n-th on. The indexes are
// kept up to date entry by entry. The caller holds mu.
func (d *Directory) rollback(b *batch, n int) {
	for i := len(b.undo) - 1; i >= n; i-- {
		u := b.undo[i]
		for id, old := range u.old {
			if cur := d.entries[id]; cur != nil {
				d.unindex(cur)
				delete(d.entries, id)
			}
			if old != nil {
				d.entries[id] = old
				d.index(old)
			}
		}
		d.nums, d.fields = u.nums, u.fields
		b.changes, b.evs = b.changes[:u.changes], b.evs[:u.evs]
	}
	if n < len(b.undo) {
		b.undo = b.undo[:n]
	}
}

// flush writes the changes of b in one transaction and returns the last
// number of the history. The caller holds mu.
func (d *Directory) flush(b *batch, nums numbers) (uint64, error) {
	now := d.o.Now().UTC()
	st := state{Seeded: true, Seq: d.seq, numbers: nums}
	err := d.st.DirectoryUpdate(func(tx *store.DirTx) error {
		h, err := d.openHistory(tx, now)
		if err != nil {
			return err
		}
		for _, c := range b.changes {
			if err := writeEntries(h, c, &st, now); err != nil {
				return err
			}
		}
		if err := h.close(); err != nil {
			return err
		}
		return putJSON(tx, store.BucketDirMeta, metaState, st)
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return 0, err
	}
	return st.Seq, nil
}

// index adds e to the indexes. Lists are copied, not changed in place.
// The caller holds mu.
func (d *Directory) index(e *entry) {
	d.kids[e.Parent]++
	switch e.Kind {
	case KindOU:
		d.addNamed(d.ous, ouKey(e.Parent, e.Name), e)
	case KindUser:
		d.uids[fold(e.Name)] = e.ID
		if e.User.UIDNumber != 0 {
			d.uidNums[e.User.UIDNumber] = e.ID
		}
		if e.User.Mail != "" {
			m := fold(e.User.Mail)
			d.mails[m] = append(slices.Clip(d.mails[m]), e.ID)
		}
	case KindGroup:
		d.addNamed(d.groups, fold(e.Name), e)
		if e.Group.GIDNumber != 0 {
			d.gidNums[e.Group.GIDNumber] = e.ID
		}
		for _, m := range e.Group.Members {
			gs := d.memberOf[m]
			i, found := slices.BinarySearch(gs, e.ID)
			if !found {
				d.memberOf[m] = slices.Insert(slices.Clip(gs), i, e.ID)
			}
		}
	}
	if e.Source != "" {
		d.sources[e.Source] = e.ID
	}
}

// addNamed adds e to an index by name. Two entries under one name are of a
// directory written before names were compared the way LDAP does it: the one
// written in the letters LDAP reads comes first, then the one with the lower
// entryUUID. e and every entry of the index are in entries. The caller holds
// mu.
func (d *Directory) addNamed(m map[string][]string, k string, e *entry) {
	ids := append(slices.Clone(m[k]), e.ID)
	if len(ids) > 1 {
		slices.SortFunc(ids, func(a, b string) int {
			if pa, pb := plain(d.entries[a].Name), plain(d.entries[b].Name); pa != pb {
				if pa {
					return -1
				}
				return 1
			}
			return strings.Compare(a, b)
		})
	}
	m[k] = ids
}

// named returns the entry that stands for a name in an index, "" for none.
func named(m map[string][]string, k string) string {
	if ids := m[k]; len(ids) > 0 {
		return ids[0]
	}
	return ""
}

// unindex removes e from the indexes. The caller holds mu.
func (d *Directory) unindex(e *entry) {
	if d.kids[e.Parent]--; d.kids[e.Parent] == 0 {
		delete(d.kids, e.Parent)
	}
	drop := func(m map[string][]string, k string) {
		rest := slices.DeleteFunc(slices.Clone(m[k]), func(id string) bool { return id == e.ID })
		if len(rest) == 0 {
			delete(m, k)
			return
		}
		m[k] = rest
	}
	switch e.Kind {
	case KindOU:
		drop(d.ous, ouKey(e.Parent, e.Name))
	case KindUser:
		if k := fold(e.Name); d.uids[k] == e.ID {
			delete(d.uids, k)
		}
		if n := e.User.UIDNumber; n != 0 && d.uidNums[n] == e.ID {
			delete(d.uidNums, n)
		}
		if e.User.Mail != "" {
			drop(d.mails, fold(e.User.Mail))
		}
	case KindGroup:
		drop(d.groups, fold(e.Name))
		if n := e.Group.GIDNumber; n != 0 && d.gidNums[n] == e.ID {
			delete(d.gidNums, n)
		}
		for _, m := range e.Group.Members {
			drop(d.memberOf, m)
		}
	}
	if e.Source != "" && d.sources[e.Source] == e.ID {
		delete(d.sources, e.Source)
	}
}

// Now is the clock of the directory.
func (tx *Tx) Now() time.Time { return tx.d.o.Now() }

// Name is the login of a user, the name of a group or of a unit; "" for an
// unknown id.
func (tx *Tx) Name(id string) string {
	if tx.done {
		return ""
	}
	if e := tx.d.entries[id]; e != nil {
		return e.Name
	}
	return ""
}

// UserName returns the login and the DN of the user id.
func (tx *Tx) UserName(id string) (uid, dn string, ok bool) {
	if tx.done {
		return "", "", false
	}
	e := tx.d.entries[id]
	if e == nil || e.Kind != KindUser {
		return "", "", false
	}
	return e.Name, tx.d.dnOf(e), true
}

// Members are the direct members of the group id.
func (tx *Tx) Members(id string) map[string]bool {
	out := map[string]bool{}
	if tx.done {
		return out
	}
	if e := tx.d.entries[id]; e != nil && e.Group != nil {
		for _, m := range e.Group.Members {
			out[m] = true
		}
	}
	return out
}

// RoleHolders lists, by the DN of a role group of [web.admin], the entries
// that give or have its role: the group itself, the groups nested in it and
// their users.
func (tx *Tx) RoleHolders() map[string][]string {
	out := map[string][]string{}
	if tx.done {
		return out
	}
	for dn, held := range tx.d.roleHolders() {
		out[dn] = slices.Sorted(maps.Keys(held))
	}
	return out
}

// Savepoint marks the state RollbackTo returns to.
func (tx *Tx) Savepoint() int { return len(tx.d.batch.undo) }

// RollbackTo undoes the changes made since the savepoint sp.
func (tx *Tx) RollbackTo(sp int) {
	if tx.done {
		return
	}
	tx.d.rollback(tx.d.batch, sp)
}

// result is the Applied of the last change of a call, or an Applied
// with id alone when the call changed nothing.
func (tx *Tx) result(id string, before int) Applied {
	if len(tx.d.batch.undo) == before {
		return Applied{ID: id}
	}
	a := tx.d.batch.last
	a.ID = id
	return a
}

// CreateOU creates an organizational unit; source is the stable
// identifier of the entry in the directory it was imported from, "" for
// none.
func (tx *Tx) CreateOU(in OUInput, source string) (OU, Applied, error) {
	if tx.done {
		return OU{}, Applied{}, ErrBatchDone
	}
	n := len(tx.d.batch.undo)
	in.source = source
	ou, _, err := tx.d.createOU(in, tx.by)
	return ou, tx.result(ou.ID, n), err
}

// UpdateOU renames or moves an organizational unit and binds it to
// source when it is not "".
func (tx *Tx) UpdateOU(id string, in OUInput, source string) (OU, Applied, error) {
	if tx.done {
		return OU{}, Applied{}, ErrBatchDone
	}
	n := len(tx.d.batch.undo)
	in.source = source
	ou, _, err := tx.d.updateOU(id, in, tx.by)
	return ou, tx.result(id, n), err
}

// CreateUser creates a user, as Directory.CreateUser does.
func (tx *Tx) CreateUser(in UserInput, source string) (User, Applied, error) {
	if tx.done {
		return User{}, Applied{}, ErrBatchDone
	}
	n := len(tx.d.batch.undo)
	in.source = source
	u, _, err := tx.d.createUser(in, tx.by)
	return u, tx.result(u.ID, n), err
}

// UpdateUser changes a user, as Directory.UpdateUser does.
func (tx *Tx) UpdateUser(id string, in UserInput, source string) (User, Applied, error) {
	if tx.done {
		return User{}, Applied{}, ErrBatchDone
	}
	n := len(tx.d.batch.undo)
	in.source = source
	u, _, err := tx.d.updateUser(id, in, tx.by, nil)
	return u, tx.result(id, n), err
}

// CreateGroup creates a group, as Directory.CreateGroup does.
func (tx *Tx) CreateGroup(in GroupInput, source string) (Group, Applied, error) {
	if tx.done {
		return Group{}, Applied{}, ErrBatchDone
	}
	n := len(tx.d.batch.undo)
	in.source = source
	g, _, err := tx.d.createGroup(in, tx.by)
	return g, tx.result(g.ID, n), err
}

// UpdateGroup changes a group, as Directory.UpdateGroup does.
func (tx *Tx) UpdateGroup(id string, in GroupInput, source string) (Group, Applied, error) {
	if tx.done {
		return Group{}, Applied{}, ErrBatchDone
	}
	n := len(tx.d.batch.undo)
	in.source = source
	g, _, err := tx.d.updateGroup(id, in, tx.by)
	return g, tx.result(id, n), err
}

// Found names an entry a lookup of a Tx found.
type Found struct {
	ID      string
	Kind    string
	Deleted bool
}

// UserByUID finds a user by the login, case ignored, marked ones too.
func (tx *Tx) UserByUID(uid string) (User, bool) {
	if tx.done {
		return User{}, false
	}
	id, ok := tx.d.uids[fold(uid)]
	if !ok {
		return User{}, false
	}
	return tx.d.userView(tx.d.entries[id]), true
}

// UsersByMail lists the users with the mail address, case ignored.
func (tx *Tx) UsersByMail(mail string) []string {
	if tx.done {
		return nil
	}
	return slices.Clone(tx.d.mails[fold(mail)])
}

// GroupByCN finds a group by its name, case ignored, marked ones too.
func (tx *Tx) GroupByCN(cn string) (Group, bool) {
	if tx.done {
		return Group{}, false
	}
	e := tx.d.entries[named(tx.d.groups, fold(cn))]
	if e == nil {
		return Group{}, false
	}
	return tx.d.groupView(e), true
}

// BySource finds the entry imported from the entry source of another
// directory.
func (tx *Tx) BySource(source string) (Found, bool) {
	if tx.done || source == "" {
		return Found{}, false
	}
	id, ok := tx.d.sources[source]
	if !ok {
		return Found{}, false
	}
	e := tx.d.entries[id]
	return Found{ID: id, Kind: e.Kind, Deleted: e.marked()}, true
}

// ChildOU finds the organizational unit named name (case ignored) right
// under parent ("" for the root).
func (tx *Tx) ChildOU(parent, name string) (OU, bool) {
	if tx.done {
		return OU{}, false
	}
	if e := tx.d.entries[named(tx.d.ous, ouKey(parent, name))]; e != nil {
		return tx.d.ouView(e), true
	}
	return OU{}, false
}

// OU returns an organizational unit without its history.
func (tx *Tx) OU(id string) (OU, bool) {
	if tx.done {
		return OU{}, false
	}
	e, err := tx.d.get(id, KindOU)
	if err != nil {
		return OU{}, false
	}
	return tx.d.ouView(e), true
}

// Fields lists the definitions of the custom fields that are not deleted.
func (tx *Tx) Fields() []Field {
	if tx.done {
		return nil
	}
	out := make([]Field, 0, len(tx.d.fields))
	for _, f := range tx.d.fields {
		if f.Deleted == nil {
			out = append(out, *f)
		}
	}
	slices.SortFunc(out, func(a, b Field) int { return strings.Compare(fold(a.Name), fold(b.Name)) })
	return out
}

// Posix returns the settings of [directory.posix].
func (tx *Tx) Posix() Posix { return tx.d.o.Posix }

// UniqueMail reports whether two users may not share a mail address.
func (tx *Tx) UniqueMail() bool { return tx.d.o.UniqueMail }

// bindSource sets the source of n to source when it is not "" and not
// already its source, and reports whether it did.
func bindSource(n *entry, source string) bool {
	if source == "" || n.Source == source {
		return false
	}
	n.Source = source
	return true
}

// bindOnly stores n, whose only change is its source: no history record,
// no event and no new version, since nothing an application or the panel
// shows changed. The caller holds mu.
func bindOnly[V any](d *Directory, n *entry, view func(*entry) V) (V, []events.Event, error) {
	evs, err := d.commit(change{put: []*entry{n}})
	if err != nil {
		var zero V
		return zero, nil, err
	}
	return view(d.entries[n.ID]), evs, nil
}

// CheckRole refuses a change of what belongs to the entry id outside the
// directory, a password for example, when the caller may not change an
// entry with a role of the console (Guarded).
func (tx *Tx) CheckRole(id string) error {
	if tx.done || !tx.d.guarded {
		return nil
	}
	err := tx.d.checkHolders(tx.d.roleHolders(), []string{id})
	if err != nil && tx.d.batch.refused == nil {
		tx.d.batch.refused = err
	}
	return err
}

// SourceOf returns the source identifier the entry id was imported from,
// "" for none.
func (tx *Tx) SourceOf(id string) string {
	if tx.done {
		return ""
	}
	if e := tx.d.entries[id]; e != nil {
		return e.Source
	}
	return ""
}
