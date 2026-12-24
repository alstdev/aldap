package directory

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Store is the part of the encrypted store the directory uses
// (internal/store): sealed transactions over directory.db.
type Store interface {
	DirectoryView(fn func(*store.DirTx) error) error
	DirectoryUpdate(fn func(*store.DirTx) error) error
}

// Settings are the values of the configuration the directory follows;
// a reload changes them with Configure.
type Settings struct {
	// BaseDN is directory.local.base_dn; UniqueMail is
	// directory.local.unique_mail.
	BaseDN     string
	UniqueMail bool
	// NestedMemberOf is directory.local.member_of = "nested": memberOf
	// of a user lists the groups that hold its groups too.
	NestedMemberOf bool
	// Posix is [directory.posix].
	Posix Posix
	// MassGuard is privacy.mass_guard: a mass action over more accounts
	// needs a confirmation of its list (SPEC §25.9); zero is the default,
	// 20.
	MassGuard int
	// Bases are the search bases of the profiles: an organizational unit
	// that is one of them or holds one is not renamed, moved or deleted.
	Bases []ProfileBase
	// RoleGroups are the DNs of the role groups of [web.admin]: a caller
	// below the role admin changes nothing about them (Guarded).
	RoleGroups []string
}

// ProfileBase is one search base of a profile.
type ProfileBase struct {
	Profile string
	DN      string
}

// Posix is [directory.posix] (SPEC §25.6). Numbers are given to every
// user and group whether or not Enabled is set, so they never change when
// it is turned on; Enabled decides whether the profiles see the classes
// posixAccount, posixGroup and ldapPublicKey.
type Posix struct {
	Enabled bool
	// UIDMin and GIDMin are the first numbers given automatically; zero
	// is the default, 10000.
	UIDMin, GIDMin int64
	// PrimaryGroup is the cn of the group whose gidNumber every user has.
	PrimaryGroup string
	// Home and Shell are the templates of homeDirectory ({uid} is the
	// login) and loginShell.
	Home, Shell string
}

// defaultFirstNumber is the default of uid_min and gid_min.
const defaultFirstNumber = 10000

// defaultMassGuard is the default of privacy.mass_guard.
const defaultMassGuard = 20

func (s Settings) normalized() Settings {
	if s.MassGuard <= 0 {
		s.MassGuard = defaultMassGuard
	}
	if s.Posix.UIDMin == 0 {
		s.Posix.UIDMin = defaultFirstNumber
	}
	if s.Posix.GIDMin == 0 {
		s.Posix.GIDMin = defaultFirstNumber
	}
	return s
}

// Options tune a Directory.
type Options struct {
	Settings
	// OnChange is called after every change of the directory, once its
	// events are emitted and before the call that made it returns: the
	// profiles read the directory from a snapshot (SPEC §25.7).
	OnChange func()
	Events   events.Sink
	Logger   *slog.Logger
	// Now and Rand are the clock and the source of entryUUIDs (tests).
	Now  func() time.Time
	Rand io.Reader
}

// metaState is the record of the state of the directory in BucketDirMeta.
const metaState = "state"

// state is the state of the directory itself: whether the first start
// created the default tree, the last sequence number of the history and
// the numbers given so far.
type state struct {
	Seeded bool   `json:"seeded"`
	Seq    uint64 `json:"seq"`
	numbers
}

// historyLimit bounds the history an entry is shown with.
const historyLimit = 100

// By names the system itself in the history and in events (the default
// tree of the first start).
const By = "aldap"

// Directory is the own directory. It is safe for concurrent use.
type Directory struct {
	st Store

	mu     sync.RWMutex
	o      Options
	loaded bool
	seq    uint64
	nums   numbers
	// fields are the definitions of the custom fields by folded name.
	fields map[string]*Field
	// entries by entryUUID; uids, mails and groups index users by login
	// and mail and groups by name, case folded; memberOf lists the groups
	// that name an entry as a direct member.
	entries  map[string]*entry
	uids     map[string]string
	mails    map[string][]string
	groups   map[string]string
	memberOf map[string][]string
	// ous index the organizational units by parent and name (ouKey).
	ous map[string]string
	// kids counts the entries right in a unit by its id.
	kids map[string]int
	// uidNums and gidNums index users by uidNumber and groups by
	// gidNumber.
	uidNums map[int64]string
	gidNums map[int64]string
	// sources index the entries imported from another directory by the
	// stable identifier of the entry there (SPEC §26.2).
	sources map[string]string
	// bulkKey signs the confirmations of mass actions; it is made on the
	// first one and lives as long as the process.
	bulkKey []byte
	// gen counts the changes of the entries, the numbers and the settings:
	// a Batch keeps its plan only over the directory it was made for.
	gen uint64
	// batch collects the changes of the copy a Batch works on.
	batch *batch
	// guarded refuses the changes of ErrRole while a call of Guarded runs.
	guarded bool
}

// New returns a directory over st; Load reads it once the store is
// unlocked.
func New(st Store, o Options) *Directory {
	if o.Events == nil {
		o.Events = events.Discard
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	o.Settings = o.normalized()
	return &Directory{st: st, o: o}
}

// Configure applies the settings of a reloaded configuration. A new base
// DN, memberOf form or [directory.posix] changes the entries the profiles
// read: OnChange is called then. Numbers already given do not change.
func (d *Directory) Configure(s Settings) {
	s = s.normalized()
	d.mu.Lock()
	changed := d.o.BaseDN != s.BaseDN || d.o.NestedMemberOf != s.NestedMemberOf || d.o.Posix != s.Posix
	d.o.Settings = s
	d.gen++
	loaded := d.loaded
	d.mu.Unlock()
	if changed && loaded {
		d.changed()
	}
}

// UniqueMail reports whether two users may not share a mail address.
func (d *Directory) UniqueMail() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.o.UniqueMail
}

// SharedMails counts the mail addresses more than one user has (case
// ignored): directory.local.unique_mail cannot be turned on while there
// are any.
func (d *Directory) SharedMails() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	n := 0
	for _, ids := range d.mails {
		if len(ids) > 1 {
			n++
		}
	}
	return n
}

// Posix returns [directory.posix] in force.
func (d *Directory) Posix() Posix {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.o.Posix
}

// HasGroup reports whether a group with this cn exists, case ignored.
func (d *Directory) HasGroup(cn string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	_, ok := d.groups[fold(cn)]
	return ok
}

// SourceOf returns the stable identifier of the entry of another
// directory server the entry id was moved from (SPEC §26.2), "" for none.
// It reads memory only.
func (d *Directory) SourceOf(id string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if e := d.entries[id]; e != nil {
		return e.Source
	}
	return ""
}

// Loaded reports whether the directory has been read from the store.
func (d *Directory) Loaded() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.loaded
}

// Load reads the directory from the store; the store must be unlocked. On
// the first start it creates ou=people, ou=groups and the group
// cn=users,ou=groups (SPEC §25.2); later starts create nothing, even when
// those entries were renamed or deleted since.
func (d *Directory) Load() error {
	var evs []events.Event
	err := func() error {
		d.mu.Lock()
		defer d.mu.Unlock()
		st, err := d.read(false)
		if err != nil {
			return err
		}
		if !st.Seeded {
			if evs, err = d.seed(); err != nil {
				return fmt.Errorf("own directory: first start: %w", err)
			}
		}
		more, err := d.assignNumbers()
		if err != nil {
			return fmt.Errorf("own directory: numbers: %w", err)
		}
		evs = append(evs, more...)
		return nil
	}()
	d.emit(evs)
	return err
}

// read reads the entries, the state and the field definitions from the
// store and marks the directory loaded. A custom field with the name of a
// built-in field is ErrAdopt unless adopt is set. The caller holds mu.
func (d *Directory) read(adopt bool) (state, error) {
	entries := map[string]*entry{}
	var st state
	var defs []*Field
	err := d.st.DirectoryView(func(tx *store.DirTx) error {
		if err := tx.ForEach(store.BucketDirEntries, func(k string, v []byte) error {
			var e entry
			if err := json.Unmarshal(v, &e); err != nil || e.ID != k {
				return fmt.Errorf("entry record: %w", store.ErrCorrupted)
			}
			entries[k] = &e
			return nil
		}); err != nil {
			return err
		}
		if err := readMeta(tx, metaState, &st); err != nil {
			return err
		}
		return readMeta(tx, metaFields, &defs)
	})
	if err != nil {
		return st, fmt.Errorf("own directory: %w", err)
	}
	fields, err := indexFields(defs, adopt)
	if err != nil {
		return st, fmt.Errorf("own directory: %w", err)
	}
	if err := checkIntegrity(entries); err != nil {
		return st, fmt.Errorf("own directory: %w", err)
	}
	d.entries, d.seq, d.nums, d.fields = entries, st.Seq, st.numbers, fields
	d.reindex()
	d.loaded = true
	return st, nil
}

// readMeta reads the record key of BucketDirMeta into v; a missing record
// leaves v as it is.
func readMeta(tx *store.DirTx, key string, v any) error {
	b, err := tx.Get(store.BucketDirMeta, key)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s record: %w", key, store.ErrCorrupted)
	}
	return nil
}

// indexFields indexes the stored field definitions by folded name. A
// custom field with the name of a built-in field added later is ErrAdopt,
// naming the command that moves it, unless adopt is set.
func indexFields(defs []*Field, adopt bool) (map[string]*Field, error) {
	m := make(map[string]*Field, len(defs))
	for _, f := range defs {
		if f == nil {
			return nil, fmt.Errorf("field definition: %w", store.ErrCorrupted)
		}
		builtIn, clash := adoptable[fold(f.Name)]
		if clash && !adopt {
			return nil, fmt.Errorf("the custom field %s has the name of a built-in field: stop aldap and run `aldapctl dir field adopt %s`: %w", f.Name, builtIn, ErrAdopt)
		}
		if (!clash && checkFieldName(f.Name) != nil) || checkDef(f) != nil || m[fold(f.Name)] != nil {
			return nil, fmt.Errorf("field definition: %w", store.ErrCorrupted)
		}
		m[fold(f.Name)] = f
	}
	return m, nil
}

// checkIntegrity refuses a directory whose references do not hold: every
// change is one transaction, so only a damaged or edited file breaks them.
func checkIntegrity(entries map[string]*entry) error {
	uidNums, gidNums := map[int64]bool{}, map[int64]bool{}
	for id, e := range entries {
		switch e.Kind {
		case KindOU:
		case KindUser:
			if e.User == nil {
				return fmt.Errorf("user without attributes: %w", store.ErrCorrupted)
			}
			if n := e.User.UIDNumber; n != 0 {
				if uidNums[n] {
					return fmt.Errorf("uidNumber of two users: %w", store.ErrCorrupted)
				}
				uidNums[n] = true
			}
		case KindGroup:
			if e.Group == nil {
				return fmt.Errorf("group without attributes: %w", store.ErrCorrupted)
			}
			if n := e.Group.GIDNumber; n != 0 {
				if gidNums[n] {
					return fmt.Errorf("gidNumber of two groups: %w", store.ErrCorrupted)
				}
				gidNums[n] = true
			}
			for _, m := range e.Group.Members {
				if me := entries[m]; me == nil || me.Kind == KindOU || m == id {
					return fmt.Errorf("member of a group: %w", store.ErrCorrupted)
				}
			}
		default:
			return fmt.Errorf("entry of an unknown kind: %w", store.ErrCorrupted)
		}
		depth := 0
		for p := e.Parent; p != ""; p = entries[p].Parent {
			if pe := entries[p]; pe == nil || pe.Kind != KindOU || depth > len(entries) {
				return fmt.Errorf("parent of an entry: %w", store.ErrCorrupted)
			}
			depth++
		}
	}
	return nil
}

// seed creates the default tree of the first start. The caller holds mu.
func (d *Directory) seed() ([]events.Event, error) {
	now := d.o.Now().UTC()
	mk := func(kind, name, parent string) (*entry, error) {
		id, err := d.newID()
		if err != nil {
			return nil, err
		}
		return &entry{ID: id, Kind: kind, Name: name, Parent: parent, Created: now, Modified: now, Version: 1}, nil
	}
	people, err := mk(KindOU, "people", "")
	if err != nil {
		return nil, err
	}
	groups, err := mk(KindOU, "groups", "")
	if err != nil {
		return nil, err
	}
	users, err := mk(KindGroup, "users", groups.ID)
	if err != nil {
		return nil, err
	}
	users.Group = &groupData{}
	nums := d.nums.clone()
	if _, err := d.setNumber(&nums, users, nil); err != nil {
		return nil, err
	}
	c := change{nums: &nums}
	for _, e := range []*entry{people, groups, users} {
		c.create(e, By)
	}
	return d.commit(c)
}

// assignNumbers gives a number to every user and group without one: the
// entries of a directory written before numbers existed, oldest first.
// The caller holds mu.
func (d *Directory) assignNumbers() ([]events.Event, error) {
	var missing []*entry
	for _, e := range d.entries {
		if (e.Kind == KindUser && e.User.UIDNumber == 0) || (e.Kind == KindGroup && e.Group.GIDNumber == 0) {
			missing = append(missing, e)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	slices.SortFunc(missing, func(a, b *entry) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	nums := d.nums.clone()
	c := change{nums: &nums}
	for _, e := range missing {
		n := e.clone()
		if _, err := d.setNumber(&nums, n, nil); err != nil {
			return nil, err
		}
		d.touch(n)
		c.put = append(c.put, n)
		c.record(n, ActionUpdate, []string{d.space(&nums, n.Kind == KindUser).field}, By)
	}
	return d.commit(c)
}

// newID returns a random entryUUID (RFC 9562 version 4).
func (d *Directory) newID() (string, error) {
	var b [16]byte
	for {
		if _, err := io.ReadFull(d.o.Rand, b[:]); err != nil {
			return "", fmt.Errorf("entryUUID: %w", err)
		}
		b[6] = b[6]&0x0f | 0x40
		b[8] = b[8]&0x3f | 0x80
		h := hex.EncodeToString(b[:])
		id := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
		if _, taken := d.entries[id]; !taken {
			return id, nil
		}
	}
}

// reindex rebuilds the indexes from the entries, which changed. The
// caller holds mu.
func (d *Directory) reindex() {
	d.gen++
	d.ous, d.kids = map[string]string{}, map[string]int{}
	d.uids, d.mails, d.groups, d.memberOf = map[string]string{}, map[string][]string{}, map[string]string{}, map[string][]string{}
	d.uidNums, d.gidNums = map[int64]string{}, map[int64]string{}
	d.sources = map[string]string{}
	for id, e := range d.entries {
		d.kids[e.Parent]++
		if e.Source != "" {
			d.sources[e.Source] = id
		}
		switch e.Kind {
		case KindOU:
			d.ous[ouKey(e.Parent, e.Name)] = id
		case KindUser:
			d.uids[fold(e.Name)] = id
			if e.User.UIDNumber != 0 {
				d.uidNums[e.User.UIDNumber] = id
			}
			if e.User.Mail != "" {
				m := fold(e.User.Mail)
				d.mails[m] = append(d.mails[m], id)
			}
		case KindGroup:
			d.groups[fold(e.Name)] = id
			if e.Group.GIDNumber != 0 {
				d.gidNums[e.Group.GIDNumber] = id
			}
			for _, m := range e.Group.Members {
				d.memberOf[m] = append(d.memberOf[m], id)
			}
		}
	}
	for _, gs := range d.memberOf {
		slices.Sort(gs)
	}
}

// change is one transaction: entries to put and to delete, history
// records and the events that report them.
type change struct {
	put  []*entry
	del  []string
	hist []histRec
	evs  []pendingEvent
	// nums and defs, when set, replace the numbers and the field
	// definitions.
	nums *numbers
	defs map[string]*Field
}

type histRec struct {
	id string
	c  Change
}

// pendingEvent is a dir_changed whose target DN is taken after the change;
// the event of a field definition names the field as its target.
type pendingEvent struct {
	id, kind, action string
	fields           []string
	by               string
	target           string
}

// create records the creation of e.
func (c *change) create(e *entry, by string) {
	c.put = append(c.put, e)
	c.record(e, ActionCreate, createdFields(e), by)
}

// record adds a history record and an event for one action on e.
func (c *change) record(e *entry, action string, fields []string, by string) {
	if fields == nil {
		fields = []string{}
	}
	c.hist = append(c.hist, histRec{id: e.ID, c: Change{By: by, Action: action, Fields: fields}})
	c.evs = append(c.evs, pendingEvent{id: e.ID, kind: e.Kind, action: action, fields: fields, by: by})
}

// placeChanges records a rename and a move of n against e.
func (c *change) placeChanges(e, n *entry, by string) {
	if n.Name != e.Name {
		c.record(n, ActionRename, []string{rdnAttr(n.Kind)}, by)
	}
	if n.Parent != e.Parent {
		c.record(n, ActionMove, []string{"parent"}, by)
	}
}

// fieldEvent adds the event of an action on the definition f; props are
// the names of the changed properties.
func (c *change) fieldEvent(f *Field, action string, props []string, by string) {
	c.evs = append(c.evs, pendingEvent{kind: KindField, action: action, fields: props, by: by, target: f.Name})
}

// commit writes c in one transaction and applies it in memory. It returns
// the events to emit once mu is released. Inside Batch it only applies c
// in memory and keeps it for the end. The caller holds mu.
func (d *Directory) commit(c change) ([]events.Event, error) {
	if d.guarded {
		if err := d.checkRoles(c); err != nil {
			if d.batch != nil && d.batch.refused == nil {
				d.batch.refused = err
			}
			return nil, err
		}
	}
	if d.batch != nil {
		d.stage(c)
		return nil, nil
	}
	now := d.o.Now().UTC()
	st := state{Seeded: true, Seq: d.seq, numbers: d.nums}
	if c.nums != nil {
		st.numbers = *c.nums
	}
	err := d.st.DirectoryUpdate(func(tx *store.DirTx) error { return writeChange(tx, c, &st, now) })
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	d.seq, d.nums = st.Seq, st.numbers
	if c.defs != nil {
		d.fields = c.defs
	}
	targets := map[string]string{}
	for _, id := range c.del {
		if e := d.entries[id]; e != nil {
			targets[id] = d.dnOf(e)
		}
		delete(d.entries, id)
	}
	for _, e := range c.put {
		d.entries[e.ID] = e
	}
	d.reindex()
	evs := make([]events.Event, 0, len(c.evs))
	for _, p := range c.evs {
		target := targets[p.id]
		if e := d.entries[p.id]; e != nil {
			target = d.dnOf(e)
		}
		if p.target != "" {
			target = p.target
		}
		evs = append(evs, events.Event{Event: events.DirChanged, Level: events.LevelLow, Data: map[string]any{
			"kind": p.kind, "action": p.action, "target": target, "fields": p.fields, "by": p.by,
		}})
	}
	return evs, nil
}

// writeChange writes c and the state st in tx; it numbers the history
// records in st.
func writeChange(tx *store.DirTx, c change, st *state, now time.Time) error {
	if err := writeEntries(tx, c, st, now); err != nil {
		return err
	}
	return putJSON(tx, store.BucketDirMeta, metaState, st)
}

// writeEntries writes c without the state; it numbers the history records
// in st.
func writeEntries(tx *store.DirTx, c change, st *state, now time.Time) error {
	if c.defs != nil {
		defs := make([]*Field, 0, len(c.defs))
		for _, f := range c.defs {
			defs = append(defs, f)
		}
		slices.SortFunc(defs, func(a, b *Field) int { return strings.Compare(fold(a.Name), fold(b.Name)) })
		if err := putJSON(tx, store.BucketDirMeta, metaFields, defs); err != nil {
			return err
		}
	}
	for _, e := range c.put {
		if err := putJSON(tx, store.BucketDirEntries, e.ID, e); err != nil {
			return err
		}
	}
	for _, id := range c.del {
		if err := deleteEntry(tx, id); err != nil {
			return err
		}
	}
	for i := range c.hist {
		st.Seq++
		c.hist[i].c.At = now
		if err := putJSON(tx, store.BucketDirHistory, historyKey(c.hist[i].id, st.Seq), c.hist[i].c); err != nil {
			return err
		}
	}
	return nil
}

func putJSON(tx *store.DirTx, bucket, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Put(bucket, key, b)
}

// deleteEntry deletes the entry id with its history.
func deleteEntry(tx *store.DirTx, id string) error {
	if err := tx.Delete(store.BucketDirEntries, id); err != nil {
		return err
	}
	var keys []string
	if err := tx.ForEachPrefix(store.BucketDirHistory, id+"/", func(k string, _ []byte) error {
		keys = append(keys, k)
		return nil
	}); err != nil {
		return err
	}
	for _, k := range keys {
		if err := tx.Delete(store.BucketDirHistory, k); err != nil {
			return err
		}
	}
	return nil
}

func historyKey(id string, seq uint64) string { return fmt.Sprintf("%s/%016x", id, seq) }

// emit reports the events of a change and calls OnChange. The caller
// does not hold mu.
func (d *Directory) emit(evs []events.Event) {
	for _, e := range evs {
		d.o.Events.Emit(e)
	}
	if len(evs) > 0 {
		d.changed()
	}
}

func (d *Directory) changed() {
	if d.o.OnChange != nil {
		d.o.OnChange()
	}
}

// dnOf is the DN of e under the root. The caller holds mu.
func (d *Directory) dnOf(e *entry) string {
	var b strings.Builder
	b.WriteString(rdnAttr(e.Kind) + "=" + e.Name)
	for p, n := e.Parent, 0; p != "" && n <= len(d.entries); n++ {
		pe := d.entries[p]
		if pe == nil {
			break
		}
		b.WriteString(",ou=" + pe.Name)
		p = pe.Parent
	}
	if d.o.BaseDN != "" {
		b.WriteString("," + d.o.BaseDN)
	}
	return b.String()
}

// live returns the entry id of kind that is not marked for deletion. The
// caller holds mu.
func (d *Directory) live(id, kind string) (*entry, error) {
	e, err := d.get(id, kind)
	if err == nil && e.marked() {
		return nil, ErrDeleted
	}
	return e, err
}

// get returns the entry id of kind. The caller holds mu.
func (d *Directory) get(id, kind string) (*entry, error) {
	if !d.loaded {
		return nil, ErrUnavailable
	}
	e := d.entries[id]
	if e == nil || e.Kind != kind {
		return nil, fmt.Errorf("%s: %w", kind, ErrNotFound)
	}
	return e, nil
}

// checkVersion refuses a change made against another version.
func checkVersion(e *entry, v *int64) error {
	if v != nil && *v != e.Version {
		return ErrChanged
	}
	return nil
}

// checkParent refuses a parent that is not an organizational unit ("" is
// the root). The caller holds mu.
func (d *Directory) checkParent(parent string) error {
	if parent == "" {
		return nil
	}
	if pe := d.entries[parent]; pe == nil || pe.Kind != KindOU {
		return invalid("parent", "must be the id of an organizational unit, or empty for the root")
	}
	return nil
}

// requireParent reads the parent of a new entry.
func requireParent(p *string) (string, error) {
	if p == nil {
		return "", invalid("parent", "is required: the id of an organizational unit, or empty for the root")
	}
	return strings.TrimSpace(*p), nil
}

// touch marks n as changed. The caller holds mu.
func (d *Directory) touch(n *entry) {
	n.Version++
	n.Modified = d.o.Now().UTC()
}

// createdFields names the fields set on a new entry.
func createdFields(e *entry) []string {
	f := []string{rdnAttr(e.Kind), "parent"}
	switch {
	case e.User != nil:
		u := e.User
		for _, c := range []struct {
			name string
			set  bool
		}{
			{"givenName", u.GivenName != ""}, {"sn", u.SN != ""}, {"cn", u.CN != ""}, {"displayName", u.DisplayName != ""},
			{"mail", u.Mail != ""}, {"telephoneNumber", len(u.TelephoneNumber) > 0}, {"mobile", len(u.Mobile) > 0},
			{"title", u.Title != ""}, {"departmentNumber", u.DepartmentNumber != ""}, {"o", u.O != ""},
			{"employeeNumber", u.EmployeeNumber != ""}, {"description", u.Description != ""},
			{"preferredLanguage", u.PreferredLanguage != ""}, {"dateOfBirth", u.DateOfBirth != ""}, {"disabled", u.Disabled}, {"expires", u.Expires != nil},
			{"uidNumber", u.UIDNumber != 0}, {"homeDirectory", u.HomeDirectory != ""}, {"loginShell", u.LoginShell != ""},
			{"sshPublicKey", len(u.SSHPublicKey) > 0},
		} {
			if c.set {
				f = append(f, c.name)
			}
		}
	case e.Group != nil:
		if e.Group.Description != "" {
			f = append(f, "description")
		}
		if len(e.Group.Members) > 0 {
			f = append(f, "member")
		}
		if e.Group.GIDNumber != 0 {
			f = append(f, "gidNumber")
		}
	}
	names := make([]string, 0, len(e.Fields))
	for name := range e.Fields {
		names = append(names, name)
	}
	slices.Sort(names)
	return append(f, names...)
}

// History returns every history record of the entry id, newest first:
// the part of the log of actions with personal data that the own directory
// keeps (SPEC §27.6).
func (d *Directory) History(id string) ([]Change, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.historyAll(id)
}

// history reads the newest history records of id. The caller holds mu.
func (d *Directory) history(id string) ([]Change, error) {
	out, err := d.historyAll(id)
	if len(out) > historyLimit {
		out = out[:historyLimit]
	}
	return out, err
}

// historyAll reads every history record of id, newest first. The caller
// holds mu.
func (d *Directory) historyAll(id string) ([]Change, error) {
	var out []Change
	err := d.st.DirectoryView(func(tx *store.DirTx) error {
		return tx.ForEachPrefix(store.BucketDirHistory, id+"/", func(_ string, v []byte) error {
			var c Change
			if err := json.Unmarshal(v, &c); err != nil {
				return fmt.Errorf("history record: %w", store.ErrCorrupted)
			}
			out = append(out, c)
			return nil
		})
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	slices.Reverse(out)
	return out, nil
}
