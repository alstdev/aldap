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

// Options tune a Directory.
type Options struct {
	// BaseDN is directory.local.base_dn; UniqueMail is
	// directory.local.unique_mail.
	BaseDN     string
	UniqueMail bool
	// NestedMemberOf is directory.local.member_of = "nested": memberOf
	// of a user lists the groups that hold its groups too.
	NestedMemberOf bool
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
// created the default tree, and the last sequence number of the history.
type state struct {
	Seeded bool   `json:"seeded"`
	Seq    uint64 `json:"seq"`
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
	// entries by entryUUID; uids, mails and groups index users by login
	// and mail and groups by name, case folded; memberOf lists the groups
	// that name an entry as a direct member.
	entries  map[string]*entry
	uids     map[string]string
	mails    map[string][]string
	groups   map[string]string
	memberOf map[string][]string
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
	return &Directory{st: st, o: o}
}

// Configure applies the settings of a reloaded configuration. A new base
// DN or memberOf form changes the entries the profiles read: OnChange is
// called then.
func (d *Directory) Configure(baseDN string, uniqueMail, nestedMemberOf bool) {
	d.mu.Lock()
	changed := d.o.BaseDN != baseDN || d.o.NestedMemberOf != nestedMemberOf
	d.o.BaseDN, d.o.UniqueMail, d.o.NestedMemberOf = baseDN, uniqueMail, nestedMemberOf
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
		entries := map[string]*entry{}
		var st state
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
			b, err := tx.Get(store.BucketDirMeta, metaState)
			switch {
			case errors.Is(err, store.ErrNotFound):
				return nil
			case err != nil:
				return err
			}
			if err := json.Unmarshal(b, &st); err != nil {
				return fmt.Errorf("state record: %w", store.ErrCorrupted)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("own directory: %w", err)
		}
		if err := checkIntegrity(entries); err != nil {
			return fmt.Errorf("own directory: %w", err)
		}
		d.entries, d.seq = entries, st.Seq
		d.reindex()
		d.loaded = true
		if !st.Seeded {
			if evs, err = d.seed(); err != nil {
				return fmt.Errorf("own directory: first start: %w", err)
			}
		}
		return nil
	}()
	d.emit(evs)
	return err
}

// checkIntegrity refuses a directory whose references do not hold: every
// change is one transaction, so only a damaged or edited file breaks them.
func checkIntegrity(entries map[string]*entry) error {
	for id, e := range entries {
		switch e.Kind {
		case KindOU:
		case KindUser:
			if e.User == nil {
				return fmt.Errorf("user without attributes: %w", store.ErrCorrupted)
			}
		case KindGroup:
			if e.Group == nil {
				return fmt.Errorf("group without attributes: %w", store.ErrCorrupted)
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
	c := change{}
	for _, e := range []*entry{people, groups, users} {
		c.create(e, By)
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

// reindex rebuilds the indexes from the entries. The caller holds mu.
func (d *Directory) reindex() {
	d.uids, d.mails, d.groups, d.memberOf = map[string]string{}, map[string][]string{}, map[string]string{}, map[string][]string{}
	for id, e := range d.entries {
		switch e.Kind {
		case KindUser:
			d.uids[fold(e.Name)] = id
			if e.User.Mail != "" {
				m := fold(e.User.Mail)
				d.mails[m] = append(d.mails[m], id)
			}
		case KindGroup:
			d.groups[fold(e.Name)] = id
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
}

type histRec struct {
	id string
	c  Change
}

// pendingEvent is a dir_changed whose target DN is taken after the change.
type pendingEvent struct {
	id, kind, action string
	fields           []string
	by               string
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

// commit writes c in one transaction and applies it in memory. It returns
// the events to emit once mu is released. The caller holds mu.
func (d *Directory) commit(c change) ([]events.Event, error) {
	now := d.o.Now().UTC()
	st := state{Seeded: true, Seq: d.seq}
	err := d.st.DirectoryUpdate(func(tx *store.DirTx) error {
		for _, e := range c.put {
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if err := tx.Put(store.BucketDirEntries, e.ID, b); err != nil {
				return err
			}
		}
		for _, id := range c.del {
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
		}
		for i := range c.hist {
			st.Seq++
			c.hist[i].c.At = now
			b, err := json.Marshal(c.hist[i].c)
			if err != nil {
				return err
			}
			if err := tx.Put(store.BucketDirHistory, historyKey(c.hist[i].id, st.Seq), b); err != nil {
				return err
			}
		}
		b, err := json.Marshal(st)
		if err != nil {
			return err
		}
		return tx.Put(store.BucketDirMeta, metaState, b)
	})
	if err != nil {
		if errors.Is(err, store.ErrLocked) {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	d.seq = st.Seq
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
		evs = append(evs, events.Event{Event: events.DirChanged, Level: events.LevelLow, Data: map[string]any{
			"kind": p.kind, "action": p.action, "target": target, "fields": p.fields, "by": p.by,
		}})
	}
	return evs, nil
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
			{"preferredLanguage", u.PreferredLanguage != ""}, {"disabled", u.Disabled}, {"expires", u.Expires != nil},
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
	}
	return f
}

// history reads the newest history records of id. The caller holds mu.
func (d *Directory) history(id string) ([]Change, error) {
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
	if len(out) > historyLimit {
		out = out[:historyLimit]
	}
	return out, nil
}
