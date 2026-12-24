package directory

// This file: the log of values of the users (SPEC §42.3): the value of a
// field, of the groups, of the state and of the place of a user before and
// after a change, who made it and when, for privacy.change_values_days
// days. The records are written in the transaction of the change, from the
// difference of the entries, so no way to change a user goes past the log.
// A password or a 2FA secret is only named, and an SSH key is its
// fingerprint. The records of a user go with the user.

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/store"
)

// Fields of the log of values that are no attribute. A custom field cannot
// have these names (checkFieldName).
const (
	// ValueGroups: a group the user became a direct member of (To) or is
	// no longer one of (From), by its cn.
	ValueGroups = "groups"
	// ValueParent is the DN of the organizational unit.
	ValueParent = "parent"
	// ValueMarked is when the user was marked for deletion (SPEC §25.9).
	ValueMarked = "marked_for_deletion"
)

// ValueChange is one record of the log of values of a user.
type ValueChange struct {
	// ID is the cursor of the record: before of the next page.
	ID string    `json:"id"`
	At time.Time `json:"at"`
	// By is the login or the API token of the author, By of the package
	// for the system; the entryUUID of an author who was anonymised.
	By    string `json:"by"`
	Field string `json:"field"`
	// From and To are the values before and after; empty: none.
	From []string `json:"from,omitempty"`
	To   []string `json:"to,omitempty"`
	// Secret: Field names a secret, whose values are never kept.
	Secret bool `json:"secret,omitempty"`
}

// valueRecord is a record as the store keeps it.
type valueRecord struct {
	At    time.Time `json:"t"`
	By    string    `json:"by"`
	Field string    `json:"f"`
	From  []string  `json:"from,omitempty"`
	To    []string  `json:"to,omitempty"`
	// Secret: From and To are empty.
	Secret bool `json:"s,omitempty"`
	// Author is the entryUUID of the user By names; "" for another author.
	Author string `json:"a,omitempty"`
}

// valueRec is a record of the user id before it is written.
type valueRec struct {
	id string
	r  valueRecord
}

func errValueRecord() error { return fmt.Errorf("log of values: record: %w", store.ErrCorrupted) }

// fieldValue is a field with its values in their form for people; without
// values the field is not set.
type fieldValue struct {
	name   string
	values []string
}

// fields lists the fields of a user in their order in the history.
func (u *userData) fields() []fieldValue {
	one := func(v string) []string {
		if v == "" {
			return nil
		}
		return []string{v}
	}
	var disabled, expires, number []string
	if u.Disabled {
		disabled = []string{"true"}
	}
	if u.Expires != nil {
		expires = []string{u.Expires.UTC().Format(time.RFC3339)}
	}
	if u.UIDNumber != 0 {
		number = []string{strconv.FormatInt(u.UIDNumber, 10)}
	}
	keys := make([]string, 0, len(u.SSHPublicKey))
	for _, line := range u.SSHPublicKey {
		_, _, fp, _ := keyFingerprint(line)
		keys = append(keys, fp)
	}
	return []fieldValue{
		{"givenName", one(u.GivenName)}, {"sn", one(u.SN)}, {"cn", one(u.CN)}, {"displayName", one(u.DisplayName)},
		{"mail", one(u.Mail)}, {"telephoneNumber", u.TelephoneNumber}, {"mobile", u.Mobile},
		{"title", one(u.Title)}, {"departmentNumber", one(u.DepartmentNumber)}, {"o", one(u.O)},
		{"employeeNumber", one(u.EmployeeNumber)}, {"description", one(u.Description)},
		{"preferredLanguage", one(u.PreferredLanguage)}, {"dateOfBirth", one(u.DateOfBirth)}, {"disabled", disabled}, {"expires", expires},
		{"uidNumber", number}, {"homeDirectory", one(u.HomeDirectory)}, {"loginShell", one(u.LoginShell)},
		{"sshPublicKey", keys},
	}
}

// card lists everything the log of values follows of the user e: its login,
// place and mark, the fields and the custom fields. The caller holds mu.
func (d *Directory) card(e *entry) []fieldValue {
	place := d.o.BaseDN
	if pe := d.entries[e.Parent]; pe != nil {
		place = d.dnOf(pe)
	}
	var marked []string
	if e.Deleted != nil {
		marked = []string{e.Deleted.UTC().Format(time.RFC3339)}
	}
	out := append([]fieldValue{{"uid", []string{e.Name}}, {ValueParent, []string{place}}, {ValueMarked, marked}}, e.User.fields()...)
	for _, name := range slices.Sorted(maps.Keys(e.Fields)) {
		out = append(out, fieldValue{name, e.Fields[name]})
	}
	return out
}

// noteValues adds to c what it changes of the users that were there before
// it: their cards and the groups that name them. The author is the one of
// the history. A user made by c has no record: nothing changed yet. The
// caller holds mu and has not applied c.
func (d *Directory) noteValues(c *change) {
	if d.o.ValueDays <= 0 {
		return
	}
	authors := map[string]string{}
	for i := range c.hist {
		authors[c.hist[i].id] = c.hist[i].c.By
	}
	last := map[string]*entry{}
	for _, n := range c.put {
		old := d.entries[n.ID]
		if p := last[n.ID]; p != nil {
			old = p
		}
		last[n.ID] = n
		switch {
		case n.Kind == KindUser && old != nil:
			c.vals = append(c.vals, diffValues(n.ID, authors[n.ID], d.card(old), d.card(n))...)
		case n.Kind == KindGroup:
			var was []string
			if old != nil {
				was = old.Group.Members
			}
			c.vals = append(c.vals, d.memberValues(n.Name, authors[n.ID], was, n.Group.Members)...)
		}
	}
}

// diffValues lists the fields that differ between two cards of the user id.
func diffValues(id, by string, was, is []fieldValue) []valueRec {
	before := map[string][]string{}
	for _, f := range was {
		before[f.name] = f.values
	}
	var out []valueRec
	add := func(name string, from, to []string) {
		if !slices.Equal(from, to) {
			out = append(out, valueRec{id: id, r: valueRecord{By: by, Field: name, From: from, To: to}})
		}
	}
	for _, f := range is {
		add(f.name, before[f.name], f.values)
		delete(before, f.name)
	}
	for _, name := range slices.Sorted(maps.Keys(before)) {
		add(name, before[name], nil)
	}
	return out
}

// memberValues lists the users the group cn gained and lost. The caller
// holds mu.
func (d *Directory) memberValues(cn, by string, was, is []string) []valueRec {
	var out []valueRec
	add := func(ids, other []string, r valueRecord) {
		there := make(map[string]bool, len(other))
		for _, id := range other {
			there[id] = true
		}
		for _, id := range ids {
			if e := d.entries[id]; !there[id] && e != nil && e.Kind == KindUser {
				out = append(out, valueRec{id: id, r: r})
			}
		}
	}
	add(was, is, valueRecord{By: by, Field: ValueGroups, From: []string{cn}})
	add(is, was, valueRecord{By: by, Field: ValueGroups, To: []string{cn}})
	return out
}

// eraseNotes prepares the records of an erasure of the entries gone: the
// users among them get none, and the members of a group among them left it.
// The caller holds mu and has not applied c.
func (d *Directory) eraseNotes(c *change, gone []*entry, ids map[string]bool) {
	d.noteValues(c)
	if d.o.ValueDays > 0 {
		for _, e := range gone {
			if e.Kind == KindGroup {
				c.vals = append(c.vals, d.memberValues(e.Name, By, e.Group.Members, nil)...)
			}
		}
	}
	c.vals = slices.DeleteFunc(c.vals, func(v valueRec) bool { return ids[v.id] })
}

// writeValues writes the records of c, numbered in st.
func (h *history) writeValues(c change, st *state, now time.Time) error {
	for i := range c.vals {
		v := &c.vals[i]
		v.r.At, v.r.Author = now, h.author(v.r.By)
		st.Seq++
		if err := putJSON(h.tx, store.BucketDirValues, historyKey(v.id, st.Seq), v.r); err != nil {
			return err
		}
	}
	return nil
}

// eraseValues deletes the records of the users gone, and puts the entryUUID
// in the place of their logins in the records they are the authors of.
func eraseValues(tx *store.DirTx, gone map[string]bool, authors map[string]string) error {
	var del []string
	todo := map[string]valueRecord{}
	err := tx.ForEach(store.BucketDirValues, func(k string, v []byte) error {
		id, _, _ := strings.Cut(k, "/")
		if gone[id] {
			del = append(del, k)
			return nil
		}
		var r valueRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return errValueRecord()
		}
		author := r.Author
		if author == "" {
			author = authors[fold(r.By)]
		}
		if gone[author] && r.By != author {
			r.By, r.Author = author, author
			todo[k] = r
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, k := range del {
		if err := tx.Delete(store.BucketDirValues, k); err != nil {
			return err
		}
	}
	for k, r := range todo {
		if err := putJSON(tx, store.BucketDirValues, k, r); err != nil {
			return err
		}
	}
	return nil
}

// Values returns the newest records of the log of values of the user id,
// the newest first: those before the record with the ID before, at most
// limit; more reports that older ones follow.
func (d *Directory) Values(id, before string, limit int) (out []ValueChange, more bool, err error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if _, err := d.get(id, KindUser); err != nil {
		return nil, false, err
	}
	out = []ValueChange{}
	err = d.st.DirectoryView(func(tx *store.DirTx) error {
		return tx.ForEachPrefix(store.BucketDirValues, id+"/", func(k string, v []byte) error {
			var r valueRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return errValueRecord()
			}
			seq := strings.TrimPrefix(k, id+"/")
			if before == "" || seq < before {
				out = append(out, ValueChange{ID: seq, At: r.At, By: r.By, Field: r.Field, From: r.From, To: r.To, Secret: r.Secret})
			}
			return nil
		})
	})
	if errors.Is(err, store.ErrLocked) {
		return nil, false, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err != nil {
		return nil, false, err
	}
	slices.Reverse(out)
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// UserID returns the entryUUID of the user is names, a user marked for
// deletion too; "" for none.
func (d *Directory) UserID(is func(id string) bool) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for id, e := range d.entries {
		if e.Kind == KindUser && is(id) {
			return id
		}
	}
	return ""
}

// NoteSecret writes that a secret of the user id was set or removed by by:
// its name, never a value. The secrets are not in the directory, so this is
// a transaction of its own. A user that is not there is ErrNotFound.
func (d *Directory) NoteSecret(id, secret, by string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.get(id, KindUser); err != nil {
		return err
	}
	if d.o.ValueDays <= 0 {
		return nil
	}
	now := d.o.Now().UTC()
	st := state{Seeded: true, Seq: d.seq, numbers: d.nums}
	c := change{vals: []valueRec{{id: id, r: valueRecord{By: by, Field: secret, Secret: true}}}}
	err := d.st.DirectoryUpdate(func(tx *store.DirTx) error {
		if err := (&history{tx: tx, author: d.authorOf}).writeValues(c, &st, now); err != nil {
			return err
		}
		return putJSON(tx, store.BucketDirMeta, metaState, &st)
	})
	if errors.Is(err, store.ErrLocked) {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err != nil {
		return err
	}
	d.seq = st.Seq
	return nil
}

// PruneValues deletes the records of the log of values made before before,
// or all of them, and returns how many went.
func (d *Directory) PruneValues(before time.Time, all bool) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.loaded {
		return 0, ErrUnavailable
	}
	var old []string
	err := d.st.DirectoryView(func(tx *store.DirTx) error {
		return tx.ForEach(store.BucketDirValues, func(k string, v []byte) error {
			var r valueRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return errValueRecord()
			}
			if all || r.At.Before(before) {
				old = append(old, k)
			}
			return nil
		})
	})
	if err == nil && len(old) > 0 {
		err = d.st.DirectoryUpdate(func(tx *store.DirTx) error {
			for _, k := range old {
				if err := tx.Delete(store.BucketDirValues, k); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if errors.Is(err, store.ErrLocked) {
		return 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if err != nil {
		return 0, err
	}
	return len(old), nil
}
