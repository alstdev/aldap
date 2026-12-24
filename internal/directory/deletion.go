package directory

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/events"
)

// This file: marking users and groups for deletion, restoring them, and
// the mass actions over users (SPEC §25.9). A marked entry is kept whole:
// its values, numbers, memberships and history stay, so a restore brings
// it back as it was. No application sees it and it cannot sign in. After
// privacy.grace_days the planned deletion anonymises a marked user and
// purges a marked group (erase.go).

// Bulk actions (POST /v1/dir/users/bulk).
const (
	BulkDisable = "disable"
	BulkDelete  = "delete"
)

// MaxBulk bounds the accounts of one mass action.
const MaxBulk = MaxLimit

// bulkConfirmTTL is how long the confirmation of a mass action holds.
const bulkConfirmTTL = 15 * time.Minute

// BulkInput is a mass action: Action is BulkDisable or BulkDelete, IDs the
// entryUUIDs of users. Confirm is the confirmation a refused call answered
// with; it holds for exactly the list it was given for.
type BulkInput struct {
	Action  string   `json:"action"`
	IDs     []string `json:"ids"`
	Confirm string   `json:"confirm,omitempty"`
	// Always asks for the confirmation of the list whatever its length:
	// the panel shows every list before the change (SPEC §25.8).
	Always bool `json:"-"`
}

// BulkResult reports a mass action: the users it changed and those it
// left as they were (already disabled, or marked for deletion).
type BulkResult struct {
	Action    string `json:"action"`
	Changed   []Ref  `json:"changed"`
	Unchanged []Ref  `json:"unchanged"`
}

// BulkConfirmError asks for the confirmation of a mass action over more
// than privacy.mass_guard accounts: Items are the users it would change,
// Token the confirmation to send back with the same list.
type BulkConfirmError struct {
	Count int
	Items []Ref
	Token string
	// Unchanged are the users of the list the action leaves as they are.
	Unchanged []Ref
}

func (e *BulkConfirmError) Error() string {
	return fmt.Sprintf("the action changes %d accounts, more than privacy.mass_guard: confirm this list", e.Count)
}

// Unwrap returns ErrConfirm.
func (e *BulkConfirmError) Unwrap() error { return ErrConfirm }

// DeleteUser marks the user id for deletion; version, when set, must be
// its version now.
func (d *Directory) DeleteUser(id string, version *int64, by string) (User, error) {
	d.mu.Lock()
	e, evs, err := d.mark(id, KindUser, version, by)
	var u User
	if err == nil {
		u = d.userView(e)
	}
	d.mu.Unlock()
	d.emit(evs)
	return u, err
}

// DeleteGroup marks the group id for deletion. The group named by
// directory.posix.primary_group is refused: every user would lose its
// gidNumber.
func (d *Directory) DeleteGroup(id string, version *int64, by string) (Group, error) {
	d.mu.Lock()
	e, evs, err := d.mark(id, KindGroup, version, by)
	var g Group
	if err == nil {
		g = d.groupView(e)
	}
	d.mu.Unlock()
	d.emit(evs)
	return g, err
}

// RestoreUser brings back the user id marked for deletion.
func (d *Directory) RestoreUser(id string, by string) (User, error) {
	d.mu.Lock()
	e, evs, err := d.restore(id, KindUser, by)
	var u User
	if err == nil {
		u = d.userView(e)
	}
	d.mu.Unlock()
	d.emit(evs)
	return u, err
}

// RestoreGroup brings back the group id marked for deletion.
func (d *Directory) RestoreGroup(id string, by string) (Group, error) {
	d.mu.Lock()
	e, evs, err := d.restore(id, KindGroup, by)
	var g Group
	if err == nil {
		g = d.groupView(e)
	}
	d.mu.Unlock()
	d.emit(evs)
	return g, err
}

// mark marks one entry. The caller holds mu.
func (d *Directory) mark(id, kind string, version *int64, by string) (*entry, []events.Event, error) {
	e, err := d.live(id, kind)
	if err != nil {
		return nil, nil, err
	}
	if err := checkVersion(e, version); err != nil {
		return nil, nil, err
	}
	if p := d.o.Posix.PrimaryGroup; kind == KindGroup && p != "" && fold(e.Name) == fold(p) {
		return nil, nil, &FieldError{Field: "cn", Msg: "this group is directory.posix.primary_group: change the configuration first", Err: ErrConflict}
	}
	c := change{}
	d.markIn(&c, e, by)
	evs, err := d.commit(c)
	if err != nil {
		return nil, nil, err
	}
	return d.entries[id], evs, nil
}

// markIn adds the mark of e to c. The caller holds mu.
func (d *Directory) markIn(c *change, e *entry, by string) { d.markAt(c, e, d.o.Now().UTC(), by) }

// markAt is markIn with the date of the mark.
func (d *Directory) markAt(c *change, e *entry, at time.Time, by string) {
	n := e.clone()
	n.Deleted = &at
	d.touch(n)
	c.put = append(c.put, n)
	c.record(n, ActionDelete, nil, by)
}

// restore clears the mark of one entry. Its names, numbers and values
// were kept reserved while it was marked, so nothing can conflict. The
// caller holds mu.
func (d *Directory) restore(id, kind, by string) (*entry, []events.Event, error) {
	e, err := d.get(id, kind)
	if err != nil {
		return nil, nil, err
	}
	if !e.marked() {
		return nil, nil, ErrNotDeleted
	}
	n := e.clone()
	n.Deleted = nil
	d.touch(n)
	c := change{put: []*entry{n}}
	c.record(n, ActionRestore, nil, by)
	evs, err := d.commit(c)
	if err != nil {
		return nil, nil, err
	}
	return d.entries[id], evs, nil
}

// Bulk disables or marks for deletion the users of in. Users already in
// that state, and for BulkDisable users marked for deletion, are left as
// they were. Above privacy.mass_guard changed accounts nothing changes
// until the call carries the confirmation of exactly this list
// (BulkConfirmError); every change is written in one transaction.
func (d *Directory) Bulk(in BulkInput, by string) (BulkResult, error) {
	d.mu.Lock()
	res, evs, err := d.bulk(in, by)
	d.mu.Unlock()
	d.emit(evs)
	return res, err
}

func (d *Directory) bulk(in BulkInput, by string) (BulkResult, []events.Event, error) {
	if !d.loaded {
		return BulkResult{}, nil, ErrUnavailable
	}
	if in.Action != BulkDisable && in.Action != BulkDelete {
		return BulkResult{}, nil, invalid("action", "must be disable or delete")
	}
	ids := trimList(&in.IDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 || len(ids) > MaxBulk {
		return BulkResult{}, nil, invalid("ids", "must list 1 to %d users", MaxBulk)
	}
	res := BulkResult{Action: in.Action, Changed: []Ref{}, Unchanged: []Ref{}}
	var todo []*entry
	for _, id := range ids {
		e := d.entries[id]
		if e == nil || e.Kind != KindUser {
			return BulkResult{}, nil, invalid("ids", "must be ids of users")
		}
		ref := Ref{ID: id, Kind: KindUser, DN: d.dnOf(e), Deleted: e.marked()}
		if e.marked() || (in.Action == BulkDisable && e.User.Disabled) {
			res.Unchanged = append(res.Unchanged, ref)
			continue
		}
		todo = append(todo, e)
		res.Changed = append(res.Changed, ref)
	}
	if err := d.checkBulk(todo); err != nil {
		return BulkResult{}, nil, err
	}
	if d.unconfirmed(in, todo) {
		token, err := d.bulkToken(in.Action, todo, d.o.Now())
		if err != nil {
			return BulkResult{}, nil, err
		}
		return BulkResult{}, nil, &BulkConfirmError{Count: len(todo), Items: res.Changed, Token: token, Unchanged: res.Unchanged}
	}
	if len(todo) == 0 {
		return res, nil, nil
	}
	c := change{}
	for _, e := range todo {
		if in.Action == BulkDelete {
			d.markIn(&c, e, by)
			continue
		}
		d.disableIn(&c, e, by)
	}
	evs, err := d.commit(c)
	if err != nil {
		return BulkResult{}, nil, err
	}
	return res, evs, nil
}

// disableIn adds the disabled e to c. The caller holds mu.
func (d *Directory) disableIn(c *change, e *entry, by string) {
	n := e.clone()
	n.User.Disabled = true
	d.touch(n)
	c.put = append(c.put, n)
	c.record(n, ActionDisable, []string{"disabled"}, by)
}

// checkBulk refuses a mass action over an entry with a role to a caller
// below the role admin.
func (d *Directory) checkBulk(todo []*entry) error {
	if !d.guarded {
		return nil
	}
	ids := make([]string, 0, len(todo))
	for _, e := range todo {
		ids = append(ids, e.ID)
	}
	return d.checkHolders(d.roleHolders(), ids)
}

// unconfirmed reports a mass action that needs the confirmation of its
// list and does not carry it: above privacy.mass_guard, or always with
// in.Always when anything would change.
func (d *Directory) unconfirmed(in BulkInput, todo []*entry) bool {
	need := len(todo) > d.o.MassGuard || (in.Always && len(todo) > 0)
	return need && !d.bulkConfirmed(in.Confirm, in.Action, todo)
}

// bulkToken is the confirmation of a mass action over entries at now:
// the time it ends and a MAC, under a key of this process, of the action
// and the entryUUID and version of every entry. A change of any of them,
// or of the list, makes it invalid; so does a restart.
func (d *Directory) bulkToken(action string, entries []*entry, now time.Time) (string, error) {
	if d.bulkKey == nil {
		key := make([]byte, 32)
		if _, err := io.ReadFull(d.o.Rand, key); err != nil {
			return "", fmt.Errorf("confirmation key: %w", err)
		}
		d.bulkKey = key
	}
	until := now.Add(bulkConfirmTTL).Unix()
	return strconv.FormatInt(until, 10) + "." + base64.RawURLEncoding.EncodeToString(d.bulkMAC(action, until, entries)), nil
}

func (d *Directory) bulkMAC(action string, until int64, entries []*entry) []byte {
	m := hmac.New(sha256.New, d.bulkKey)
	fmt.Fprintf(m, "%s\n%d\n", action, until)
	for _, e := range entries {
		fmt.Fprintf(m, "%s:%d\n", e.ID, e.Version)
	}
	return m.Sum(nil)
}

// bulkConfirmed checks a confirmation against the action and the entries
// it would change now.
func (d *Directory) bulkConfirmed(token, action string, entries []*entry) bool {
	if token == "" || d.bulkKey == nil {
		return false
	}
	ts, mac, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	until, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || !d.o.Now().Before(time.Unix(until, 0)) {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(mac)
	return err == nil && hmac.Equal(got, d.bulkMAC(action, until, entries))
}
