package directory

// This file: the changes a caller below the role admin may make (SPEC
// §21.1, §25.8, §43.11). The role groups of [web.admin] are ordinary groups of
// this directory, so a change of them, of a group nested in them or of an
// entry that holds a role is a change of who administers the server. The
// date of birth is the administrator's too.

import (
	"errors"
	"maps"
	"slices"

	"aldap/internal/events"
	"aldap/internal/ldapfilter"
)

// ErrRole refuses a change of who has a role of the console, or of an
// entry that has one, to a caller below the role admin.
var ErrRole = errors.New("the entry gives or has a role of the console: only an administrator changes it")

// RoleError is ErrRole with the DN of the entry of the change and the
// action the event admin_denied names.
type RoleError struct {
	Target string
	Action string
}

func (e *RoleError) Error() string { return ErrRole.Error() }

// Unwrap returns ErrRole.
func (e *RoleError) Unwrap() error { return ErrRole }

// Actions of the event admin_denied of a change refused with ErrRole: who
// has a role of the console, and the date of birth (SPEC §25.3).
const (
	ActionConsoleRole = "console_role"
	ActionBirthDate   = "birth_date"
)

// roleHolders lists by role group what gives or has its role: the group,
// the groups nested in it and their users, those marked for deletion too.
// The members of a group marked for deletion have no role through it. The
// caller holds mu.
func (d *Directory) roleHolders() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, dn := range d.o.RoleGroups {
		want, err := ldapfilter.ParseDN(dn)
		if err != nil || want.Depth() == 0 || len(want.RDN().AVAs) != 1 {
			continue
		}
		id, ok := d.groups[fold(want.RDN().AVAs[0].Value)]
		if !ok {
			continue
		}
		have, err := ldapfilter.ParseDN(d.dnOf(d.entries[id]))
		if err != nil || !have.Equal(want) {
			continue
		}
		held := map[string]bool{}
		queue := []string{id}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			e := d.entries[cur]
			if held[cur] || e == nil {
				continue
			}
			held[cur] = true
			if e.Group != nil && !e.marked() {
				queue = append(queue, e.Group.Members...)
			}
		}
		out[dn] = held
	}
	return out
}

// checkHolders refuses a change of the entries ids when one of them gives
// or has a role. The caller holds mu.
func (d *Directory) checkHolders(holders map[string]map[string]bool, ids []string) error {
	for _, held := range holders {
		for _, id := range ids {
			if held[id] {
				return &RoleError{Target: d.dnOf(d.entries[id]), Action: ActionConsoleRole}
			}
		}
	}
	return nil
}

// checkBirth refuses c when it changes the date of birth of a user: a date
// sent back as it is changes nothing. The caller holds mu.
func (d *Directory) checkBirth(c change) error {
	for _, e := range c.put {
		if e.User == nil {
			continue
		}
		var before string
		target := d.dnOf(e)
		if old := d.entries[e.ID]; old != nil && old.User != nil {
			before, target = old.User.DateOfBirth, d.dnOf(old)
		}
		if e.User.DateOfBirth != before {
			return &FieldError{Field: "dateOfBirth", Msg: "only an administrator changes it", Err: &RoleError{Target: target, Action: ActionBirthDate}}
		}
	}
	return nil
}

// checkRoles refuses c when it changes an entry that gives or has a role
// or changes what does: it is applied in memory, compared and undone. The
// definition of a custom field is no change of the entries with a value.
// The caller holds mu.
func (d *Directory) checkRoles(c change) error {
	before := d.roleHolders()
	ids := slices.Clone(c.del)
	for _, e := range c.put {
		ids = append(ids, e.ID)
	}
	if c.defs == nil {
		if err := d.checkHolders(before, ids); err != nil {
			return err
		}
	}
	outer := d.batch
	d.batch = &batch{}
	d.stage(c)
	after, target := d.roleHolders(), ""
	if len(ids) > 0 && d.entries[ids[0]] != nil {
		target = d.dnOf(d.entries[ids[0]])
	}
	d.rollback(d.batch, 0)
	d.batch = outer
	if !maps.EqualFunc(before, after, maps.Equal[map[string]bool, map[string]bool]) {
		return &RoleError{Target: target, Action: ActionConsoleRole}
	}
	return nil
}

// Guarded is the directory for a caller below the role admin: an operator
// of the console and a token of the API without the scope admin. It reads
// everything and makes every change but those ErrRole names; a refused one
// changes nothing and is reported with admin_denied. The role is checked
// against the entries the change is made to.
type Guarded struct {
	d   *Directory
	who Caller
}

// Caller is who a refused change is reported with: the role in the console
// ("" for a token of the API) and the address.
type Caller struct {
	Role, IP string
}

// Guarded returns the directory for a caller below the role admin.
func (d *Directory) Guarded(who Caller) *Guarded { return &Guarded{d: d, who: who} }

// Guarded returns g.
func (g *Guarded) Guarded(Caller) *Guarded { return g }

// guard runs fn with the lock held and the roles guarded, and reports the
// events of the change or its refusal.
func guard[T any](g *Guarded, by string, fn func() (T, []events.Event, error)) (T, error) {
	d := g.d
	v, evs, err := func() (T, []events.Event, error) {
		d.mu.Lock()
		d.guarded = true
		defer func() {
			d.guarded = false
			d.mu.Unlock()
		}()
		return fn()
	}()
	d.emit(evs)
	g.denied(err, by)
	return v, err
}

// denied reports a change refused with ErrRole.
func (g *Guarded) denied(err error, by string) {
	var re *RoleError
	if !errors.As(err, &re) {
		return
	}
	data := map[string]any{"action": re.Action, "target": re.Target, "by": by}
	if g.who.Role != "" {
		data["role"] = g.who.Role
	}
	g.d.o.Events.Emit(events.Event{Event: events.AdminDenied, Level: events.LevelHigh, ClientIP: g.who.IP, Data: data})
	g.d.o.Logger.Warn("change of the own directory refused by the role", "action", re.Action, "by", by, "role", g.who.Role, "client_ip", g.who.IP)
}

// OUs lists the organizational units.
func (g *Guarded) OUs() ([]OU, error) { return g.d.OUs() }

// OU returns one organizational unit.
func (g *Guarded) OU(id string) (OU, error) { return g.d.OU(id) }

// Users lists the users q selects.
func (g *Guarded) Users(q Query) ([]User, int, error) { return g.d.Users(q) }

// User returns one user.
func (g *Guarded) User(id string) (User, error) { return g.d.User(id) }

// Groups lists the groups q selects.
func (g *Guarded) Groups(q Query) ([]Group, int, error) { return g.d.Groups(q) }

// Group returns one group.
func (g *Guarded) Group(id string) (Group, error) { return g.d.Group(id) }

// Fields lists the custom fields of kind.
func (g *Guarded) Fields(kind string) ([]Field, error) { return g.d.Fields(kind) }

// Field returns one custom field.
func (g *Guarded) Field(name string) (Field, error) { return g.d.Field(name) }

// CreateOU is Directory.CreateOU.
func (g *Guarded) CreateOU(in OUInput, by string) (OU, error) {
	return guard(g, by, func() (OU, []events.Event, error) { return g.d.createOU(in, by) })
}

// UpdateOU is Directory.UpdateOU.
func (g *Guarded) UpdateOU(id string, in OUInput, by string) (OU, error) {
	return guard(g, by, func() (OU, []events.Event, error) { return g.d.updateOU(id, in, by) })
}

// DeleteOU is Directory.DeleteOU.
func (g *Guarded) DeleteOU(id string, version *int64, by string) error {
	_, err := guard(g, by, func() (struct{}, []events.Event, error) {
		evs, err := g.d.deleteOU(id, version, by)
		return struct{}{}, evs, err
	})
	return err
}

// CreateUser is Directory.CreateUser.
func (g *Guarded) CreateUser(in UserInput, by string) (User, error) {
	return guard(g, by, func() (User, []events.Event, error) { return g.d.createUser(in, by) })
}

// UpdateUser is Directory.UpdateUser.
func (g *Guarded) UpdateUser(id string, in UserInput, by string) (User, error) {
	return guard(g, by, func() (User, []events.Event, error) { return g.d.updateUser(id, in, by, nil) })
}

// CreateGroup is Directory.CreateGroup.
func (g *Guarded) CreateGroup(in GroupInput, by string) (Group, error) {
	return guard(g, by, func() (Group, []events.Event, error) { return g.d.createGroup(in, by) })
}

// UpdateGroup is Directory.UpdateGroup.
func (g *Guarded) UpdateGroup(id string, in GroupInput, by string) (Group, error) {
	return guard(g, by, func() (Group, []events.Event, error) { return g.d.updateGroup(id, in, by) })
}

// CreateField is Directory.CreateField.
func (g *Guarded) CreateField(in FieldInput, by string) (Field, error) {
	return guard(g, by, func() (Field, []events.Event, error) { return g.d.createField(in, by) })
}

// UpdateField is Directory.UpdateField.
func (g *Guarded) UpdateField(name string, in FieldInput, by string) (Field, error) {
	return guard(g, by, func() (Field, []events.Event, error) { return g.d.updateField(name, in, by) })
}

// DeleteField is Directory.DeleteField.
func (g *Guarded) DeleteField(name string, confirm *int, by string) (Field, error) {
	return guard(g, by, func() (Field, []events.Event, error) { return g.d.deleteField(name, confirm, by) })
}

// RestoreField is Directory.RestoreField.
func (g *Guarded) RestoreField(name, by string) (Field, error) {
	return guard(g, by, func() (Field, []events.Event, error) { return g.d.restoreField(name, by) })
}

// viewed runs a mark or a restore and returns the entry as view shows it.
func viewed[T any](g *Guarded, by string, view func(*entry) T, fn func() (*entry, []events.Event, error)) (T, error) {
	return guard(g, by, func() (T, []events.Event, error) {
		e, evs, err := fn()
		if err != nil {
			var zero T
			return zero, nil, err
		}
		return view(e), evs, nil
	})
}

// DeleteUser is Directory.DeleteUser.
func (g *Guarded) DeleteUser(id string, version *int64, by string) (User, error) {
	return viewed(g, by, g.d.userView, func() (*entry, []events.Event, error) { return g.d.mark(id, KindUser, version, by) })
}

// RestoreUser is Directory.RestoreUser.
func (g *Guarded) RestoreUser(id, by string) (User, error) {
	return viewed(g, by, g.d.userView, func() (*entry, []events.Event, error) { return g.d.restore(id, KindUser, by) })
}

// DeleteGroup is Directory.DeleteGroup.
func (g *Guarded) DeleteGroup(id string, version *int64, by string) (Group, error) {
	return viewed(g, by, g.d.groupView, func() (*entry, []events.Event, error) { return g.d.mark(id, KindGroup, version, by) })
}

// RestoreGroup is Directory.RestoreGroup.
func (g *Guarded) RestoreGroup(id, by string) (Group, error) {
	return viewed(g, by, g.d.groupView, func() (*entry, []events.Event, error) { return g.d.restore(id, KindGroup, by) })
}

// Batch is Directory.Batch; one refused change refuses the whole batch.
func (g *Guarded) Batch(by string, fn func(tx *Tx) error) error {
	err := g.d.runBatch(by, true, fn)
	g.denied(err, by)
	return err
}

// Bulk is Directory.Bulk; a list with an entry that has a role is refused
// before it is confirmed.
func (g *Guarded) Bulk(in BulkInput, by string) (BulkResult, error) {
	return guard(g, by, func() (BulkResult, []events.Event, error) { return g.d.bulk(in, by) })
}
