package directory

import (
	"slices"
	"strings"
	"time"

	"aldap/internal/dirstate"
)

// Entry is an entry of the directory as the profiles read it (SPEC
// §25.7): its DN under directory.local.base_dn and its LDAP attributes.
type Entry struct {
	DN    string
	Attrs map[string][]string
	// NoAccess marks a user that cannot sign in at the time of the
	// snapshot: disabled or past its end (SPEC §25.3).
	NoAccess bool
}

// Snapshot returns every entry of the directory with its LDAP attributes
// at now, units first: users carry memberOf (with nested groups when
// directory.local.member_of = "nested") and their access state, groups
// their direct members without the users that have no access (SPEC §25.3,
// §25.4). A user without access keeps its memberOf: its binds are refused
// with the reason, and it is in no group. It returns nil before Load.
func (d *Directory) Snapshot(now time.Time) []Entry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil
	}
	ids := make([]string, 0, len(d.entries))
	for id := range d.entries {
		ids = append(ids, id)
	}
	rank := map[string]int{KindOU: 0, KindGroup: 1, KindUser: 2}
	slices.SortFunc(ids, func(a, b string) int {
		ea, eb := d.entries[a], d.entries[b]
		if r := rank[ea.Kind] - rank[eb.Kind]; r != 0 {
			return r
		}
		if a < b {
			return -1
		}
		return 1
	})
	out := make([]Entry, 0, len(ids))
	for _, id := range ids {
		e := d.entries[id]
		if e.marked() {
			continue
		}
		attrs := map[string][]string{
			"entryUUID":       {e.ID},
			"createTimestamp": {genTime(e.Created)},
			"modifyTimestamp": {genTime(e.Modified)},
		}
		le := Entry{DN: d.dnOf(e), Attrs: attrs}
		switch e.Kind {
		case KindOU:
			attrs["objectClass"] = []string{"top", "organizationalUnit"}
			attrs["ou"] = []string{e.Name}
		case KindGroup:
			attrs["objectClass"] = []string{"top", "groupOfNames"}
			attrs["cn"] = []string{e.Name}
			put(attrs, "description", e.Group.Description)
			var members []string
			for _, m := range e.Group.Members {
				if me := d.entries[m]; me != nil && !me.marked() && (me.Kind != KindUser || hasAccess(me.User, now)) {
					members = append(members, d.dnOf(me))
				}
			}
			if len(members) > 0 {
				attrs["member"] = members
			}
			d.posixGroup(e, attrs, func(u *entry) bool { return u != nil && hasAccess(u.User, now) })
			d.fieldAttrs(e, attrs)
		case KindUser:
			d.userAttrs(e, attrs)
			d.posixUser(e, attrs)
			d.fieldAttrs(e, attrs)
			le.NoAccess = !hasAccess(e.User, now)
		}
		out = append(out, le)
	}
	return out
}

// userAttrs adds the attributes of the user e. The caller holds mu.
func (d *Directory) userAttrs(e *entry, attrs map[string][]string) {
	u := e.User
	attrs["objectClass"] = []string{"top", "person", "organizationalPerson", "inetOrgPerson"}
	attrs["uid"] = []string{e.Name}
	for _, f := range []struct{ name, v string }{
		{"cn", u.CN}, {"sn", u.SN}, {"givenName", u.GivenName}, {"displayName", u.DisplayName},
		{"mail", u.Mail}, {"title", u.Title}, {"departmentNumber", u.DepartmentNumber}, {"o", u.O},
		{"employeeNumber", u.EmployeeNumber}, {"description", u.Description}, {"preferredLanguage", u.PreferredLanguage},
		{"dateOfBirth", strings.ReplaceAll(u.DateOfBirth, "-", "")},
	} {
		put(attrs, f.name, f.v)
	}
	if len(u.TelephoneNumber) > 0 {
		attrs["telephoneNumber"] = slices.Clone(u.TelephoneNumber)
	}
	if len(u.Mobile) > 0 {
		attrs["mobile"] = slices.Clone(u.Mobile)
	}
	of := d.liveGroupsOf(e.ID, d.o.NestedMemberOf)
	groups := make([]string, 0, len(of))
	for _, g := range of {
		groups = append(groups, d.dnOf(d.entries[g]))
	}
	if len(groups) > 0 {
		attrs["memberOf"] = groups
	}
	if u.Disabled {
		attrs[dirstate.AttrOwnDisabled] = []string{"TRUE"}
	}
	if u.Expires != nil {
		attrs[dirstate.AttrOwnExpires] = []string{genTime(*u.Expires)}
	}
}

// NextExpiry returns the earliest end of an account after now among the
// users that are not disabled, zero when none: at that moment the user
// leaves the groups and the answers of the profiles, so the snapshot is
// taken again.
func (d *Directory) NextExpiry(now time.Time) time.Time {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var next time.Time
	for _, e := range d.entries {
		if e.Kind != KindUser || e.marked() || e.User.Disabled || e.User.Expires == nil || !e.User.Expires.After(now) {
			continue
		}
		if next.IsZero() || e.User.Expires.Before(next) {
			next = *e.User.Expires
		}
	}
	return next
}

// hasAccess reports whether the user can sign in at now: not disabled and
// not past its end.
func hasAccess(u *userData, now time.Time) bool {
	return !u.Disabled && (u.Expires == nil || now.Before(*u.Expires))
}

func genTime(t time.Time) string { return t.UTC().Format(dirstate.GeneralizedTime) }

func put(attrs map[string][]string, name, v string) {
	if v != "" {
		attrs[name] = []string{v}
	}
}
