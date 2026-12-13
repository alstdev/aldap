package directory

import (
	"slices"
	"testing"
	"time"

	"aldap/internal/dirstate"
)

func byDN(es []Entry) map[string]Entry {
	m := make(map[string]Entry, len(es))
	for _, e := range es {
		m[e.DN] = e
	}
	return m
}

// TestSnapshot_Entries covers scenario 104 on the side of the directory:
// the attributes the profiles read, memberOf with and without nested
// groups, and the users without access left out of the members.
func TestSnapshot_Entries(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	ann := f.user(t, "ann", people, func(in *UserInput) {
		in.Mail, in.TelephoneNumber = sp("ann@example.org"), ls("+1 202 555 0199")
	})
	cid := f.user(t, "cid", people, func(in *UserInput) { d := true; in.Disabled = &d })
	dee := f.user(t, "dee", people, func(in *UserInput) { in.Expires = sp("2026-12-12T09:00:00Z") })
	eve := f.user(t, "eve", people, func(in *UserInput) { in.Expires = sp("2026-12-31T00:00:00Z") })
	team := f.group(t, "team", groups, ann.ID, cid.ID, dee.ID)
	f.group(t, "staff", groups, team.ID, eve.ID)
	f.ev.take()

	es := f.d.Snapshot(f.now)
	if es[0].Attrs["objectClass"][1] != "organizationalUnit" || es[len(es)-1].Attrs["uid"] == nil {
		t.Errorf("order: units first, users last: %v ... %v", es[0].DN, es[len(es)-1].DN)
	}
	m := byDN(es)
	a := m["uid=ann,ou=people,dc=example,dc=org"]
	if a.NoAccess || a.Attrs["entryUUID"][0] != ann.ID || a.Attrs["mail"][0] != "ann@example.org" ||
		a.Attrs["sn"][0] != "Melnyk" || a.Attrs["cn"][0] != "Ivan Melnyk" || a.Attrs["telephoneNumber"][0] != "+1 202 555 0199" ||
		!slices.Contains(a.Attrs["objectClass"], "inetOrgPerson") || a.Attrs["createTimestamp"][0] != "20261212100000Z" {
		t.Errorf("ann = %+v", a)
	}
	if got := a.Attrs["memberOf"]; !slices.Equal(sorted(got), []string{"cn=staff,ou=groups,dc=example,dc=org", "cn=team,ou=groups,dc=example,dc=org"}) {
		t.Errorf("nested memberOf = %v", got)
	}
	if _, ok := a.Attrs[dirstate.AttrOwnDisabled]; ok {
		t.Error("an active user carries the disabled state")
	}
	c, d, e := m["uid=cid,ou=people,dc=example,dc=org"], m["uid=dee,ou=people,dc=example,dc=org"], m["uid=eve,ou=people,dc=example,dc=org"]
	if !c.NoAccess || c.Attrs[dirstate.AttrOwnDisabled][0] != "TRUE" {
		t.Errorf("cid = %+v", c)
	}
	if !d.NoAccess || d.Attrs[dirstate.AttrOwnExpires][0] != "20261212090000Z" {
		t.Errorf("dee = %+v", d)
	}
	if e.NoAccess || e.Attrs[dirstate.AttrOwnExpires][0] != "20261231000000Z" {
		t.Errorf("eve = %+v", e)
	}
	if got := m["cn=team,ou=groups,dc=example,dc=org"].Attrs["member"]; !slices.Equal(got, []string{"uid=ann,ou=people,dc=example,dc=org"}) {
		t.Errorf("team members = %v, want ann only (cid is disabled, dee has expired)", got)
	}
	if got := sorted(m["cn=staff,ou=groups,dc=example,dc=org"].Attrs["member"]); !slices.Equal(got, []string{"cn=team,ou=groups,dc=example,dc=org", "uid=eve,ou=people,dc=example,dc=org"}) {
		t.Errorf("staff members = %v", got)
	}
	if g := m["cn=users,ou=groups,dc=example,dc=org"]; g.Attrs["member"] != nil || g.Attrs["entryUUID"] == nil {
		t.Errorf("empty group = %+v", g)
	}

	// Past eve's end she has no access and leaves staff.
	later := byDN(f.d.Snapshot(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)))
	if !later["uid=eve,ou=people,dc=example,dc=org"].NoAccess || len(later["cn=staff,ou=groups,dc=example,dc=org"].Attrs["member"]) != 1 {
		t.Error("an account past its end keeps its access in a later snapshot")
	}

	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: false})
	a = byDN(f.d.Snapshot(f.now))["uid=ann,ou=people,dc=example,dc=org"]
	if got := a.Attrs["memberOf"]; !slices.Equal(got, []string{"cn=team,ou=groups,dc=example,dc=org"}) {
		t.Errorf("direct memberOf = %v", got)
	}
}

// TestSnapshot_ChangeAndExpiry: every change calls OnChange before the
// call returns; a reading or a failed change does not; a new base DN or
// memberOf form does. NextExpiry gives the next end of an active account.
func TestSnapshot_ChangeAndExpiry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	calls := 0
	f.d.o.OnChange = func() { calls++ }
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	if !f.d.NextExpiry(f.now).IsZero() {
		t.Error("NextExpiry without ends")
	}
	f.user(t, "ann", people, func(in *UserInput) { in.Expires = sp("2026-12-20T00:00:00Z") })
	f.user(t, "bob", people, func(in *UserInput) { in.Expires = sp("2026-12-15T00:00:00Z") })
	f.user(t, "cid", people, func(in *UserInput) { d := true; in.Disabled = &d; in.Expires = sp("2026-12-13T00:00:00Z") })
	f.user(t, "dee", people, func(in *UserInput) { in.Expires = sp("2026-12-01T00:00:00Z") })
	if calls != 4 {
		t.Fatalf("OnChange after 4 changes: %d calls", calls)
	}
	if _, err := f.d.CreateUser(UserInput{UID: sp("ann"), SN: sp("Melnyk"), Parent: sp(people)}, "alice"); err == nil {
		t.Fatal("a second ann was created")
	}
	_, _ = f.d.OUs()
	if calls != 4 {
		t.Errorf("OnChange after a refused change or a reading: %d calls", calls)
	}
	if got := f.d.NextExpiry(f.now); !got.Equal(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("NextExpiry = %v, want bob's end (cid is disabled, dee has expired)", got)
	}
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true})
	if calls != 4 {
		t.Errorf("OnChange after the same settings: %d calls", calls)
	}
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: false})
	f.d.Configure(Settings{BaseDN: "dc=example,dc=net", UniqueMail: true, NestedMemberOf: false})
	if calls != 6 {
		t.Errorf("OnChange after a new memberOf form and base DN: %d calls, want 6", calls)
	}
	if es := New(f.st, Options{}).Snapshot(f.now); es != nil {
		t.Errorf("Snapshot before Load = %v", es)
	}
}

func sorted(v []string) []string {
	v = slices.Clone(v)
	slices.Sort(v)
	return v
}
