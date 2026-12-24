package migrate

import (
	"slices"
	"strings"
	"testing"

	"aldap/internal/directory"
)

const annLDIF = `dn: uid=ann,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: ann
cn: Ann Example
sn: Example
entryUUID: 11111111-2222-4333-8444-555555555555
userPassword: {SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9hzYWx0

`

// person makes a user right in the first unit of the directory.
func (f *fixture) person(t *testing.T, uid string, more ...func(*directory.UserInput)) directory.User {
	t.Helper()
	ous, err := f.d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ous, func(o directory.OU) bool { return o.Name == "people" })
	in := directory.UserInput{UID: sp(uid), SN: sp("Example"), CN: sp("Ann Example"), Parent: sp(ous[i].ID)}
	for _, m := range more {
		m(&in)
	}
	u, err := f.d.CreateUser(in, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestImport_SameLogin: a login of the file does not tell that an account
// made here is the same person. Without Options.Update the account gets
// neither the password of the file nor its source; with it, it gets both.
// The report names it either way.
func TestImport_SameLogin(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ann := f.person(t, "ann")
	for range 2 {
		rep := f.apply(t, annLDIF, Options{Format: FormatLDIF})
		if rep.Users.Unchanged != 1 || rep.Passwords.Moved != 0 || rep.Passwords.Stored != 0 {
			t.Errorf("without update: users %+v passwords %+v", rep.Users, rep.Passwords)
		}
		if len(rep.Matched) != 1 || rep.Matched[0].Name != "ann" || rep.Matched[0].DN != ann.DN || rep.Matched[0].Reason != ReasonSameLogin {
			t.Errorf("without update: matched %+v", rep.Matched)
		}
		if src := f.d.SourceOf(ann.ID); src != "" || f.v.hashes["k-"+ann.ID] != "" {
			t.Fatalf("without update the account got the source %q or a password", src)
		}
	}
	rep := f.apply(t, annLDIF, Options{Format: FormatLDIF, Update: true})
	if rep.Passwords.Moved != 1 || len(rep.Matched) != 1 || rep.Matched[0].Reason != ReasonLinked {
		t.Errorf("with update: passwords %+v matched %+v", rep.Passwords, rep.Matched)
	}
	if src := f.d.SourceOf(ann.ID); src != "11111111-2222-4333-8444-555555555555" || f.v.hashes["k-"+ann.ID] == "" {
		t.Errorf("with update: source %q", src)
	}
	// Bound now: found by its source, so nothing is left to name.
	if rep = f.check(t, annLDIF, Options{Format: FormatLDIF}); len(rep.Matched) != 0 || rep.Users.Unchanged != 1 {
		t.Errorf("a bound account: %+v %+v", rep.Matched, rep.Users)
	}
}

// TestImport_SameName: a unit and a group found by the name alone are not
// bound to the entries of the file without Options.Update.
func TestImport_SameName(t *testing.T) {
	t.Parallel()
	const file = `dn: ou=people,dc=example,dc=org
objectClass: organizationalUnit
ou: people
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-0000000000a1

dn: cn=team,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: team
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-0000000000a2

`
	f := newFixture(t)
	ous, err := f.d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	unit := func(name string) directory.OU {
		return ous[slices.IndexFunc(ous, func(o directory.OU) bool { return o.Name == name })]
	}
	team, err := f.d.CreateGroup(directory.GroupInput{CN: sp("team"), Parent: sp(unit("groups").ID)}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, file, Options{Format: FormatLDIF})
	if a, b := f.d.SourceOf(unit("people").ID), f.d.SourceOf(team.ID); a != "" || b != "" {
		t.Errorf("without update: sources %q %q", a, b)
	}
	f.apply(t, file, Options{Format: FormatLDIF, Update: true})
	if a, b := f.d.SourceOf(unit("people").ID), f.d.SourceOf(team.ID); !strings.HasSuffix(a, "a1") || !strings.HasSuffix(b, "a2") {
		t.Errorf("with update: sources %q %q", a, b)
	}
}

// TestImport_GrantedRights: the report names the members the groups get,
// the state of the accounts it makes or changes, and who gets or loses a
// role of the console.
func TestImport_GrantedRights(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	yes := true
	f.person(t, "cid", func(in *directory.UserInput) { in.Disabled = &yes })
	zoe := f.person(t, "zoe")
	ous, err := f.d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	var people, groups string
	for _, o := range ous {
		switch o.Name {
		case "people":
			people = o.ID
		case "groups":
			groups = o.ID
		}
	}
	ops, err := f.d.CreateGroup(directory.GroupInput{CN: sp("ops"), Parent: sp(groups)}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	admins, err := f.d.CreateGroup(directory.GroupInput{CN: sp("admins"), Parent: sp(groups), Members: &[]string{ops.ID, zoe.ID}}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	s := directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true, RoleGroups: []string{admins.DN}}
	f.d.Configure(s)

	csv := "uid,sn,cn,disabled,groups\ncid,Example,Ann Example,false,\nmia,Example,Mia,false,ops\nrob,Example,Rob,true,crew\n"
	rep := f.apply(t, csv, Options{Format: FormatCSV, Unit: people, Update: true})
	find := func(items []Item, name string) Item {
		t.Helper()
		i := slices.IndexFunc(items, func(it Item) bool { return it.Name == name })
		if i < 0 {
			t.Fatalf("no %s in %+v", name, items)
		}
		return items[i]
	}
	if it := find(rep.Updated, "cid"); it.State != StateActive || !slices.Contains(it.Fields, "disabled") {
		t.Errorf("a re-enabled account: %+v", it)
	}
	if it := find(rep.Created, "rob"); it.State != StateDisabled {
		t.Errorf("a new disabled account: %+v", it)
	}
	if it := find(rep.Created, "mia"); it.State != StateActive {
		t.Errorf("a new account: %+v", it)
	}
	if it := find(rep.Updated, "ops"); !slices.Equal(it.Added, []string{"mia"}) {
		t.Errorf("a group that is here: %+v", it)
	}
	if it := find(rep.Created, "crew"); !slices.Equal(it.Added, []string{"rob"}) {
		t.Errorf("a new group: %+v", it)
	}
	if len(rep.Roles) != 1 || rep.Roles[0].Name != "mia" || rep.Roles[0].Reason != ReasonRoleGained || rep.Roles[0].Field != admins.DN {
		t.Errorf("roles: %+v", rep.Roles)
	}
	// Without Update the change of the group is not made, so no role is.
	rep = f.check(t, "uid,sn,cn,disabled,groups\nned,Example,Ned,false,ops\n", Options{Format: FormatCSV, Unit: people})
	if len(rep.Roles) != 0 || find(rep.Skipped, "ops").Added != nil {
		t.Errorf("without update: roles %+v skipped %+v", rep.Roles, rep.Skipped)
	}
	// The role group moves to another unit: its DN is no longer the one of
	// [web.admin], so everyone loses the role.
	rep = f.check(t, "dn: cn=admins,ou=people,dc=example,dc=org\nobjectClass: groupOfNames\ncn: admins\n\n", Options{Format: FormatLDIF, Update: true})
	if len(rep.Roles) != 2 || rep.Roles[0].Name != "mia" || rep.Roles[1].Name != "zoe" || rep.Roles[0].Reason != ReasonRoleLost || rep.Roles[0].Field != admins.DN {
		t.Errorf("a moved role group: %+v", rep.Roles)
	}
}
