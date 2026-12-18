package migrate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"aldap/internal/directory"
)

func sp(s string) *string { return &s }

func bp(b bool) *bool { return &b }

// TestImport_FieldsAndValues covers custom fields, pictures, values the
// directory refuses and the attributes of AD that end access.
func TestImport_FieldsAndValues(t *testing.T) {
	f := newFixture(t)
	for _, in := range []directory.FieldInput{
		{Name: sp("costCenter"), Kind: sp(directory.KindUser), Labels: &directory.Labels{EN: "Cost center", UK: "Центр витрат"}, Type: sp("string")},
		{Name: sp("badge"), Kind: sp(directory.KindUser), Labels: &directory.Labels{EN: "Badge", UK: "Перепустка"}, Type: sp("string"), Multi: bp(true)},
		{Name: sp("room"), Kind: sp(directory.KindGroup), Labels: &directory.Labels{EN: "Room", UK: "Кімната"}, Type: sp("integer")},
	} {
		if _, err := f.d.CreateField(in, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	data := `dn: cn=Ivan Melnyk,ou=people,dc=example,dc=org
objectClass: user
sAMAccountName: Ivan.M
sn: Melnyk
costCenter: 42
costCenter: 43
badge: A1
badge: A2
jpegPhoto:: /9j/4AAQ
mail: not an address
telephoneNumber: x
homeDirectory: \\server\home
userAccountControl: 66050
accountExpires: 133800000000000000
department: Sales
company: Example
employeeID: 7

dn: uid=olena,ou=people,dc=example,dc=org
objectClass: posixAccount
objectClass: shadowAccount
uid: olena
sn: Koval
uidNumber: twelve
pwdAccountLockedTime: 000001010000Z
shadowExpire: x
userAccountControl: many

dn: uid=maxexp,ou=people,dc=example,dc=org
objectClass: person
uid: maxexp
sn: M
accountExpires: 9223372036854775807

dn: ou=extra,ou=people,dc=example,dc=org
objectClass: organizationalUnit

dn: uid=petro,ou=people,dc=example,dc=org
objectClass: person
uid: petro
sn: P
accountExpires: -5
entryUUID: same

dn: uid=petro2,ou=people,dc=example,dc=org
objectClass: person
uid: petro2
sn: P
entryUUID: same

dn: cn=room1,ou=groups,dc=example,dc=org
objectClass: posixGroup
cn: room1
room: not a number
gidNumber: x
description: a
description: b
memberUid: olena
memberUid: Ivan.M
memberUid: nobody
member: ou=extra,ou=people,dc=example,dc=org
`
	rep := f.apply(t, data, Options{Format: FormatLDIF})
	if rep.Users.Create != 4 || rep.Groups.Create != 1 || rep.Users.Skip != 1 || rep.Skipped[0].Reason != ReasonDuplicate || rep.Skipped[0].Field != "entryUUID" {
		t.Fatalf("counts: %+v %+v %+v", rep.Users, rep.Groups, rep.Skipped)
	}
	us := f.users(t)
	ivan, olena, petro := us["ivan.m"], us["olena"], us["petro"]
	if ivan.Fields["costCenter"][0] != "42" || len(ivan.Fields["costCenter"]) != 1 || !slices.Equal(ivan.Fields["badge"], []string{"A1", "A2"}) {
		t.Errorf("fields: %v", ivan.Fields)
	}
	if !ivan.Disabled || ivan.Mail != "" || ivan.HomeDirectory != "" || ivan.Expires == nil || ivan.DepartmentNumber != "Sales" || ivan.O != "Example" || ivan.EmployeeNumber != "7" {
		t.Errorf("ivan: %+v", ivan)
	}
	if !olena.Disabled || olena.Expires != nil || petro.Expires != nil || us["maxexp"].Expires != nil {
		t.Errorf("olena %+v petro %+v", olena, petro)
	}
	got := map[string]int{}
	for _, n := range rep.NotMoved {
		got[n.Kind+" "+n.Attr+" "+n.Reason] = n.Entries
	}
	want := map[string]int{
		"user costCenter more_values": 1, "user jpegPhoto binary": 1, "user mail bad_value": 1, "user telephoneNumber bad_value": 1,
		"user homeDirectory bad_value": 1, "user uidNumber bad_value": 1, "user shadowExpire bad_value": 1,
		"user userAccountControl bad_value": 1, "user accountExpires bad_value": 1,
		"group gidNumber bad_value": 1, "group description more_values": 1, "group room bad_value": 1,
	}
	if len(got) != len(want) {
		t.Errorf("not moved: %v", got)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("not moved %s: %d (%v)", k, got[k], got)
		}
	}
	room := f.group(t, "room1")
	if len(room.Members) != 2 || room.Description != "a" {
		t.Errorf("room1: %+v", room)
	}
	notes := make([]string, 0, len(rep.Notes))
	for _, n := range rep.Notes {
		notes = append(notes, n.Reason+" "+n.DN)
	}
	if !slices.Equal(notes, []string{"member_missing uid=nobody", "members "}) {
		t.Errorf("notes: %v", notes)
	}
}

func TestImport_UnitsByTree(t *testing.T) {
	f := newFixture(t)
	data := `dn: ou=Office,o=Example Org,c=UA
objectClass: organizationalUnit
ou: Office
entryUUID: u1
jpegPhoto:: /9j/

dn: ou=office,o=Example Org,c=UA
objectClass: organizationalUnit
ou: office

dn: o=Example Org,c=UA
objectClass: organizationalUnit
objectClass: organization

dn: ou=a+cn=b,ou=Office,o=Example Org,c=UA
objectClass: organizationalUnit

dn: ou=bad/name,o=Example Org,c=UA
objectClass: organizationalUnit
entryUUID: u3

dn: uid=x,ou=bad/name,o=Example Org,c=UA
objectClass: person
uid: x
sn: X

dn: ou=people,o=Example Org,c=UA
objectClass: organizationalUnit
entryUUID: u4
`
	rep := f.apply(t, data, Options{Format: FormatLDIF})
	got := make([]string, 0, len(rep.Skipped))
	for _, s := range rep.Skipped {
		got = append(got, s.Kind+" "+s.Name+" "+s.Reason)
	}
	if !slices.Equal(got, []string{"ou office duplicate", "ou bad/name invalid", "user x unit"}) {
		t.Errorf("skipped: %v", got)
	}
	if rep.Units.Create != 2 || rep.Units.Unchanged != 1 || rep.Ignored != 1 {
		t.Errorf("units: %+v ignored %d", rep.Units, rep.Ignored)
	}
	// The unit bound to u1 is renamed and moved by a later file only
	// with --update.
	moved := `dn: ou=Head Office,ou=people,o=Example Org,c=UA
objectClass: organizationalUnit
entryUUID: u1
`
	rep = f.apply(t, moved, Options{Format: FormatLDIF})
	if rep.Units.Skip != 1 || rep.Skipped[0].Reason != ReasonDiffers {
		t.Fatalf("without update: %+v %+v", rep.Units, rep.Skipped)
	}
	rep = f.apply(t, moved, Options{Format: FormatLDIF, Update: true})
	if rep.Units.Update != 1 || rep.Updated[0].DN != "ou=Head Office,ou=people,dc=example,dc=org" || !slices.Equal(rep.Updated[0].Fields, []string{"ou", "parent"}) {
		t.Fatalf("with update: %+v %+v", rep.Units, rep.Updated)
	}
	// A source of a unit used by a user of the file.
	rep = f.apply(t, "dn: uid=y,ou=people,o=Example Org,c=UA\nobjectClass: person\nuid: y\nsn: Y\nentryUUID: u1\n", Options{Format: FormatLDIF})
	if rep.Users.Skip != 1 || rep.Skipped[0].Reason != ReasonKind {
		t.Errorf("kind: %+v", rep.Skipped)
	}
	// A base DN keeps o=… as part of the tree when it is below it.
	rep = f.apply(t, "dn: uid=z,ou=x,o=Sub,c=UA\nobjectClass: person\nuid: z\nsn: Z\n", Options{Format: FormatLDIF, BaseDN: "c=UA"})
	if rep.Users.Create != 1 || f.users(t)["z"].DN != "uid=z,ou=x,ou=Sub,dc=example,dc=org" {
		t.Errorf("base: %+v %s", rep.Users, f.users(t)["z"].DN)
	}
	if _, err := f.im.Check(context.Background(), []byte("dn: dc=org\n"), Options{Format: FormatLDIF, BaseDN: "not a dn"}, "a"); err == nil {
		t.Error("a bad base DN")
	}
}

func TestImport_GroupsHere(t *testing.T) {
	f := newFixture(t)
	groups := f.topID(t, "groups")
	people := f.topID(t, "people")
	marked, err := f.d.CreateGroup(directory.GroupInput{CN: sp("marked"), Parent: &groups}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.DeleteGroup(marked.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if rep := f.apply(t, "dn: cn=bound,ou=groups,dc=example,dc=org\nobjectClass: groupOfNames\ncn: bound\nentryUUID: g1\n\n"+
		"dn: uid=u,ou=people,dc=example,dc=org\nobjectClass: person\nuid: u\nsn: U\nentryUUID: p1\n", Options{Format: FormatLDIF}); rep.Groups.Create != 1 {
		t.Fatalf("first: %+v", rep.Groups)
	}
	data := `dn: cn=marked,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: marked

dn: cn=bound,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: bound
entryUUID: g2

dn: cn=other,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: other
entryUUID: p1

dn: cn=bad name!,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: bad name!

dn: cn=Bound2,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: renamed
entryUUID: g1
`
	rep := f.apply(t, data, Options{Format: FormatLDIF, Update: true})
	got := make([]string, 0, len(rep.Skipped))
	for _, s := range rep.Skipped {
		got = append(got, s.Name+" "+s.Reason)
	}
	if !slices.Equal(got, []string{"marked marked", "bound exists", "other kind", "bad name! invalid"}) {
		t.Errorf("skipped: %v", got)
	}
	if rep.Groups.Update != 1 || rep.Updated[0].DN != "cn=renamed,ou=groups,dc=example,dc=org" {
		t.Errorf("updated: %+v", rep.Updated)
	}
	// Groups of a table: a marked group and a name that is not allowed.
	if _, err := f.d.CreateUser(directory.UserInput{UID: sp("in"), SN: sp("I"), Parent: &people}, "alice"); err != nil {
		t.Fatal(err)
	}
	rep = f.apply(t, "uid,sn,groups\nnew,N,marked;bad name!;renamed\n", Options{Format: FormatCSV, Update: true})
	got = make([]string, 0, len(rep.Skipped))
	for _, s := range rep.Skipped {
		got = append(got, s.Name+" "+s.Reason)
	}
	if !slices.Equal(got, []string{"marked marked", "bad name! invalid"}) || rep.Groups.Update != 1 {
		t.Errorf("table: %v %+v", got, rep.Groups)
	}
}

func TestImport_CSVIntoRoot(t *testing.T) {
	f := newFixture(t)
	people, groups := f.topID(t, "people"), f.topID(t, "groups")
	for _, id := range []string{people, groups} {
		if _, err := f.d.UpdateOU(id, directory.OUInput{Name: sp("other-" + id[:8])}, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	rep := f.apply(t, "uid,sn,groups,dn\nivan,M,team,x\n", Options{Format: FormatCSV})
	if rep.Users.Create != 1 || f.users(t)["ivan"].DN != "uid=ivan,dc=example,dc=org" || f.group(t, "team").DN != "cn=team,dc=example,dc=org" {
		t.Errorf("root: %+v", rep.Users)
	}
	if len(rep.NotMoved) != 1 || rep.NotMoved[0].Attr != "dn" {
		t.Errorf("not moved: %+v", rep.NotMoved)
	}
	rep = f.apply(t, "dn: uid=o,dc=example,dc=org\nobjectClass: person\nuid: o\nsn: O\nunit: x\ngroups: y\ndisabled: true\n", Options{Format: FormatLDIF})
	if len(rep.NotMoved) != 3 {
		t.Errorf("columns of a table in LDIF: %+v", rep.NotMoved)
	}
}

func TestFatal(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{directory.ErrUnavailable, true},
		{directory.ErrBatchDone, true},
		{errors.New("disk"), true},
		{&directory.FieldError{Field: "uid", Err: directory.ErrInvalid}, false},
		{&directory.InUseError{Profiles: []string{"a"}}, false},
		{directory.ErrDeleted, false},
		{directory.ErrNotFound, false},
		{directory.ErrChanged, false},
	}
	for _, tt := range tests {
		if got := fatal(tt.err); got != tt.want {
			t.Errorf("fatal(%v) = %v", tt.err, got)
		}
	}
	a := errAbort{directory.ErrUnavailable}
	if !errors.Is(a, directory.ErrUnavailable) || a.Error() != directory.ErrUnavailable.Error() {
		t.Error("errAbort")
	}
	for _, tt := range []struct {
		err           error
		reason, field string
	}{
		{&directory.InUseError{Profiles: []string{"a"}}, ReasonInUse, ""},
		{directory.ErrDeleted, ReasonMarked, ""},
		{directory.ErrNotFound, ReasonRefused, ""},
	} {
		if r, f, _ := refusal(tt.err); r != tt.reason || f != tt.field {
			t.Errorf("refusal(%v) = %s %s", tt.err, r, f)
		}
	}
	var im Importer
	if im.now().IsZero() || im.log() == nil {
		t.Error("defaults")
	}
}

func TestInputValue_Fields(t *testing.T) {
	uid, n := "o.koval", int64(10042)
	user := &directory.UserInput{UID: &uid, UIDNumber: &n, Fields: map[string][]string{"room": {"214"}, "skills": {"Excel", "SAP"}}}
	cn := "staff"
	group := &directory.GroupInput{CN: &cn}
	for _, tc := range []struct {
		in    any
		field string
		want  string
	}{
		{user, "uid", "o.koval"},
		{user, "UID", "o.koval"},
		{user, "uidNumber", "10042"},
		{user, "mail", ""},
		{user, "Room", "214"},
		{user, "skills", ""},
		{user, "telephoneNumber", ""},
		{user, "", ""},
		{group, "cn", "staff"},
		{nil, "uid", ""},
		{(*directory.UserInput)(nil), "uid", ""},
	} {
		if got := inputValue(tc.in, tc.field); got != tc.want {
			t.Errorf("inputValue(%T, %q) = %q, want %q", tc.in, tc.field, got, tc.want)
		}
	}
	long := "a" + strings.Repeat("я", MaxValue)
	if got := clip(long); len(got) != MaxValue-1 || !utf8.ValidString(got) || !strings.HasPrefix(long, got) {
		t.Errorf("clip: %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}

// TestImport_DateOfBirth covers scenario 232 on import: dateOfBirth,
// schacDateOfBirth and birthDate move into the date of birth, in this
// order; a generalized time gives its day; a day that does not exist is
// not moved and the user is.
func TestImport_DateOfBirth(t *testing.T) {
	f := newFixture(t)
	data := `dn: uid=a,ou=people,dc=example,dc=org
objectClass: person
uid: a
sn: A
dateOfBirth: 19900514
schacDateOfBirth: 19800101

dn: uid=b,ou=people,dc=example,dc=org
objectClass: person
uid: b
sn: B
schacDateOfBirth: 19851231
birthDate: 1970-01-01

dn: uid=c,ou=people,dc=example,dc=org
objectClass: person
uid: c
sn: C
birthDate: 20000101000000Z

dn: uid=d,ou=people,dc=example,dc=org
objectClass: person
uid: d
sn: D
dateOfBirth: 19900230

dn: uid=e,ou=people,dc=example,dc=org
objectClass: person
uid: e
sn: E
birthDate: 1975-07-04
`
	rep := f.apply(t, data, Options{Format: FormatLDIF})
	if rep.Users.Create != 5 {
		t.Fatalf("counts: %+v %+v", rep.Users, rep.Skipped)
	}
	us := f.users(t)
	for uid, want := range map[string]string{"a": "1990-05-14", "b": "1985-12-31", "c": "2000-01-01", "d": "", "e": "1975-07-04"} {
		if got := us[uid].DateOfBirth; got != want {
			t.Errorf("%s: %q, want %q", uid, got, want)
		}
	}
	if len(rep.NotMoved) != 1 || rep.NotMoved[0].Attr != "dateOfBirth" || rep.NotMoved[0].Reason != ReasonBadValue {
		t.Errorf("not moved: %+v", rep.NotMoved)
	}
}
