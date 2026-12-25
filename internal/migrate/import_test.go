package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/store"
	"aldap/internal/vault"
)

// fakeVault keeps imported hashes in memory; own marks accounts with an
// own password.
type fakeVault struct {
	mu     sync.Mutex
	hashes map[string]string
	own    map[string]bool
	fail   bool
	// costly is a value above the limits of [vault.hash].
	costly string
}

func (v *fakeVault) HasOwn(key string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.own[key], nil
}

func (v *fakeVault) HasImported(key, value string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return value != "" && v.hashes[key] == value, nil
}

func (v *fakeVault) ImportedScheme(value string) (string, error) {
	if v.costly != "" && value == v.costly {
		return "{ARGON2}", vault.ErrHashCost
	}
	return vault.ImportedScheme(value)
}

func (v *fakeVault) ImportHash(a vault.Account, value string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.fail {
		return false, errors.New("disk full")
	}
	if v.own[a.Key] {
		return false, vault.ErrHasPassword
	}
	if _, err := vault.ImportedScheme(value); err != nil {
		return false, err
	}
	if v.hashes[a.Key] == value {
		return false, nil
	}
	v.hashes[a.Key] = value
	return true, nil
}

type sink struct {
	mu  sync.Mutex
	evs []events.Event
}

func (s *sink) Emit(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evs = append(s.evs, e)
}

func (s *sink) take() []events.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.evs
	s.evs = nil
	return out
}

type fixture struct {
	d   *directory.Directory
	im  *Importer
	v   *fakeVault
	ev  *sink
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	half := func() []byte {
		text, err := store.NewHalf()
		if err != nil {
			t.Fatal(err)
		}
		h, err := store.ParseHalf(text)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	dir := filepath.Join(t.TempDir(), "store")
	h1, h2 := half(), half()
	if err := store.Init(dir, h1, h2); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	f := &fixture{v: &fakeVault{hashes: map[string]string{}, own: map[string]bool{}}, ev: &sink{}, now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	f.d = directory.New(st, directory.Options{Settings: directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true},
		Events: f.ev, Now: func() time.Time { return f.now }})
	if err := f.d.Load(); err != nil {
		t.Fatal(err)
	}
	f.im = &Importer{Dir: f.d, Vault: f.v, Events: f.ev, Now: func() time.Time { return f.now },
		Account: func(u directory.User) vault.Account { return vault.Account{Key: "k-" + u.ID, Name: u.UID} }}
	f.ev.take()
	return f
}

// apply checks data and applies it with the confirmation.
func (f *fixture) apply(t *testing.T, data string, o Options) *Report {
	t.Helper()
	res, err := f.im.Check(context.Background(), []byte(data), o, "admin")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	out, err := f.im.Apply(context.Background(), []byte(data), o, "admin", res.Confirm)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Applied || digestString(out.Report) == "" {
		t.Fatalf("not applied: %+v", out)
	}
	return out.Report
}

func digestString(r *Report) string {
	d, err := digest(r)
	if err != nil {
		return ""
	}
	return string(d)
}

func (f *fixture) users(t *testing.T) map[string]directory.User {
	t.Helper()
	us, _, err := f.d.Users(directory.Query{Marked: directory.AnyMarked, Limit: directory.MaxLimit})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]directory.User{}
	for _, u := range us {
		out[u.UID] = u
	}
	return out
}

func (f *fixture) group(t *testing.T, cn string) directory.Group {
	t.Helper()
	gs, _, err := f.d.Groups(directory.Query{Marked: directory.AnyMarked, Limit: directory.MaxLimit})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if g.CN == cn {
			full, err := f.d.Group(g.ID)
			if err != nil {
				t.Fatal(err)
			}
			return full
		}
	}
	t.Fatalf("no group %s", cn)
	return directory.Group{}
}

const sampleLDIF = `version: 1

dn: dc=example,dc=org
objectClass: domain
dc: example

dn: ou=staff,dc=example,dc=org
objectClass: organizationalUnit
ou: staff
description: People of the office
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000001

dn: ou=sales,ou=staff,dc=example,dc=org
objectClass: organizationalUnit
ou: sales
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000002

dn: uid=ivan,ou=sales,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
objectClass: posixAccount
uid: ivan
sn: Melnyk
givenName: Ivan
mail: ivan@example.org
telephoneNumber: +380 44 000 0001
telephoneNumber: +380 44 000 0002
title: Seller
homePhone: +380 44 000 0003
uidNumber: 12001
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000003
userPassword: {SSHA}axjXroWdrjIVf38p0IUbdYaQZtQBAgMEBQYHCA==

dn: uid=olena,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
uid: olena
sn: Koval
cn: Olena Koval
cn: O. Koval
nsAccountLock: true
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000004
userPassword: {MD5}nMKuihunqT2jm0b8EBnEgQ==

dn: uid=taras,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
uid: taras
sn: Bondar
shadowExpire: 20819
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000005

dn: cn=team,ou=staff,dc=example,dc=org
objectClass: groupOfNames
cn: team
description: Everyone
member: cn=sellers,ou=staff,dc=example,dc=org
member: uid=olena,ou=staff,dc=example,dc=org
member: uid=nobody,ou=staff,dc=example,dc=org
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000006

dn: cn=sellers,ou=staff,dc=example,dc=org
objectClass: groupOfUniqueNames
cn: sellers
uniqueMember: uid=ivan,ou=sales,ou=staff,dc=example,dc=org#'0101'B
entryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000007
`

// TestImport_DryRunApplyRepeat covers TESTING 118 for LDIF: a check
// changes nothing, an apply creates, a repeat creates nothing, a changed
// entry stays without --update and changes with it, and nothing is
// deleted.
func TestImport_DryRunApplyRepeat(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	o := Options{Format: FormatLDIF}
	before := len(f.users(t))
	res, err := f.im.Check(ctx, []byte(sampleLDIF), o, "admin")
	if err != nil {
		t.Fatal(err)
	}
	rep := res.Report
	if rep.Units != (Counts{Create: 2}) || rep.Users != (Counts{Create: 3}) || rep.Groups != (Counts{Create: 2}) || rep.Ignored != 1 {
		t.Fatalf("counts: %+v %+v %+v ignored %d", rep.Units, rep.Users, rep.Groups, rep.Ignored)
	}
	if res.Confirm == "" || res.Expires == nil || !res.Expires.Equal(f.now.Add(ConfirmTTL)) {
		t.Errorf("confirmation: %q %v", res.Confirm, res.Expires)
	}
	if len(f.users(t)) != before || len(f.ev.take()) != 0 || len(f.v.hashes) != 0 {
		t.Fatal("the check changed something")
	}
	wantNotMoved := []NotMoved{
		{Kind: KindUnit, Attr: "description", Entries: 1, Reason: ReasonNoField},
		{Kind: KindUser, Attr: "cn", Entries: 1, Reason: ReasonMoreValues},
		{Kind: KindUser, Attr: "homePhone", Entries: 1, Reason: ReasonNoField},
	}
	if !slices.Equal(rep.NotMoved, wantNotMoved) {
		t.Errorf("not moved: %+v", rep.NotMoved)
	}
	if rep.Passwords.Moved != 1 || rep.Passwords.Without != 1 || len(rep.Passwords.Unsafe) != 1 ||
		rep.Passwords.Unsafe[0].Scheme != "{MD5}" || rep.Passwords.Unsafe[0].Reason != ReasonWeak || !slices.Equal(rep.Passwords.Unsafe[0].Accounts, []string{"olena"}) {
		t.Errorf("passwords: %+v", rep.Passwords)
	}
	if len(rep.Notes) != 1 || rep.Notes[0].Reason != ReasonMemberMissing || rep.Notes[0].Name != "team" || rep.Notes[0].DN != "uid=nobody,ou=staff,dc=example,dc=org" {
		t.Errorf("notes: %+v", rep.Notes)
	}

	out, err := f.im.Apply(ctx, []byte(sampleLDIF), o, "admin", res.Confirm)
	if err != nil || !out.Applied {
		t.Fatalf("Apply: %v %+v", err, out)
	}
	if out.Report.Passwords.Stored != 1 {
		t.Errorf("stored: %+v", out.Report.Passwords)
	}
	us := f.users(t)
	ivan, olena, taras := us["ivan"], us["olena"], us["taras"]
	if ivan.DN != "uid=ivan,ou=sales,ou=staff,dc=example,dc=org" || ivan.Title != "Seller" || len(ivan.TelephoneNumber) != 2 || ivan.UIDNumber != 12001 {
		t.Errorf("ivan: %+v", ivan)
	}
	if !olena.Disabled || olena.CN != "Olena Koval" || olena.DN != "uid=olena,ou=staff,dc=example,dc=org" {
		t.Errorf("olena: %+v", olena)
	}
	if taras.Expires == nil || !taras.Expires.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("taras expires: %v", taras.Expires)
	}
	team, sellers := f.group(t, "team"), f.group(t, "sellers")
	if len(team.Members) != 2 || len(sellers.Members) != 1 || sellers.Members[0].ID != ivan.ID || team.Description != "Everyone" {
		t.Errorf("groups: %+v %+v", team.Members, sellers.Members)
	}
	if f.v.hashes["k-"+ivan.ID] != "{SSHA}axjXroWdrjIVf38p0IUbdYaQZtQBAgMEBQYHCA==" || len(f.v.hashes) != 1 {
		t.Errorf("hashes: %v", f.v.hashes)
	}
	evs := f.ev.take()
	var imp []events.Event
	schematest.CheckEvents(t, evs...)
	for _, e := range evs {
		if e.Event == events.DirImport {
			imp = append(imp, e)
		}
	}
	if len(imp) != 1 || imp[0].Data["created"] != 7 || imp[0].Data["passwords"] != 1 || imp[0].Data["by"] != "admin" {
		t.Fatalf("dir_import: %+v", imp)
	}
	// 7 creations, the members of the 2 new groups, the import.
	if len(evs) != 10 {
		t.Errorf("events: %d, want 10", len(evs))
	}

	// The same file again changes nothing.
	again := f.apply(t, sampleLDIF, o)
	if again.Units != (Counts{Unchanged: 2}) || again.Users != (Counts{Unchanged: 3}) || again.Groups != (Counts{Unchanged: 2}) || again.Passwords.Stored != 0 {
		t.Fatalf("repeat: %+v %+v %+v %+v", again.Units, again.Users, again.Groups, again.Passwords)
	}
	if len(f.users(t)) != before+3 {
		t.Fatal("the repeat made users")
	}

	// A changed file: without --update nothing changes.
	changed := strings.Replace(sampleLDIF, "title: Seller", "title: Lead", 1)
	changed = strings.Replace(changed, "uid: taras\n", "uid: taras.b\n", 1)
	changed = strings.Replace(changed, "dn: uid=olena,ou=staff,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: olena\nsn: Koval\ncn: Olena Koval\ncn: O. Koval\nnsAccountLock: true\nentryUUID: 0b6f9a1e-1111-4c1e-9a0b-000000000004\nuserPassword: {MD5}nMKuihunqT2jm0b8EBnEgQ==\n\n", "", 1)
	rep2 := f.apply(t, changed, o)
	if rep2.Users.Skip != 2 || len(rep2.Skipped) != 2 || rep2.Skipped[0].Reason != ReasonDiffers || !slices.Equal(rep2.Skipped[0].Fields, []string{"title"}) ||
		rep2.Skipped[1].Reason != ReasonDiffers || !slices.Equal(rep2.Skipped[1].Fields, []string{"uid"}) {
		t.Fatalf("without update: %+v %+v", rep2.Users, rep2.Skipped)
	}
	if rep2.Groups.Unchanged != 2 || len(rep2.Notes) != 2 {
		t.Errorf("groups: %+v notes %+v", rep2.Groups, rep2.Notes)
	}
	if us := f.users(t); us["ivan"].Title != "Seller" || us["taras"].ID == "" || us["olena"].ID == "" {
		t.Fatal("changed without --update")
	}
	// With --update: the title and the login change; olena, not in the
	// file, stays.
	o.Update = true
	rep3 := f.apply(t, changed, o)
	if rep3.Users.Update != 2 || rep3.Users.Unchanged != 0 || rep3.Users.Skip != 0 {
		t.Fatalf("with update: %+v %+v", rep3.Users, rep3.Skipped)
	}
	us = f.users(t)
	if us["ivan"].Title != "Lead" || us["taras.b"].ID != taras.ID || us["olena"].ID != olena.ID {
		t.Fatalf("after update: %v", us)
	}
	if len(rep3.Updated) != 2 || rep3.Updated[1].DN != "uid=taras.b,ou=staff,dc=example,dc=org" {
		t.Errorf("updated: %+v", rep3.Updated)
	}
}

// TestImport_Skipped covers TESTING 119: every entry skipped is named
// with its reason.
func TestImport_Skipped(t *testing.T) {
	f := newFixture(t)
	people := ""
	if ous, err := f.d.OUs(); err == nil {
		for _, o := range ous {
			if o.Name == "people" {
				people = o.ID
			}
		}
	}
	sp := func(s string) *string { return &s }
	if _, err := f.d.CreateUser(directory.UserInput{UID: sp("taken"), SN: sp("T"), Mail: sp("used@example.org"), Parent: &people}, "alice"); err != nil {
		t.Fatal(err)
	}
	gone, err := f.d.CreateUser(directory.UserInput{UID: sp("gone"), SN: sp("G"), Parent: &people}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.DeleteUser(gone.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	// An earlier import bound «bound» to the source 1.
	if rep := f.apply(t, "dn: uid=bound,ou=people,dc=example,dc=org\nobjectClass: person\nuid: bound\nsn: B\nentryUUID: 1\n", Options{Format: FormatLDIF}); rep.Users.Create != 1 {
		t.Fatalf("first import: %+v", rep.Users)
	}
	data := `dn: uid=bound,ou=people,dc=example,dc=org
objectClass: person
uid: bound
sn: Another
entryUUID: 2

dn: uid=mail,ou=people,dc=example,dc=org
objectClass: person
uid: mail
sn: M
mail: used@example.org

dn: uid=nosn,ou=people,dc=example,dc=org
objectClass: person
uid: nosn

dn: uid=Bad Name,ou=people,dc=example,dc=org
objectClass: person
uid: Bad Name
sn: B

dn: uid=twice,ou=people,dc=example,dc=org
objectClass: person
uid: twice
sn: T

dn: uid=twice2,ou=people,dc=example,dc=org
objectClass: person
uid: TWICE
sn: T

dn: cn=pc1,ou=people,dc=example,dc=org
objectClass: user
objectClass: computer
cn: pc1

dn: uid=gone,ou=people,dc=example,dc=org
objectClass: person
uid: gone
sn: G

dn: cn=a,ou=people,dc=example,dc=org
objectClass: groupOfNames
cn: a
member: cn=b,ou=people,dc=example,dc=org

dn: cn=b,ou=people,dc=example,dc=org
objectClass: groupOfNames
cn: b
member: cn=a,ou=people,dc=example,dc=org

dn: cn=c,ou=people,dc=example,dc=org
objectClass: groupOfNames
cn: c
member: cn=a,ou=people,dc=example,dc=org
member: uid=nosn,ou=people,dc=example,dc=org

dn: cn=x,ou=people,dc=example,dc=org
objectClass: groupOfNames
cn: x
member: cn=x,ou=people,dc=example,dc=org

dn: cn=no group name,ou=people,dc=example,dc=org
objectClass: groupOfNames

dn: uid=noname,ou=people,dc=example,dc=org
objectClass: person
sn: N

dn: uid=bad unit,ou=a/b,ou=people,dc=example,dc=org
objectClass: person
uid: badunit
sn: U
`
	res, err := f.im.Check(context.Background(), []byte(data), Options{Format: FormatLDIF}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	type key struct{ kind, name, reason, field string }
	got := make([]key, 0, len(res.Report.Skipped))
	for _, s := range res.Report.Skipped {
		got = append(got, key{s.Kind, s.Name, s.Reason, s.Field})
		if s.Kind != KindUnit && s.Line == 0 {
			t.Errorf("no line: %+v", s)
		}
	}
	want := []key{
		{KindUser, "pc1", ReasonComputer, ""},
		{KindUser, "bound", ReasonExists, "uid"},
		{KindUser, "mail", ReasonExists, "mail"},
		{KindUser, "nosn", ReasonRequired, "sn"},
		{KindUser, "bad name", ReasonInvalid, "uid"},
		{KindUser, "twice", ReasonDuplicate, "uid"},
		{KindUser, "gone", ReasonMarked, "uid"},
		{KindUser, "", ReasonRequired, "uid"},
		{KindUnit, "people/a/b", ReasonInvalid, "ou"},
		{KindUser, "badunit", ReasonUnit, ""},
		{KindGroup, "a", ReasonCycle, "member"},
		{KindGroup, "b", ReasonCycle, "member"},
		{KindGroup, "x", ReasonCycle, "member"},
		{KindGroup, "", ReasonRequired, "cn"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("skipped:\n got %v\nwant %v", got, want)
	}
	// A value taken, refused or given twice is named; other reasons have none.
	values := map[string]string{"bound": "bound", "mail": "used@example.org", "bad name": "bad name", "twice": "twice"}
	for _, s := range res.Report.Skipped {
		if s.Kind == KindUser && s.Value != values[s.Name] {
			t.Errorf("value of %s (%s): %q, want %q", s.Name, s.Reason, s.Value, values[s.Name])
		}
		if s.Kind != KindUser && s.Value != "" {
			t.Errorf("value of %s %s: %q", s.Kind, s.Name, s.Value)
		}
	}
	if res.Report.Users.Create != 1 || res.Report.Groups.Create != 1 {
		t.Errorf("created: %+v %+v", res.Report.Users, res.Report.Groups)
	}
	notes := make([]string, 0, len(res.Report.Notes))
	for _, n := range res.Report.Notes {
		notes = append(notes, n.Name+" "+n.Reason)
	}
	if !slices.Equal(notes, []string{"c member_skipped", "c member_skipped"}) {
		t.Errorf("notes: %v", notes)
	}
}

func TestImport_CSV(t *testing.T) {
	f := newFixture(t)
	data := "uid;sn;givenName;telephoneNumber;unit;groups;disabled;expires;userPassword\n" +
		"ivan;Melnyk;Ivan;\"+380 44 000 0001; +380 44 000 0002\";people/sales;\"sales; all\";no;2027-03-01;{CRYPT}$2b$05$2K1vQWgJ2RWKFB.WPwT/V.a0zyjXkI5FKAfJP/B9DhZR6PLOCT5OC\n" +
		"olena;Koval;;;;all;yes;never;secret-text\n"
	rep := f.apply(t, data, Options{Format: FormatCSV})
	if rep.Users.Create != 2 || rep.Groups.Create != 2 || rep.Units.Create != 1 {
		t.Fatalf("counts: %+v %+v %+v %+v", rep.Users, rep.Groups, rep.Units, rep.Skipped)
	}
	us := f.users(t)
	ivan, olena := us["ivan"], us["olena"]
	if ivan.DN != "uid=ivan,ou=sales,ou=people,dc=example,dc=org" || len(ivan.TelephoneNumber) != 2 || ivan.Disabled || ivan.Expires == nil {
		t.Errorf("ivan: %+v", ivan)
	}
	if olena.DN != "uid=olena,ou=people,dc=example,dc=org" || !olena.Disabled || olena.Expires != nil {
		t.Errorf("olena: %+v", olena)
	}
	all := f.group(t, "all")
	if all.DN != "cn=all,ou=groups,dc=example,dc=org" || len(all.Members) != 2 {
		t.Errorf("all: %+v", all)
	}
	if len(rep.NotMoved) != 1 || rep.NotMoved[0].Attr != "expires" || rep.NotMoved[0].Reason != ReasonBadValue {
		t.Errorf("not moved: %+v", rep.NotMoved)
	}
	if rep.Passwords.Stored != 1 || len(rep.Passwords.Unsafe) != 1 || rep.Passwords.Unsafe[0].Scheme != vault.SchemePlain {
		t.Errorf("passwords: %+v", rep.Passwords)
	}
	// A new user in an existing group: the group gets it only with
	// --update.
	more := "uid,sn,groups\ntaras,Bondar,all\n"
	rep = f.apply(t, more, Options{Format: FormatCSV})
	if rep.Users.Create != 1 || rep.Groups.Skip != 1 || rep.Skipped[0].Reason != ReasonDiffers || !slices.Equal(rep.Skipped[0].Fields, []string{"member"}) {
		t.Fatalf("without update: %+v %+v", rep.Groups, rep.Skipped)
	}
	rep = f.apply(t, more, Options{Format: FormatCSV, Update: true})
	if rep.Users.Unchanged != 1 || rep.Groups.Update != 1 || len(f.group(t, "all").Members) != 3 {
		t.Fatalf("with update: %+v %+v", rep.Users, rep.Groups)
	}
}

// TestImport_AD imports the AD fixture of the tests: built-in entries and
// containers are left out, users keep their state, groups their nesting,
// and the plain passwords are listed.
func TestImport_AD(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "ad.ldif"))
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	rep := f.apply(t, string(data), Options{Format: FormatLDIF})
	if rep.Users.Create != 25 || rep.Users.Skip != 6 || rep.Groups.Create < 4 {
		t.Fatalf("counts: %+v %+v %+v", rep.Users, rep.Groups, rep.Skipped)
	}
	for _, s := range rep.Skipped {
		if s.Reason != ReasonComputer {
			t.Errorf("skipped: %+v", s)
		}
	}
	us := f.users(t)
	if !us["carol.clark"].Disabled || us["alice.adams"].Disabled || us["alice.adams"].DepartmentNumber != "IT" {
		t.Errorf("state: %+v %+v", us["carol.clark"], us["alice.adams"])
	}
	if us["alice.adams"].DN != "uid=alice.adams,ou=Office,dc=example,dc=org" {
		t.Errorf("tree: %s", us["alice.adams"].DN)
	}
	managers := f.group(t, "Managers")
	nested := false
	for _, m := range managers.Members {
		nested = nested || m.Kind == directory.KindGroup
	}
	if !nested || managers.DN != "cn=Managers,ou=Users,dc=example,dc=org" {
		t.Errorf("Managers: %+v", managers)
	}
	if len(rep.Passwords.Unsafe) != 1 || rep.Passwords.Unsafe[0].Scheme != vault.SchemePlain || len(rep.Passwords.Unsafe[0].Accounts) != 25 {
		t.Errorf("passwords: %+v", rep.Passwords)
	}
	upn := false
	for _, n := range rep.NotMoved {
		upn = upn || n.Attr == "userPrincipalName" && n.Entries == 25
		if strings.EqualFold(n.Attr, "lockoutTime") || strings.EqualFold(n.Attr, "objectGUID") || strings.EqualFold(n.Attr, "memberOf") {
			t.Errorf("a service attribute is listed: %+v", n)
		}
	}
	if !upn {
		t.Errorf("not moved: %+v", rep.NotMoved)
	}
	// A second import finds every entry by its objectGUID.
	again := f.apply(t, string(data), Options{Format: FormatLDIF})
	if again.Users.Unchanged != 25 || again.Users.Create != 0 || again.Groups.Create != 0 {
		t.Errorf("repeat: %+v %+v", again.Users, again.Groups)
	}
}

func TestImport_Confirmation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	o := Options{Format: FormatLDIF}
	data := []byte("dn: uid=ivan,ou=people,dc=example,dc=org\nobjectClass: person\nuid: ivan\nsn: M\n")
	res, err := f.im.Check(ctx, data, o, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for name, try := range map[string]func() (Result, error){
		"none": func() (Result, error) { return f.im.Apply(ctx, data, o, "admin", "") },
		"damaged": func() (Result, error) {
			return f.im.Apply(ctx, data, o, "admin", res.Confirm[:20]+"AAAA"+res.Confirm[24:])
		},
		"options": func() (Result, error) {
			return f.im.Apply(ctx, data, Options{Format: FormatLDIF, Update: true}, "admin", res.Confirm)
		},
		"file": func() (Result, error) { return f.im.Apply(ctx, append(data, '\n'), o, "admin", res.Confirm) },
	} {
		out, err := try()
		if !errors.Is(err, ErrConfirm) || out.Applied || out.Confirm == "" || out.Report == nil {
			t.Errorf("%s: %v %+v", name, err, out)
		}
	}
	if len(f.users(t)) != 0 {
		t.Fatal("a refused confirmation kept users")
	}
	// The directory changed since the check.
	sp := func(s string) *string { return &s }
	people := ""
	ous, _ := f.d.OUs()
	for _, o := range ous {
		if o.Name == "people" {
			people = o.ID
		}
	}
	if _, err := f.d.CreateUser(directory.UserInput{UID: sp("ivan"), SN: sp("Other"), Parent: &people}, "alice"); err != nil {
		t.Fatal(err)
	}
	out, err := f.im.Apply(ctx, data, o, "admin", res.Confirm)
	if !errors.Is(err, ErrChanged) || out.Report.Users.Skip != 1 || out.Confirm == "" {
		t.Fatalf("changed: %v %+v", err, out.Report)
	}
	// The new confirmation holds 15 minutes.
	f.now = f.now.Add(ConfirmTTL + time.Second)
	if _, err := f.im.Apply(ctx, data, o, "admin", out.Confirm); !errors.Is(err, ErrConfirm) {
		t.Fatalf("expired: %v", err)
	}
}

func TestImport_IntoOneUnitAndHashes(t *testing.T) {
	f := newFixture(t)
	sp := func(s string) *string { return &s }
	target, err := f.d.CreateOU(directory.OUInput{Name: sp("moved"), Parent: sp("")}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	people := f.topID(t, "people")
	own, err := f.d.CreateUser(directory.UserInput{UID: sp("own"), SN: sp("O"), Parent: &people}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	f.v.own["k-"+own.ID] = true
	// Above the limits of [vault.hash] in force (fakeVault).
	const heavy = "{ARGON2}$argon2id$v=19$m=1048576,t=16,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	data := sampleLDIF + `
dn: uid=own,ou=x,dc=example,dc=org
objectClass: person
uid: own
sn: O
userPassword: {SSHA512}9QOuSDxe9+D0dhP3GFPQWt1WqPLlQlBwU4cBiWk0uEDH8459LOk0bJSJZg9anfuRApOaZ8mJrg5NgSXJLikPewECAwQFBgcI

dn: uid=costly,ou=x,dc=example,dc=org
objectClass: person
uid: costly
sn: C
userPassword: {CRYPT}$2b$15$2K1vQWgJ2RWKFB.WPwT/V.a0zyjXkI5FKAfJP/B9DhZR6PLOCT5OC

dn: uid=other,ou=x,dc=example,dc=org
objectClass: person
uid: other
sn: C
userPassword: {PBKDF2}xyz

dn: uid=heavy,ou=x,dc=example,dc=org
objectClass: person
uid: heavy
sn: H
userPassword: ` + heavy + `
`
	f.v.costly = heavy
	rep := f.apply(t, data, Options{Format: FormatLDIF, Unit: target.ID})
	if rep.Ignored != 3 || rep.Units.Create != 0 {
		t.Errorf("units: %+v ignored %d", rep.Units, rep.Ignored)
	}
	for uid, u := range f.users(t) {
		if uid != "own" && u.Parent != target.ID {
			t.Errorf("%s is in %s", uid, u.DN)
		}
	}
	if f.users(t)["own"].Parent != people {
		t.Error("an existing user moved into the unit")
	}
	if f.group(t, "team").Parent != target.ID {
		t.Error("the group is not in the unit")
	}
	p := rep.Passwords
	if p.Moved != 1 || p.Kept != 1 || p.Stored != 1 || len(p.Unsafe) != 4 {
		t.Errorf("passwords: %+v", p)
	}
	reasons := map[string]string{}
	for _, u := range p.Unsafe {
		reasons[u.Scheme+" "+u.Reason] = strings.Join(u.Accounts, ",")
	}
	if reasons["{MD5} weak"] != "olena" || reasons["{CRYPT} cost"] != "costly" || reasons["{PBKDF2} unknown"] != "other" ||
		reasons["{ARGON2} cost"] != "heavy" {
		t.Errorf("unsafe: %v", reasons)
	}
	if _, err := f.im.Check(context.Background(), []byte(data), Options{Format: FormatLDIF, Unit: "missing"}, "admin"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("a missing unit: %v", err)
	}
	// A failing vault is counted, not fatal.
	f.v.fail = true
	f.v.hashes = map[string]string{}
	rep = f.apply(t, data, Options{Format: FormatLDIF, Unit: target.ID, Update: true})
	if rep.Passwords.Failed != 1 {
		t.Errorf("failed: %+v", rep.Passwords)
	}
}

func (f *fixture) topID(t *testing.T, name string) string {
	t.Helper()
	ous, err := f.d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range ous {
		if o.Name == name && o.Parent == "" {
			return o.ID
		}
	}
	t.Fatalf("no unit %s", name)
	return ""
}

// TestImport_OwnPasswordKept: a user who already has an own password here
// keeps it, whatever the file has for the user: the user is counted as
// kept, not as unsafe or without a password.
func TestImport_OwnPasswordKept(t *testing.T) {
	f := newFixture(t)
	sp := func(s string) *string { return &s }
	people := f.topID(t, "people")
	for _, uid := range []string{"weak", "bare"} {
		u, err := f.d.CreateUser(directory.UserInput{UID: sp(uid), SN: sp("S"), Parent: &people}, "alice")
		if err != nil {
			t.Fatal(err)
		}
		f.v.own["k-"+u.ID] = true
	}
	data := `dn: uid=weak,ou=people,dc=example,dc=org
objectClass: person
uid: weak
sn: S
userPassword: {MD5}X03MO1qnZdYdgyfeuILPmQ==

dn: uid=bare,ou=people,dc=example,dc=org
objectClass: person
uid: bare
sn: S

dn: uid=fresh,ou=people,dc=example,dc=org
objectClass: person
uid: fresh
sn: F
userPassword: {MD5}X03MO1qnZdYdgyfeuILPmQ==

dn: uid=empty,ou=people,dc=example,dc=org
objectClass: person
uid: empty
sn: E
`
	rep := f.apply(t, data, Options{Format: FormatLDIF})
	p := rep.Passwords
	if p.Kept != 2 || p.Without != 1 || p.Moved != 0 || len(p.Unsafe) != 1 || strings.Join(p.Unsafe[0].Accounts, ",") != "fresh" {
		t.Errorf("passwords: %+v", p)
	}
}

// TestReport_Empty: a report changes nothing without created or updated
// entries and kept password hashes; unchanged and skipped entries change
// nothing.
func TestReport_Empty(t *testing.T) {
	cases := []struct {
		name  string
		r     Report
		empty bool
	}{
		{"none", Report{}, true},
		{"unchanged and skipped", Report{Users: Counts{Unchanged: 3, Skip: 1}, Groups: Counts{Unchanged: 1}}, true},
		{"unit created", Report{Units: Counts{Create: 1}}, false},
		{"user updated", Report{Users: Counts{Update: 1}}, false},
		{"group created", Report{Groups: Counts{Create: 1}}, false},
		{"hash kept", Report{Users: Counts{Unchanged: 1}, Passwords: Passwords{Moved: 1}}, false},
	}
	for _, c := range cases {
		if got := c.r.Empty(); got != c.empty || (c.r.Summary() == "nothing") != c.empty {
			t.Errorf("%s: %v, summary %q", c.name, got, c.r.Summary())
		}
	}
}
