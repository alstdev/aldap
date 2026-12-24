package directory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/store"
)

// recorder keeps the events of a test.
type recorder struct {
	mu  sync.Mutex
	evs []events.Event
}

func (r *recorder) Emit(e events.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, e)
}

func (r *recorder) take() []events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.evs
	r.evs = nil
	return out
}

// fixture is a directory over a real store in a temporary directory.
type fixture struct {
	d      *Directory
	st     *store.Store
	dir    string
	h1, h2 []byte
	ev     *recorder
	now    time.Time
	posix  Posix
	// values is privacy.change_values_days.
	values int
}

func half(t *testing.T) []byte {
	t.Helper()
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

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: filepath.Join(t.TempDir(), "store"), h1: half(t), h2: half(t), ev: &recorder{}, now: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
	if err := store.Init(f.dir, f.h1, f.h2); err != nil {
		t.Fatal(err)
	}
	f.open(t)
	return f
}

// open opens the store and loads the directory.
func (f *fixture) open(t *testing.T) {
	t.Helper()
	st, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(f.h1, f.h2); err != nil {
		t.Fatal(err)
	}
	f.st = st
	f.d = New(st, Options{Settings: Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true, Posix: f.posix, ValueDays: f.values}, Events: f.ev, Now: func() time.Time { return f.now }})
	if err := f.d.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

// reopen closes the store and opens it again (a restart).
func (f *fixture) reopen(t *testing.T) {
	t.Helper()
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	f.open(t)
}

func sp(s string) *string { return &s }

func ls(v ...string) *[]string { return &v }

// ouID returns the id of the unit with this DN.
func (f *fixture) ouID(t *testing.T, dn string) string {
	t.Helper()
	ous, err := f.d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range ous {
		if o.DN == dn {
			return o.ID
		}
	}
	t.Fatalf("no unit %s in %v", dn, ous)
	return ""
}

func (f *fixture) user(t *testing.T, uid, parent string, more ...func(*UserInput)) User {
	t.Helper()
	in := UserInput{UID: sp(uid), SN: sp("Melnyk"), GivenName: sp("Ivan"), Parent: sp(parent)}
	for _, m := range more {
		m(&in)
	}
	u, err := f.d.CreateUser(in, "alice")
	if err != nil {
		t.Fatalf("CreateUser %s: %v", uid, err)
	}
	return u
}

func (f *fixture) group(t *testing.T, cn, parent string, members ...string) Group {
	t.Helper()
	g, err := f.d.CreateGroup(GroupInput{CN: sp(cn), Parent: sp(parent), Members: &members}, "alice")
	if err != nil {
		t.Fatalf("CreateGroup %s: %v", cn, err)
	}
	return g
}

func isField(err error, field string, class error) bool {
	var fe *FieldError
	return errors.As(err, &fe) && fe.Field == field && errors.Is(err, class)
}

// TestLoad_SeedsOnce covers scenario 100: the first start creates
// ou=people, ou=groups and the group users; a restart creates nothing,
// even after the default tree was changed.
func TestLoad_SeedsOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ous, _ := f.d.OUs()
	gs, total, _ := f.d.Groups(Query{})
	if len(ous) != 2 || ous[0].DN != "ou=groups,dc=example,dc=org" || ous[1].DN != "ou=people,dc=example,dc=org" {
		t.Fatalf("units after the first start = %+v", ous)
	}
	if total != 1 || gs[0].DN != "cn=users,ou=groups,dc=example,dc=org" || len(gs[0].Members) != 0 {
		t.Fatalf("groups after the first start = %+v", gs)
	}
	evs := f.ev.take()
	if len(evs) != 3 {
		t.Fatalf("events of the first start = %d, want 3", len(evs))
	}
	schematest.CheckEvents(t, evs...)
	for _, e := range evs {
		if e.Event != events.DirChanged || e.Data["by"] != By || e.Data["action"] != ActionCreate {
			t.Errorf("event %+v", e)
		}
	}
	f.reopen(t)
	if ous2, _ := f.d.OUs(); len(ous2) != 2 {
		t.Fatalf("units after a restart = %d, want 2", len(ous2))
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Fatalf("a restart emitted %d events", len(evs))
	}
	if err := f.d.DeleteOU(f.ouID(t, "ou=people,dc=example,dc=org"), nil, "alice"); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if ous3, _ := f.d.OUs(); len(ous3) != 1 {
		t.Fatalf("a restart created the deleted unit again: %+v", ous3)
	}
}

// TestUser_Refusals covers scenario 101: a login outside the format, a
// login another user has in another unit or in another case, a mail
// address another user has; each refusal names its field.
func TestUser_Refusals(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	groups := f.ouID(t, "ou=groups,dc=example,dc=org")
	f.user(t, "olena", people, func(in *UserInput) { in.Mail = sp("olena@example.org") })
	tests := []struct {
		name  string
		in    UserInput
		field string
		class error
	}{
		{"no_uid", UserInput{SN: sp("K"), Parent: sp(people)}, "uid", ErrInvalid},
		{"upper_case", UserInput{UID: sp("Olena"), SN: sp("K"), Parent: sp(people)}, "uid", ErrInvalid},
		{"starts_with_digit", UserInput{UID: sp("1olena"), SN: sp("K"), Parent: sp(people)}, "uid", ErrInvalid},
		{"space", UserInput{UID: sp("ole na"), SN: sp("K"), Parent: sp(people)}, "uid", ErrInvalid},
		{"cyrillic", UserInput{UID: sp("олена"), SN: sp("K"), Parent: sp(people)}, "uid", ErrInvalid},
		{"too_long", UserInput{UID: sp(strings.Repeat("a", 33)), SN: sp("K"), Parent: sp(people)}, "uid", ErrInvalid},
		{"dn_chars", UserInput{UID: sp("a,b"), SN: sp("K"), Parent: sp(people)}, "uid", ErrInvalid},
		{"same_uid_other_unit", UserInput{UID: sp("olena"), SN: sp("K"), Parent: sp(groups)}, "uid", ErrExists},
		{"same_mail_other_case", UserInput{UID: sp("olena2"), SN: sp("K"), Mail: sp("OLENA@example.org"), Parent: sp(people)}, "mail", ErrExists},
		{"no_sn", UserInput{UID: sp("petro"), Parent: sp(people)}, "sn", ErrInvalid},
		{"no_parent", UserInput{UID: sp("petro"), SN: sp("K")}, "parent", ErrInvalid},
		{"parent_not_unit", UserInput{UID: sp("petro"), SN: sp("K"), Parent: sp("00000000-0000-4000-8000-000000000000")}, "parent", ErrInvalid},
		{"bad_mail", UserInput{UID: sp("petro"), SN: sp("K"), Mail: sp("Petro <petro@example.org>"), Parent: sp(people)}, "mail", ErrInvalid},
		{"bad_phone", UserInput{UID: sp("petro"), SN: sp("K"), TelephoneNumber: ls("call me"), Parent: sp(people)}, "telephoneNumber", ErrInvalid},
		{"same_phone_twice", UserInput{UID: sp("petro"), SN: sp("K"), Mobile: ls("+380 44 000 0000", "+380 44 000 0000"), Parent: sp(people)}, "mobile", ErrInvalid},
		{"many_phones", UserInput{UID: sp("petro"), SN: sp("K"), Mobile: ls("101", "102", "103", "104", "105", "106", "107", "108", "109", "110", "111"), Parent: sp(people)}, "mobile", ErrInvalid},
		{"bad_language", UserInput{UID: sp("petro"), SN: sp("K"), PreferredLanguage: sp("ukrainian language"), Parent: sp(people)}, "preferredLanguage", ErrInvalid},
		{"bad_expires", UserInput{UID: sp("petro"), SN: sp("K"), Expires: sp("tomorrow"), Parent: sp(people)}, "expires", ErrInvalid},
		{"control_char", UserInput{UID: sp("petro"), SN: sp("K\x00"), Parent: sp(people)}, "sn", ErrInvalid},
		{"long_title", UserInput{UID: sp("petro"), SN: sp("K"), Title: sp(strings.Repeat("t", maxText+1)), Parent: sp(people)}, "title", ErrInvalid},
	}
	for _, tt := range tests {
		_, err := f.d.CreateUser(tt.in, "alice")
		if !isField(err, tt.field, tt.class) {
			t.Errorf("%s: err = %v, want %v of field %s", tt.name, err, tt.class, tt.field)
			continue
		}
		if msg := err.Error(); !strings.HasPrefix(msg, tt.field+": ") || len(msg) < len(tt.field)+10 {
			t.Errorf("%s: message %q does not explain", tt.name, msg)
		}
	}
	if _, total, _ := f.d.Users(Query{}); total != 1 {
		t.Fatalf("refused users were created: %d users", total)
	}
	// An accepted user: trimmed values, cn of the names, every field.
	u := f.user(t, " petro ", people, func(in *UserInput) {
		in.GivenName, in.SN = sp(" Petro "), sp("Bondar")
		in.Mail = sp("petro@example.org")
		in.TelephoneNumber, in.Mobile = ls("+380 44 000 0001", " "), ls("(044) 000-00-02")
		in.Title, in.DepartmentNumber, in.O, in.EmployeeNumber = sp("Engineer"), sp("42"), sp("Example"), sp("E-7")
		in.Description, in.PreferredLanguage, in.DisplayName = sp("On call"), sp("uk-UA"), sp("P. Bondar")
		in.Expires = sp("2027-03-01T02:00:00+02:00")
		in.Disabled = func(b bool) *bool { return &b }(true)
	})
	if u.UID != "petro" || u.CN != "Petro Bondar" || u.GivenName != "Petro" || !slices.Equal(u.TelephoneNumber, []string{"+380 44 000 0001"}) ||
		!u.Disabled || u.Expires == nil || !u.Expires.Equal(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)) || u.DN != "uid=petro,ou=people,dc=example,dc=org" {
		t.Fatalf("created user = %+v", u)
	}
}

// TestUser_UniqueMailOff checks unique_mail = false.
func TestUser_UniqueMailOff(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: false, NestedMemberOf: true})
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	if f.d.SharedMails() != 0 || f.d.UniqueMail() {
		t.Fatal("unique_mail off")
	}
	f.user(t, "a1", people, func(in *UserInput) { in.Mail = sp("shared@example.org") })
	f.user(t, "a2", people, func(in *UserInput) { in.Mail = sp("Shared@example.org") })
	f.user(t, "a3", people, func(in *UserInput) { in.Mail = sp("own@example.org") })
	if n := f.d.SharedMails(); n != 1 {
		t.Fatalf("shared addresses = %d, want 1", n)
	}
	// Turned on again, a new user cannot take a shared address.
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true})
	if _, err := f.d.CreateUser(UserInput{UID: sp("a4"), SN: sp("S"), Mail: sp("SHARED@example.org"), Parent: sp(people)}, "x"); !isField(err, "mail", ErrExists) {
		t.Fatalf("shared address with unique_mail on: %v", err)
	}
}

// TestRenameMove_KeepsEntryUUID covers scenario 102: entryUUID stays
// through a rename and a move of the user and of its unit; the DN
// changes; dir_changed names the fields, never their values.
func TestRenameMove_KeepsEntryUUID(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	sales, err := f.d.CreateOU(OUInput{Name: sp("sales"), Parent: sp(people)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	u := f.user(t, "olena", people, func(in *UserInput) { in.Mail = sp("olena.kovalenko@example.org"); in.SN = sp("Kovalenko") })
	f.ev.take()
	u2, err := f.d.UpdateUser(u.ID, UserInput{UID: sp("okovalenko"), Parent: sp(sales.ID), Mail: sp("o.kovalenko@example.org"), Disabled: func(b bool) *bool { return &b }(true)}, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if u2.ID != u.ID || u2.DN != "uid=okovalenko,ou=sales,ou=people,dc=example,dc=org" || u2.Version != 2 {
		t.Fatalf("after rename and move: %+v", u2)
	}
	evs := f.ev.take()
	schematest.CheckEvents(t, evs...)
	actions := make([]string, 0, len(evs))
	for _, e := range evs {
		actions = append(actions, e.Data["action"].(string)+fmt.Sprint(e.Data["fields"]))
		raw, _ := json.Marshal(e)
		for _, v := range []string{"o.kovalenko@example.org", "olena.kovalenko", "Kovalenko", "Ivan"} {
			if bytes.Contains(raw, []byte(v)) {
				t.Errorf("event %s holds a value of a field: %s", raw, v)
			}
		}
		if e.Data["target"] != u2.DN || e.Data["by"] != "bob" || e.Data["kind"] != KindUser {
			t.Errorf("event %+v", e.Data)
		}
	}
	if fmt.Sprint(actions) != "[rename[uid] move[parent] disable[disabled] update[mail]]" {
		t.Fatalf("actions = %v", actions)
	}
	// Renaming the unit moves the user with it.
	if _, err := f.d.UpdateOU(sales.ID, OUInput{Name: sp("Sales team")}, "bob"); err != nil {
		t.Fatal(err)
	}
	u3, err := f.d.User(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u3.ID != u.ID || u3.DN != "uid=okovalenko,ou=Sales team,ou=people,dc=example,dc=org" {
		t.Fatalf("after renaming the unit: %+v", u3)
	}
	f.reopen(t)
	u4, err := f.d.User(u.ID)
	if err != nil || u4.DN != u3.DN || u4.Version != 2 {
		t.Fatalf("after a restart: %+v, %v", u4, err)
	}
	// History: newest first, who and which fields, no values.
	want := []string{"update[mail] bob", "disable[disabled] bob", "move[parent] bob", "rename[uid] bob", "create[uid parent givenName sn cn mail uidNumber] alice"}
	got := make([]string, 0, len(u4.History))
	for _, c := range u4.History {
		got = append(got, fmt.Sprintf("%s%v %s", c.Action, c.Fields, c.By))
		if !c.At.Equal(f.now) {
			t.Errorf("history time %v", c.At)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("history = %v\nwant %v", got, want)
	}
	// Enabling again.
	f.ev.take()
	if _, err := f.d.UpdateUser(u.ID, UserInput{Disabled: func(b bool) *bool { return &b }(false)}, "bob"); err != nil {
		t.Fatal(err)
	}
	if evs := f.ev.take(); len(evs) != 1 || evs[0].Data["action"] != ActionEnable {
		t.Fatalf("enable events = %+v", evs)
	}
}

// TestUser_NoChange: setting every field to its value writes nothing.
func TestUser_NoChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "olena", people)
	f.ev.take()
	u2, err := f.d.UpdateUser(u.ID, UserInput{UID: sp("olena"), SN: sp("Melnyk "), Parent: sp(people), Expires: sp("")}, "alice")
	if err != nil || u2.Version != 1 {
		t.Fatalf("no-op change = %+v, %v", u2, err)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Fatalf("no-op change emitted %v", evs)
	}
}

// TestUser_CNFollowsNames: cn made of the names follows them; one set by
// hand stays; an empty one is made of the names again.
func TestUser_CNFollowsNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "olena", people)
	u, _ = f.d.UpdateUser(u.ID, UserInput{GivenName: sp("Olena")}, "a")
	if u.CN != "Olena Melnyk" {
		t.Fatalf("cn = %q", u.CN)
	}
	u, _ = f.d.UpdateUser(u.ID, UserInput{CN: sp("Lena")}, "a")
	u, _ = f.d.UpdateUser(u.ID, UserInput{SN: sp("Bondar")}, "a")
	if u.CN != "Lena" {
		t.Fatalf("cn set by hand changed: %q", u.CN)
	}
	u, _ = f.d.UpdateUser(u.ID, UserInput{CN: sp("")}, "a")
	if u.CN != "Olena Bondar" {
		t.Fatalf("empty cn = %q", u.CN)
	}
	u2, err := f.d.UpdateUser(u.ID, UserInput{GivenName: sp(""), SN: sp("")}, "a")
	if !isField(err, "sn", ErrInvalid) {
		t.Fatalf("empty sn = %+v, %v", u2, err)
	}
}

// TestOU_Delete covers scenario 103.
func TestOU_Delete(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	sub, err := f.d.CreateOU(OUInput{Name: sp("staff"), Parent: sp(people)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	u := f.user(t, "olena", sub.ID)
	if err := f.d.DeleteOU(people, nil, "alice"); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("unit with a unit = %v", err)
	}
	if err := f.d.DeleteOU(sub.ID, nil, "alice"); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("unit with a user = %v", err)
	}
	if _, err := f.d.UpdateUser(u.ID, UserInput{Parent: sp("")}, "alice"); err != nil {
		t.Fatal(err)
	}
	v := int64(1)
	if err := f.d.DeleteOU(sub.ID, &v, "alice"); err != nil {
		t.Fatalf("empty unit: %v", err)
	}
	if _, err := f.d.OU(sub.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted unit = %v", err)
	}
	if err := f.d.DeleteOU(sub.ID, nil, "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
	f.ev.take()
	gs, _, _ := f.d.Groups(Query{})
	if err := f.d.DeleteOU(gs[0].ID, nil, "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a group deleted as a unit: %v", err)
	}
	// The history of a deleted unit stays for its term, with the deletion
	// (SPEC §42.4: the log is only added to).
	hist, err := f.d.History(sub.ID)
	if err != nil || len(hist) != 2 || hist[0].Action != ActionDelete || hist[0].By != "alice" || hist[1].Action != ActionCreate {
		t.Fatalf("history of a deleted unit: %+v, %v", hist, err)
	}
}

// TestOU_Rules covers names, siblings, moves into itself and versions.
func TestOU_Rules(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	a, _ := f.d.CreateOU(OUInput{Name: sp("a"), Parent: sp(people)}, "x")
	b, _ := f.d.CreateOU(OUInput{Name: sp("b"), Parent: sp(a.ID)}, "x")
	for name, tt := range map[string]struct {
		run   func() error
		field string
		class error
	}{
		"bad_name":   {func() error { _, err := f.d.CreateOU(OUInput{Name: sp("a,b"), Parent: sp("")}, "x"); return err }, "ou", ErrInvalid},
		"empty_name": {func() error { _, err := f.d.CreateOU(OUInput{Name: sp(" "), Parent: sp("")}, "x"); return err }, "ou", ErrInvalid},
		"two_spaces": {func() error { _, err := f.d.CreateOU(OUInput{Name: sp("a  b"), Parent: sp("")}, "x"); return err }, "ou", ErrInvalid},
		"long_name": {func() error {
			_, err := f.d.CreateOU(OUInput{Name: sp(strings.Repeat("я", 65)), Parent: sp("")}, "x")
			return err
		}, "ou", ErrInvalid},
		"no_parent":   {func() error { _, err := f.d.CreateOU(OUInput{Name: sp("c")}, "x"); return err }, "parent", ErrInvalid},
		"sibling":     {func() error { _, err := f.d.CreateOU(OUInput{Name: sp("A"), Parent: sp(people)}, "x"); return err }, "ou", ErrExists},
		"into_itself": {func() error { _, err := f.d.UpdateOU(a.ID, OUInput{Parent: sp(a.ID)}, "x"); return err }, "parent", ErrCycle},
		"below_self":  {func() error { _, err := f.d.UpdateOU(a.ID, OUInput{Parent: sp(b.ID)}, "x"); return err }, "parent", ErrCycle},
		"rename_sib": {func() error {
			_, err := f.d.UpdateOU(b.ID, OUInput{Parent: sp(people), Name: sp("a")}, "x")
			return err
		}, "ou", ErrExists},
		"bad_rename": {func() error { _, err := f.d.UpdateOU(b.ID, OUInput{Name: sp("#b")}, "x"); return err }, "ou", ErrInvalid},
		"bad_parent": {func() error { _, err := f.d.UpdateOU(b.ID, OUInput{Parent: sp("nope")}, "x"); return err }, "parent", ErrInvalid},
	} {
		if err := tt.run(); !isField(err, tt.field, tt.class) {
			t.Errorf("%s: %v, want %v of %s", name, err, tt.class, tt.field)
		}
	}
	old := int64(0)
	if _, err := f.d.UpdateOU(b.ID, OUInput{Name: sp("c"), Version: &old}, "x"); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale version = %v", err)
	}
	if err := f.d.DeleteOU(b.ID, &old, "x"); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale version of a delete = %v", err)
	}
	if _, err := f.d.UpdateOU("nope", OUInput{}, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown unit = %v", err)
	}
	// Unicode names and a case-only rename are fine; a no-op writes nothing.
	c, err := f.d.UpdateOU(b.ID, OUInput{Name: sp("Відділ кадрів (Київ)")}, "x")
	if err != nil || c.DN != "ou=Відділ кадрів (Київ),ou=a,ou=people,dc=example,dc=org" {
		t.Fatalf("unicode rename = %+v, %v", c, err)
	}
	a2, err := f.d.UpdateOU(a.ID, OUInput{Name: sp("A")}, "x")
	if err != nil || a2.Name != "A" {
		t.Fatalf("case rename = %+v, %v", a2, err)
	}
	same, err := f.d.UpdateOU(a.ID, OUInput{Name: sp("A"), Parent: sp(people)}, "x")
	if err != nil || same.Version != a2.Version {
		t.Fatalf("no-op = %+v, %v", same, err)
	}
	moved, err := f.d.UpdateOU(b.ID, OUInput{Parent: sp("")}, "x")
	if err != nil || moved.DN != "ou=Відділ кадрів (Київ),dc=example,dc=org" || moved.Parent != "" {
		t.Fatalf("move to the root = %+v, %v", moved, err)
	}
	if got, err := f.d.OU(a.ID); err != nil || got.Entries != 0 || len(got.History) != 2 {
		t.Fatalf("unit a = %+v, %v", got, err)
	}
}

// TestGroups covers scenario 104 (nesting, cycles, the empty group) and
// the rules of group names and members.
func TestGroups(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	groupsOU := f.ouID(t, "ou=groups,dc=example,dc=org")
	u1, u2 := f.user(t, "u1", people), f.user(t, "u2", people)
	empty := f.group(t, "empty", groupsOU)
	if len(empty.Members) != 0 {
		t.Fatal("empty group has members")
	}
	inner := f.group(t, "inner", groupsOU, u1.ID)
	outer := f.group(t, "Outer team", groupsOU, inner.ID, u2.ID, u2.ID, " ")
	if len(outer.Members) != 2 {
		t.Fatalf("outer members = %+v", outer.Members)
	}
	got, _ := f.d.User(u1.ID)
	if len(got.Groups) != 1 || got.Groups[0].ID != inner.ID {
		t.Fatalf("groups of u1 = %+v", got.Groups)
	}
	ig, _ := f.d.Group(inner.ID)
	if len(ig.Groups) != 1 || ig.Groups[0].ID != outer.ID || ig.Groups[0].Kind != KindGroup {
		t.Fatalf("groups of inner = %+v", ig.Groups)
	}
	for name, tt := range map[string]struct {
		in    GroupInput
		id    string
		field string
		class error
	}{
		"self":        {GroupInput{AddMembers: []string{inner.ID}}, inner.ID, "member", ErrCycle},
		"cycle":       {GroupInput{AddMembers: []string{outer.ID}}, inner.ID, "member", ErrCycle},
		"unit_member": {GroupInput{AddMembers: []string{people}}, inner.ID, "member", ErrInvalid},
		"unknown":     {GroupInput{Members: ls("nope")}, inner.ID, "member", ErrInvalid},
		"same_name":   {GroupInput{CN: sp("OUTER TEAM")}, inner.ID, "cn", ErrExists},
		"bad_name":    {GroupInput{CN: sp("a=b")}, inner.ID, "cn", ErrInvalid},
		"bad_parent":  {GroupInput{Parent: sp(u1.ID)}, inner.ID, "parent", ErrInvalid},
		"long_desc":   {GroupInput{Description: sp(strings.Repeat("d", maxDescription+1))}, inner.ID, "description", ErrInvalid},
	} {
		if _, err := f.d.UpdateGroup(tt.id, tt.in, "x"); !isField(err, tt.field, tt.class) {
			t.Errorf("%s: %v, want %v of %s", name, err, tt.class, tt.field)
		}
	}
	for name, in := range map[string]GroupInput{
		"create_same_name": {CN: sp("Inner"), Parent: sp(groupsOU)},
		"create_no_parent": {CN: sp("other")},
		"create_bad_desc":  {CN: sp("other"), Parent: sp(groupsOU), Description: sp("a\nb")},
		"create_unknown":   {CN: sp("other"), Parent: sp(groupsOU), AddMembers: []string{"nope"}},
	} {
		if _, err := f.d.CreateGroup(in, "x"); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrExists) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.ev.take()
	g, err := f.d.UpdateGroup(outer.ID, GroupInput{RemoveMembers: []string{inner.ID}, AddMembers: []string{u1.ID}, Description: sp("Everyone"), CN: sp("outer"), Parent: sp("")}, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if g.DN != "cn=outer,dc=example,dc=org" || len(g.Members) != 2 || g.Description != "Everyone" {
		t.Fatalf("changed group = %+v", g)
	}
	evs := f.ev.take()
	schematest.CheckEvents(t, evs...)
	actions := make([]string, 0, len(evs))
	for _, e := range evs {
		actions = append(actions, fmt.Sprint(e.Data["action"], e.Data["fields"]))
	}
	if fmt.Sprint(actions) != "[rename[cn] move[parent] update[description member]]" {
		t.Fatalf("actions = %v", actions)
	}
	// Now inner may hold outer: outer no longer holds inner.
	if _, err := f.d.UpdateGroup(inner.ID, GroupInput{AddMembers: []string{outer.ID}}, "bob"); err != nil {
		t.Fatalf("nesting after the cycle was gone: %v", err)
	}
	if _, err := f.d.UpdateGroup(outer.ID, GroupInput{Members: ls()}, "bob"); err != nil {
		t.Fatal(err)
	}
	if g, _ := f.d.Group(outer.ID); len(g.Members) != 0 || len(g.History) != 5 {
		t.Fatalf("emptied group = %+v", g)
	}
	if _, err := f.d.UpdateGroup(outer.ID, GroupInput{}, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Group(u1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a user read as a group: %v", err)
	}
	old := int64(1)
	if _, err := f.d.UpdateGroup(outer.ID, GroupInput{Description: sp("x"), Version: &old}, "bob"); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale version = %v", err)
	}
	f.reopen(t)
	if g, _ := f.d.Group(inner.ID); len(g.Members) != 2 {
		t.Fatalf("members after a restart = %+v", g.Members)
	}
}

// TestQuery covers the lists: text, exact name, unit and pages.
func TestQuery(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	groupsOU := f.ouID(t, "ou=groups,dc=example,dc=org")
	for i := range 5 {
		f.user(t, fmt.Sprintf("user%d", i), people, func(in *UserInput) { in.Mail = sp(fmt.Sprintf("u%d@example.org", i)) })
	}
	f.user(t, "root", "", func(in *UserInput) { in.DisplayName = sp("Main Admin") })
	f.group(t, "Admins", groupsOU)
	for _, tt := range []struct {
		q     Query
		total int
		first string
	}{
		{Query{}, 6, "root"},
		{Query{Text: "USER"}, 5, "user0"},
		{Query{Text: "u3@"}, 1, "user3"},
		{Query{Text: "main adm"}, 1, "root"},
		{Query{Name: "User2"}, 1, "user2"},
		{Query{Parent: sp("")}, 1, "root"},
		{Query{Parent: sp(people), Limit: 2, Offset: 2}, 5, "user2"},
		{Query{Offset: 100}, 6, ""},
	} {
		us, total, err := f.d.Users(tt.q)
		if err != nil || total != tt.total {
			t.Errorf("%+v: total %d, %v", tt.q, total, err)
			continue
		}
		if tt.first == "" {
			if len(us) != 0 {
				t.Errorf("%+v: page past the end has %d", tt.q, len(us))
			}
			continue
		}
		if us[0].UID != tt.first {
			t.Errorf("%+v: first %s, want %s", tt.q, us[0].UID, tt.first)
		}
	}
	if us, _, _ := f.d.Users(Query{Limit: MaxLimit + 5}); len(us) != 6 {
		t.Errorf("big limit = %d", len(us))
	}
	gs, total, err := f.d.Groups(Query{Text: "adm"})
	if err != nil || total != 1 || gs[0].CN != "Admins" {
		t.Fatalf("groups = %+v, %d, %v", gs, total, err)
	}
	if _, total, _ := f.d.Groups(Query{Parent: sp(groupsOU), Name: "users"}); total != 1 {
		t.Fatalf("group by name = %d", total)
	}
}

// TestRaw_NoValuesInFile covers the owner decision of 2026-12-12: after a
// user with a known name, mail, login and group is created, the raw bytes
// of directory.db hold none of these values.
func TestRaw_NoValuesInFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	unit, err := f.d.CreateOU(OUInput{Name: sp("Northern branch"), Parent: sp(people)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.CreateField(FieldInput{Name: sp("badgeRoom"), Kind: sp(KindUser), Type: sp(TypeString),
		Labels: &Labels{EN: "Badge room", UK: "Кімната перепустки"}}, "alice"); err != nil {
		t.Fatal(err)
	}
	u := f.user(t, "marta.hnatiuk", unit.ID, func(in *UserInput) {
		in.GivenName, in.SN = sp("Marta"), sp("Hnatiuk")
		in.Mail = sp("marta.hnatiuk@example.org")
		in.TelephoneNumber = ls("+1 202 555 0199")
		in.Title = sp("Field engineer")
		in.HomeDirectory = sp("/srv/marta-home")
		in.Fields = map[string][]string{"badgeRoom": {"Orchard wing 17"}}
	})
	f.group(t, "Field engineers", unit.ID, u.ID)
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(f.dir, store.DirectoryFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"Marta", "Hnatiuk", "hnatiuk", "marta.hnatiuk@example.org", "555 0199",
		"Field engineer", "Field engineers", "Northern", "people", "alice",
		"Orchard wing", "badgeRoom", "Badge room", "marta-home"} {
		if bytes.Contains(raw, []byte(v)) || bytes.Contains(bytes.ToLower(raw), []byte(strings.ToLower(v))) {
			t.Errorf("directory.db holds %q in clear", v)
		}
	}
}

// TestLoad_Refusals: a locked store, a directory before Load and a
// damaged record.
func TestLoad_Refusals(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	d := New(f.st, Options{})
	if _, err := d.CreateUser(UserInput{}, "x"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("before Load = %v", err)
	}
	for name, run := range map[string]func() error{
		"ous":    func() error { _, err := d.OUs(); return err },
		"ou":     func() error { _, err := d.OU("x"); return err },
		"users":  func() error { _, _, err := d.Users(Query{}); return err },
		"groups": func() error { _, _, err := d.Groups(Query{}); return err },
		"user":   func() error { _, err := d.User("x"); return err },
		"group":  func() error { _, err := d.Group("x"); return err },
		"cou":    func() error { _, err := d.CreateOU(OUInput{}, "x"); return err },
		"cgroup": func() error { _, err := d.CreateGroup(GroupInput{}, "x"); return err },
		"del":    func() error { return d.DeleteOU("x", nil, "x") },
	} {
		if err := run(); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s before Load = %v", name, err)
		}
	}
	if d.Loaded() || !f.d.Loaded() {
		t.Fatal("Loaded")
	}
	// A damaged reference refuses the whole directory.
	err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		b, _ := json.Marshal(entry{ID: "bad", Kind: KindUser, Name: "x", Parent: "missing", User: &userData{SN: "x", CN: "x"}})
		return tx.Put(store.BucketDirEntries, "bad", b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := New(f.st, Options{}).Load(); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("damaged directory = %v", err)
	}
	// A locked store.
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := New(st, Options{}).Load(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("locked store = %v", err)
	}
}

// TestIntegrity covers the checks of a loaded directory.
func TestIntegrity(t *testing.T) {
	t.Parallel()
	ou := &entry{ID: "o", Kind: KindOU, Name: "o"}
	user := &entry{ID: "u", Kind: KindUser, Name: "u", User: &userData{}}
	for name, es := range map[string][]*entry{
		"user_no_data":  {{ID: "u", Kind: KindUser}},
		"group_no_data": {{ID: "g", Kind: KindGroup}},
		"unknown_kind":  {{ID: "x", Kind: "x"}},
		"member_ou":     {ou, {ID: "g", Kind: KindGroup, Group: &groupData{Members: []string{"o"}}}},
		"member_self":   {{ID: "g", Kind: KindGroup, Group: &groupData{Members: []string{"g"}}}},
		"parent_user":   {user, {ID: "o2", Kind: KindOU, Parent: "u"}},
		"parent_loop":   {{ID: "a", Kind: KindOU, Parent: "b"}, {ID: "b", Kind: KindOU, Parent: "a"}},
	} {
		m := map[string]*entry{}
		for _, e := range es {
			m[e.ID] = e
		}
		if err := checkIntegrity(m); !errors.Is(err, store.ErrCorrupted) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestConcurrentCreate covers two administrators at once: one login is
// created once.
func TestConcurrentCreate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, taken := 0, 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.d.CreateUser(UserInput{UID: sp("same"), SN: sp("S"), Parent: sp(people)}, "x")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrExists):
				taken++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || taken != 7 {
		t.Fatalf("created %d, refused %d", ok, taken)
	}
}

// TestNewID checks the form of entryUUID and a source that fails.
func TestNewID(t *testing.T) {
	t.Parallel()
	d := New(nil, Options{})
	d.entries = map[string]*entry{}
	id, err := d.newID()
	if err != nil || len(id) != 36 || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) {
		t.Fatalf("id = %q, %v", id, err)
	}
	d.o.Rand = bytes.NewReader(nil)
	if _, err := d.newID(); err == nil {
		t.Fatal("no error from an empty source")
	}
}

// TestCompareDN orders units from the root down.
func TestCompareDN(t *testing.T) {
	t.Parallel()
	dns := []string{"ou=b,ou=a,dc=x", "ou=a,dc=x", "ou=c,dc=x", "ou=A2,ou=a,dc=x"}
	slices.SortFunc(dns, compareDN)
	if fmt.Sprint(dns) != "[ou=a,dc=x ou=A2,ou=a,dc=x ou=b,ou=a,dc=x ou=c,dc=x]" {
		t.Fatalf("order = %v", dns)
	}
}
