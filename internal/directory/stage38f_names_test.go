package directory

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"aldap/internal/ldapfilter"
	"aldap/internal/store"
)

// likeAdmins are names LDAP reads as "admins".
var likeAdmins = []string{"\uff41dmins", "a\uff44mins", "admi\uff4es", "admin\uff53", "admin\u017f", "\uff21DMIN\uff33"}

// stored writes an entry past the checks of the directory, as one written
// before them, and reads the directory again.
func (f *fixture) stored(t *testing.T, id string, change func(e *entry)) {
	t.Helper()
	err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		raw, err := tx.Get(store.BucketDirEntries, id)
		if err != nil {
			return err
		}
		var e entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		change(&e)
		if raw, err = json.Marshal(e); err != nil {
			return err
		}
		return tx.Put(store.BucketDirEntries, id, raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
}

// TestStage38f_NamesAsLDAPReadsThem walks every letter and digit: two names
// the directory takes are one name to it exactly when their DNs are equal,
// and a name it takes differs from the form LDAP compares in its case only.
func TestStage38f_NamesAsLDAPReadsThem(t *testing.T) {
	byDN := map[string]string{}
	taken := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			continue
		}
		name := "a" + string(r)
		dn, err := ldapfilter.ParseDN("cn=" + name + ",ou=groups,dc=example,dc=org")
		if err != nil {
			t.Fatalf("%+q: %v", name, err)
		}
		canon := dn.Canonical()
		if other, ok := byDN[canon]; ok && fold(other) != fold(name) {
			t.Errorf("%+q and %+q have one DN and are two names", other, name)
		}
		byDN[canon] = name
		if checkRDNName("cn", name) != nil {
			if fold(name) == strings.ToLower(name) {
				t.Errorf("%+q is refused", name)
			}
			continue
		}
		taken++
		if want := "cn=" + strings.ToLower(name) + ","; !strings.HasPrefix(canon, want) {
			t.Errorf("%+q is taken, LDAP reads %q", name, canon)
		}
	}
	if taken < 100000 {
		t.Errorf("only %d letters are taken", taken)
	}
	for _, a := range byDN {
		for _, b := range []string{strings.ToUpper(a), "b" + a} {
			da, err1 := ldapfilter.ParseDN("cn=" + a + ",dc=example")
			db, err2 := ldapfilter.ParseDN("cn=" + b + ",dc=example")
			if err1 != nil || err2 != nil || da.Equal(db) != (fold(a) == fold(b)) {
				t.Fatalf("%+q and %+q: DNs equal %v, names equal %v (%v %v)", a, b, da.Equal(db), fold(a) == fold(b), err1, err2)
			}
		}
	}
}

// TestStage38f_LookAlikeRefused: no new name of a group or a unit and no
// new address holds a letter LDAP reads as another one.
func TestStage38f_LookAlikeRefused(t *testing.T) {
	f := newFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	staff := f.group(t, "staff", groups)
	f.group(t, "Адміністратори 2", groups) // letters of any script stay fine
	ann := f.user(t, "ann", people)
	for _, name := range likeAdmins {
		_, err := f.d.CreateGroup(GroupInput{CN: sp(name), Parent: sp(groups)}, "alice")
		if !isField(err, "cn", ErrInvalid) {
			t.Errorf("a group %+q: %v", name, err)
		}
		// The one letter to correct is named, not the whole name.
		odd := slices.IndexFunc([]rune(name), func(r rune) bool { return r > unicode.MaxASCII })
		if want := fmt.Sprintf("the letter %q", []rune(name)[odd]); !strings.Contains(err.Error(), want) {
			t.Errorf("a group %+q: %v does not name %s", name, err, want)
		}
		if _, err := f.d.UpdateGroup(staff.ID, GroupInput{CN: sp(name)}, "alice"); !isField(err, "cn", ErrInvalid) {
			t.Errorf("a group renamed to %+q: %v", name, err)
		}
		if _, err := f.d.CreateOU(OUInput{Name: sp(name), Parent: sp("")}, "alice"); !isField(err, "ou", ErrInvalid) {
			t.Errorf("a unit %+q: %v", name, err)
		}
		if _, err := f.d.UpdateOU(people, OUInput{Name: sp(name)}, "alice"); !isField(err, "ou", ErrInvalid) {
			t.Errorf("a unit renamed to %+q: %v", name, err)
		}
		mail := name + "@example.org"
		if _, err := f.d.CreateUser(UserInput{UID: sp("eve"), SN: sp("Example"), Mail: sp(mail), Parent: sp(people)}, "alice"); !isField(err, "mail", ErrInvalid) {
			t.Errorf("the address %+q: %v", mail, err)
		}
		if _, err := f.d.UpdateUser(ann.ID, UserInput{Mail: sp(mail)}, "alice"); !isField(err, "mail", ErrInvalid) {
			t.Errorf("a new address %+q: %v", mail, err)
		}
	}
	if n := f.d.Notes(); n.Unlike != nil || n.NoGroup != nil {
		t.Errorf("notes: %+v", n)
	}
}

// TestStage38f_NamesFromBefore: a directory with names of the kind no new
// one may have opens, names them, and its entries still change: only a new
// name is checked.
func TestStage38f_NamesFromBefore(t *testing.T) {
	f := newFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	ann, bob := f.user(t, "ann", people), f.user(t, "bob", people, func(in *UserInput) { in.Mail = sp("bob@example.org") })
	unit, err := f.d.CreateOU(OUInput{Name: sp("sales"), Parent: sp(people)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	staff := f.group(t, "staff", groups)
	twin := f.group(t, "twin", groups)
	f.stored(t, ann.ID, func(e *entry) { e.User.Mail = "\uff42ob@example.org" })
	f.stored(t, twin.ID, func(e *entry) { e.Name = "\uff53taff" })
	f.stored(t, unit.ID, func(e *entry) { e.Name = "\uff53ales" })
	want := []string{"cn=\uff53taff,ou=groups,dc=example,dc=org", "ou=\uff53ales,ou=people,dc=example,dc=org", "\uff42ob@example.org"}
	if got := f.d.Notes().Unlike; !slices.Equal(got, want) {
		t.Errorf("named: %+q, want %+q", got, want)
	}
	checkIndexes(t, f.d)
	yes, text := true, "changed"
	if _, err := f.d.UpdateUser(ann.ID, UserInput{Disabled: &yes}, "alice"); err != nil {
		t.Errorf("a user with an address from before: %v", err)
	}
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Disabled: &yes, Mail: sp("bob@example.org")}, "alice"); err != nil {
		t.Errorf("the user whose address it looks like: %v", err)
	}
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Mail: sp("BOB@example.org")}, "alice"); !isField(err, "mail", ErrExists) {
		t.Errorf("an address that is new again: %v", err)
	}
	for _, g := range []struct{ id, cn string }{{staff.ID, "staff"}, {twin.ID, "\uff53taff"}} {
		if _, err := f.d.UpdateGroup(g.id, GroupInput{CN: sp(g.cn), Description: &text, AddMembers: []string{ann.ID}}, "alice"); err != nil {
			t.Errorf("the group %+q: %v", g.cn, err)
		}
		if _, err := f.d.CreateGroup(GroupInput{CN: sp("Staff"), Parent: sp(groups)}, "alice"); !isField(err, "cn", ErrExists) {
			t.Errorf("one more group: %v", err)
		}
	}
	if _, err := f.d.UpdateOU(unit.ID, OUInput{Name: sp("\uff53ales"), Parent: sp("")}, "alice"); err != nil {
		t.Errorf("the unit moved: %v", err)
	}
	if _, err := f.d.CreateOU(OUInput{Name: sp("sales"), Parent: sp("")}, "alice"); !isField(err, "ou", ErrExists) {
		t.Errorf("a unit LDAP reads as the same one: %v", err)
	}
	// The one written in ordinary letters stands for the name.
	err = f.d.Batch("alice", func(tx *Tx) error {
		if g, ok := tx.GroupByCN("STAFF"); !ok || g.ID != staff.ID {
			t.Errorf("the group of the name: %+v %v", g, ok)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Without it the other one keeps the name taken.
	if _, err := f.d.UpdateGroup(staff.ID, GroupInput{CN: sp("workers")}, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.CreateGroup(GroupInput{CN: sp("staff"), Parent: sp(groups)}, "alice"); !isField(err, "cn", ErrExists) {
		t.Errorf("the name of the other one: %v", err)
	}
	if _, err := f.d.UpdateGroup(twin.ID, GroupInput{CN: sp("staff")}, "alice"); err != nil {
		t.Errorf("renamed with ordinary letters: %v", err)
	}
	if got := f.d.Notes().Unlike; len(got) != 2 {
		t.Errorf("named after the rename: %+q", got)
	}
	checkIndexes(t, f.d)
}

// TestStage38f_RoleOfTheGuardedGroup: who has a role comes from the group
// whose changes are guarded, however the configuration writes its DN; of two
// groups with one DN the one written in ordinary letters gives the role and
// both are guarded.
func TestStage38f_RoleOfTheGuardedGroup(t *testing.T) {
	const at = ",ou=groups,dc=example,dc=org"
	for name, tt := range map[string]struct{ here, before, config string }{
		"as it is":          {"admins", "", "cn=admins" + at},
		"capital letters":   {"admins", "", "CN=ADMINS" + strings.ToUpper(at)},
		"two spaces":        {"IT admins", "", "cn=IT  admins" + at},
		"full-width letter": {"admins", "", "cn=\uff41dmins" + at},
		"final sigma":       {"alpha", "\u03bf\u03bc\u03ac\u03b4\u03b5\u03c2", "cn=\u039f\u039c\u0386\u0394\u0395\u03a3" + at},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
			ann, eve := f.user(t, "ann", people), f.user(t, "eve", people)
			mia := f.user(t, "mia", people)
			inner := f.group(t, "inner", groups, ann.ID)
			g := f.group(t, tt.here, groups, inner.ID)
			twin := f.group(t, "twin", groups, eve.ID)
			if tt.before != "" {
				f.stored(t, g.ID, func(e *entry) { e.Name = tt.before })
			}
			f.d.o.RoleGroups = []string{tt.config}
			has := func(when string, want ...string) {
				t.Helper()
				if got := f.d.Members(tt.config, f.now); !slices.Equal(got, want) {
					t.Errorf("%s the role is of %v, want %v", when, got, want)
				}
			}
			guarded := func(when string, id string) {
				t.Helper()
				if _, err := f.d.Guarded(Caller{Role: "operator"}).UpdateGroup(id, GroupInput{AddMembers: []string{mia.ID}}, "oleg"); !errors.Is(err, ErrRole) {
					t.Errorf("%s an operator changes the group: %v", when, err)
				}
			}
			has("alone", ann.ID)
			guarded("alone", g.ID)
			guarded("nested", inner.ID)
			if n := f.d.Notes().NoGroup; n != nil {
				t.Errorf("no such group: %v", n)
			}
			// One more group with this DN, from before the names were compared
			// this way.
			f.stored(t, twin.ID, func(e *entry) { e.Name = strings.Replace(tt.here, "a", "\uff41", 1) })
			f.d.o.RoleGroups = []string{tt.config}
			if tt.before == "" {
				has("with a look-alike", ann.ID)
				guarded("the look-alike", twin.ID)
				guarded("with a look-alike", g.ID)
			}
			// Marked for deletion, it gives no role, and the look-alike does
			// not take its place.
			if _, err := f.d.DeleteGroup(g.ID, nil, "alice"); err != nil {
				t.Fatal(err)
			}
			has("marked for deletion")
			if n := f.d.Notes().NoGroup; !slices.Equal(n, []string{tt.config}) {
				t.Errorf("the group that is gone is not named: %v", n)
			}
			if _, err := f.d.Guarded(Caller{Role: "operator"}).RestoreGroup(g.ID, "oleg"); !errors.Is(err, ErrRole) {
				t.Errorf("an operator gives the role back: %v", err)
			}
		})
	}
}

// TestStage38f_MembersWithAccess: a role is of users that can sign in, and
// not through a group marked for deletion.
func TestStage38f_MembersWithAccess(t *testing.T) {
	f := newFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	yes, end := true, f.now.Add(time.Hour).Format(time.RFC3339)
	ann := f.user(t, "ann", people)
	off := f.user(t, "off", people, func(in *UserInput) { in.Disabled = &yes })
	ends := f.user(t, "ends", people, func(in *UserInput) { in.Expires = &end })
	gone := f.user(t, "gone", people)
	left := f.user(t, "left", people)
	nested := f.group(t, "nested", groups, left.ID)
	f.group(t, "admins", groups, ann.ID, off.ID, ends.ID, gone.ID, nested.ID)
	if _, err := f.d.DeleteUser(gone.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	const dn = "cn=admins,ou=groups,dc=example,dc=org"
	sorted := func(ids ...string) []string { slices.Sort(ids); return ids }
	if got := f.d.Members(dn, f.now); !slices.Equal(got, sorted(ann.ID, ends.ID, left.ID)) {
		t.Errorf("now: %v", got)
	}
	if got := f.d.Members(dn, f.now.Add(2*time.Hour)); !slices.Equal(got, sorted(ann.ID, left.ID)) {
		t.Errorf("after an end date: %v", got)
	}
	if _, err := f.d.DeleteGroup(nested.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if got := f.d.Members(dn, f.now); !slices.Equal(got, sorted(ann.ID, ends.ID)) {
		t.Errorf("without the nested group: %v", got)
	}
	for _, other := range []string{"cn=admins,ou=people,dc=example,dc=org", "cn=nobody,ou=groups,dc=example,dc=org", "not a dn", ""} {
		if got := f.d.Members(other, f.now); got != nil {
			t.Errorf("%q: %v", other, got)
		}
	}
}

// TestStage38f_TwoUnlike: of two groups with one DN, both written in letters
// LDAP reads as others, none gives the role and both are guarded; the one
// with the lower entryUUID stands for the name.
func TestStage38f_TwoUnlike(t *testing.T) {
	f := newFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	ann, eve := f.user(t, "ann", people), f.user(t, "eve", people)
	ids := []string{f.group(t, "one", groups, ann.ID).ID, f.group(t, "two", groups, eve.ID).ID}
	for i, id := range ids {
		f.stored(t, id, func(e *entry) { e.Name = likeAdmins[i] })
	}
	const dn = "cn=admins,ou=groups,dc=example,dc=org"
	f.d.o.RoleGroups = []string{dn}
	if got := f.d.Members(dn, f.now); got != nil {
		t.Errorf("the role is of %v", got)
	}
	if n := f.d.Notes().NoGroup; !slices.Equal(n, []string{dn}) {
		t.Errorf("no group gives the role, named: %v", n)
	}
	for _, id := range ids {
		if _, err := f.d.Guarded(Caller{Role: "operator"}).UpdateGroup(id, GroupInput{Members: &[]string{}}, "oleg"); !errors.Is(err, ErrRole) {
			t.Errorf("an operator changes the group: %v", err)
		}
	}
	for range 5 { // the order in memory differs from start to start
		f.reopen(t)
		if err := f.d.Batch("alice", func(tx *Tx) error {
			if g, ok := tx.GroupByCN("admins"); !ok || g.ID != slices.Min(ids) {
				t.Errorf("the group of the name: %+v %v", g, ok)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestStage38f_UnitNameAgain: the name of a unit is free again once the unit
// has another one or is gone, also inside one batch.
func TestStage38f_UnitNameAgain(t *testing.T) {
	f := newFixture(t)
	if err := f.d.Batch("alice", func(tx *Tx) error {
		for i := range 3 {
			u, _, err := tx.CreateOU(OUInput{Name: sp("sales"), Parent: sp("")}, "")
			if err != nil {
				return fmt.Errorf("%d: %w", i, err)
			}
			if _, _, err := tx.UpdateOU(u.ID, OUInput{Name: sp(fmt.Sprintf("sales %d", i))}, ""); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	checkIndexes(t, f.d)
}

// TestStage38f_ValuesStayApart: values of a custom field differ by any letter
// but its case: only names and addresses are read the way LDAP does.
func TestStage38f_ValuesStayApart(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.field(t, "room", KindUser, TypeString, func(in *FieldInput) { in.Multi, in.Unique = bp(true), bp(true) })
	f.user(t, "ann", people, func(in *UserInput) { in.Fields = map[string][]string{"room": {"a1", "\uff411"}} })
	if _, err := f.d.CreateUser(UserInput{UID: sp("bob"), SN: sp("Example"), Parent: sp(people), Fields: map[string][]string{"room": {"A1"}}}, "alice"); err == nil {
		t.Error("a taken value in another case")
	}
	f.user(t, "cid", people, func(in *UserInput) { in.Fields = map[string][]string{"room": {"a\uff11"}} })
}

// TestStage38f_NotesNeedTheDirectory: a directory not read yet has no notes:
// its groups are not known to be gone.
func TestStage38f_NotesNeedTheDirectory(t *testing.T) {
	f := newFixture(t)
	f.d.o.RoleGroups = []string{"cn=admins,ou=groups,dc=example,dc=org"}
	if n := f.d.Notes(); len(n.NoGroup) != 1 {
		t.Fatalf("loaded: %+v", n)
	}
	f.d.loaded = false
	if n := f.d.Notes(); n.NoGroup != nil || n.Unlike != nil {
		t.Errorf("not loaded: %+v", n)
	}
}
