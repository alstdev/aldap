package directory

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// TestErase_NoAccess: the users that cannot sign in, with the start of
// the count: the mark, the last disable, the end, the earlier of them.
func TestErase_NoAccess(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	t0 := f.now
	f.user(t, "ann", people)
	bob := f.user(t, "bob", people)
	cat := f.user(t, "cat", people, func(in *UserInput) { in.Disabled = bp(true) })
	dan := f.user(t, "dan", people, func(in *UserInput) { in.Expires = sp("2026-12-20T00:00:00Z") })
	eve := f.user(t, "eve", people, func(in *UserInput) { in.Disabled = bp(true) })
	fay := f.user(t, "fay", people, func(in *UserInput) { in.Expires = sp("2026-12-13T00:00:00Z") })
	f.now = t0.Add(time.Hour)
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Disabled: bp(true)}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.now = t0.Add(2 * time.Hour)
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Disabled: bp(false)}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.now = t0.Add(3 * time.Hour)
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Disabled: bp(true)}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.now = t0.Add(4 * time.Hour)
	if _, err := f.d.DeleteUser(eve.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.UpdateUser(fay.ID, UserInput{Disabled: bp(true)}, "alice"); err != nil {
		t.Fatal(err)
	}
	got, err := f.d.NoAccess(time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]NoAccess{
		bob.ID: {ID: bob.ID, Login: "bob", Name: "Ivan Melnyk", Since: t0.Add(3 * time.Hour)},
		cat.ID: {ID: cat.ID, Login: "cat", Name: "Ivan Melnyk", Since: t0},
		dan.ID: {ID: dan.ID, Login: "dan", Name: "Ivan Melnyk", Since: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)},
		eve.ID: {ID: eve.ID, Login: "eve", Name: "Ivan Melnyk", Marked: true, Since: t0.Add(4 * time.Hour)},
		fay.ID: {ID: fay.ID, Login: "fay", Name: "Ivan Melnyk", Since: t0.Add(4 * time.Hour)},
	}
	if len(got) != len(want) {
		t.Fatalf("NoAccess = %+v", got)
	}
	for _, n := range got {
		w := want[n.ID]
		if n.Login != w.Login || n.Name != w.Name || n.Marked != w.Marked || !n.Since.Equal(w.Since) {
			t.Errorf("%s = %+v, want %+v", n.Login, n, w)
		}
	}
	// Before dan's end only the others.
	if got, _ := f.d.NoAccess(t0); slices.ContainsFunc(got, func(n NoAccess) bool { return n.ID == dan.ID }) {
		t.Error("dan has no access before its end")
	}
}

// TestErase_LostAccess: only a user with access keeps the data; who is
// disabled, past the end, marked or gone has lost it.
func TestErase_LostAccess(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	bob := f.user(t, "bob", people, func(in *UserInput) { in.Disabled = bp(true) })
	eve := f.user(t, "eve", people)
	if _, err := f.d.DeleteUser(eve.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, id string
		lost     bool
	}{
		{"active", f.user(t, "ann", people).ID, false},
		{"end not reached", f.user(t, "dan", people, func(in *UserInput) { in.Expires = sp("2099-01-01T00:00:00Z") }).ID, false},
		{"disabled", bob.ID, true},
		{"past the end", f.user(t, "fay", people, func(in *UserInput) { in.Expires = sp("2020-01-01T00:00:00Z") }).ID, true},
		{"marked", eve.ID, true},
		{"gone", "00000000-0000-4000-8000-000000000000", true},
	} {
		if lost, err := f.d.LostAccess(tc.id); err != nil || lost != tc.lost {
			t.Errorf("%s: %v, %v, want %v", tc.name, lost, err, tc.lost)
		}
	}
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Disabled: bp(false)}, "alice"); err != nil {
		t.Fatal(err)
	}
	if lost, err := f.d.LostAccess(bob.ID); err != nil || lost {
		t.Errorf("access given back: %v, %v", lost, err)
	}
	if _, err := (&Directory{}).LostAccess(bob.ID); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a directory not loaded: %v", err)
	}
}

// TestErase_Anonymise covers TESTING 145 on the side of the directory:
// the entry and its memberships go, the entryUUID stays with the year,
// the number is never given again, the history stays with the login as
// author replaced by the entryUUID; a user with access is refused.
func TestErase_Anonymise(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.posixOn()
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	ann := f.user(t, "ann", people, func(in *UserInput) { in.Mail = sp("ann@example.org") })
	bob := f.user(t, "bob", people)
	team := f.group(t, "team", groups, ann.ID, bob.ID)
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Title: sp("Engineer")}, "ANN"); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	if err := f.d.Anonymise(ann.ID, f.now); !errors.Is(err, ErrConflict) {
		t.Fatalf("a user with access: %v", err)
	}
	if err := f.d.Anonymise(team.ID, f.now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a group: %v", err)
	}
	if err := f.d.Anonymise("no-such-id", f.now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := f.d.UpdateUser(ann.ID, UserInput{Disabled: bp(true)}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	closed := time.Date(2025, 11, 30, 10, 0, 0, 0, time.UTC)
	if err := f.d.Anonymise(ann.ID, closed); err != nil {
		t.Fatal(err)
	}
	evs := f.ev.take()
	if len(evs) != 1 || evs[0].Data["target"] != "cn=team,ou=groups,dc=example,dc=org" || evs[0].Data["action"] != ActionUpdate {
		t.Fatalf("events %+v", evs)
	}
	check := func() {
		t.Helper()
		if _, err := f.d.User(ann.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the user is still there: %v", err)
		}
		g, err := f.d.Group(team.ID)
		if err != nil || len(g.Members) != 1 || g.Members[0].ID != bob.ID {
			t.Fatalf("team = %+v, %v", g.Members, err)
		}
		tombs, err := f.d.Tombstones()
		if err != nil || len(tombs) != 1 || tombs[0] != (Tombstone{ID: ann.ID, Kind: KindUser, Year: 2025}) {
			t.Fatalf("tombstones %+v, %v", tombs, err)
		}
		hist, err := f.d.History(ann.ID)
		if err != nil || len(hist) == 0 {
			t.Fatalf("history of the anonymised user: %v, %v", hist, err)
		}
		bh, err := f.d.History(bob.ID)
		if err != nil || bh[0].By != ann.ID {
			t.Fatalf("author of a change of bob: %+v, %v", bh, err)
		}
		for _, c := range bh[1:] {
			if c.By != "alice" {
				t.Fatalf("another author changed: %+v", c)
			}
		}
		if _, ok := byDN(f.d.Snapshot(f.now))["uid=ann,ou=people,dc=example,dc=org"]; ok {
			t.Fatal("the user is in the snapshot")
		}
	}
	check()
	// Again: nothing to do.
	if err := f.d.Anonymise(ann.ID, closed); err != nil {
		t.Fatalf("second Anonymise: %v", err)
	}
	f.reopen(t)
	check()
	// The login is free; the number is not.
	if _, err := f.d.CreateUser(UserInput{UID: sp("ann2"), SN: sp("Shevchenko"), Parent: sp(people), UIDNumber: &ann.UIDNumber}, "alice"); !isField(err, "uidNumber", ErrExists) {
		t.Fatalf("the number of the anonymised user: %v", err)
	}
	again := f.user(t, "ann", people, func(in *UserInput) { in.Mail = sp("ann@example.org") })
	if again.UIDNumber == ann.UIDNumber || again.ID == ann.ID {
		t.Fatalf("new ann = %+v", again)
	}
}

// TestErase_PurgeGroups: a group marked for deletion goes after its term
// with its memberships; its number is never given again.
func TestErase_PurgeGroups(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.posixOn()
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	bob := f.user(t, "bob", people)
	team := f.group(t, "team", groups, bob.ID)
	staff := f.group(t, "staff", groups, team.ID)
	marked := f.now
	if _, err := f.d.DeleteGroup(team.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if n, err := f.d.PurgeGroups(marked.Add(-time.Second)); err != nil || n != 0 {
		t.Fatalf("before the term: %d, %v", n, err)
	}
	if n, err := f.d.PurgeGroups(marked); err != nil || n != 1 {
		t.Fatalf("PurgeGroups = %d, %v", n, err)
	}
	if _, err := f.d.Group(team.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("team: %v", err)
	}
	if g, _ := f.d.Group(staff.ID); len(g.Members) != 0 {
		t.Fatalf("staff members %v", g.Members)
	}
	if tombs, _ := f.d.Tombstones(); len(tombs) != 1 || tombs[0].Kind != KindGroup || tombs[0].Year != marked.Year() {
		t.Fatalf("tombstones %+v", tombs)
	}
	if _, err := f.d.CreateGroup(GroupInput{CN: sp("team"), Parent: sp(groups), GIDNumber: &team.GIDNumber}, "alice"); !isField(err, "gidNumber", ErrExists) {
		t.Fatalf("the number of the purged group: %v", err)
	}
	if n, err := f.d.PurgeGroups(f.now); err != nil || n != 0 {
		t.Fatalf("second PurgeGroups = %d, %v", n, err)
	}
}

// TestErase_PruneHistory: the history records before the cut go, the
// later ones stay.
func TestErase_PruneHistory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.now = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	bob := f.user(t, "bob", people)
	f.now = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Title: sp("Engineer")}, "alice"); err != nil {
		t.Fatal(err)
	}
	n, err := f.d.PruneHistory(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || n == 0 {
		t.Fatalf("PruneHistory = %d, %v", n, err)
	}
	h, err := f.d.History(bob.ID)
	if err != nil || len(h) != 1 || h[0].At.Year() != 2027 {
		t.Fatalf("history left %+v, %v", h, err)
	}
	if n, err := f.d.PruneHistory(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || n != 0 {
		t.Fatalf("second PruneHistory = %d, %v", n, err)
	}
}
