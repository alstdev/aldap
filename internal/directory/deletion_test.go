package directory

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDelete_MarkAndRestore covers TESTING 111 on the side of the
// directory: a user and a group marked for deletion are not in the
// snapshot, nor in any member list or memberOf, cannot be changed or
// become members, keep their names and numbers reserved, and come back
// whole with a restore, also after a restart.
func TestDelete_MarkAndRestore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.posixOn()
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	ann := f.user(t, "ann", people, func(in *UserInput) { in.Mail = sp("ann@example.org") })
	bob := f.user(t, "bob", people)
	team := f.group(t, "team", groups, ann.ID)
	staff := f.group(t, "staff", groups, team.ID, bob.ID)
	f.ev.take()

	// A stale version is refused and changes nothing.
	old := ann.Version - 1
	if _, err := f.d.DeleteUser(ann.ID, &old, "alice"); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale version: %v", err)
	}
	f.now = f.now.Add(time.Hour)
	marked, err := f.d.DeleteUser(ann.ID, &ann.Version, "alice")
	if err != nil || marked.Deleted == nil || !marked.Deleted.Equal(f.now) {
		t.Fatalf("DeleteUser = %+v, %v", marked.Deleted, err)
	}
	if evs := f.ev.take(); len(evs) != 1 || evs[0].Data["action"] != ActionDelete || evs[0].Data["target"] != "uid=ann,ou=people,dc=example,dc=org" {
		t.Errorf("events = %+v", evs)
	}
	if _, err := f.d.DeleteGroup(team.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	es := byDN(f.d.Snapshot(f.now))
	for _, dn := range []string{"uid=ann,ou=people,dc=example,dc=org", "cn=team,ou=groups,dc=example,dc=org"} {
		if _, ok := es[dn]; ok {
			t.Errorf("%s is in the snapshot", dn)
		}
	}
	if m := es["cn=staff,ou=groups,dc=example,dc=org"].Attrs["member"]; !slices.Equal(m, []string{"uid=bob,ou=people,dc=example,dc=org"}) {
		t.Errorf("members of staff = %v", m)
	}
	if m := es["cn=staff,ou=groups,dc=example,dc=org"].Attrs["memberUid"]; !slices.Equal(m, []string{"bob"}) {
		t.Errorf("memberUid of staff = %v", m)
	}

	// Lists: unmarked by default, marked on request, both.
	for _, c := range []struct {
		m    Marked
		want []string
	}{{Unmarked, []string{"bob"}}, {OnlyMarked, []string{"ann"}}, {AnyMarked, []string{"ann", "bob"}}} {
		us, _, err := f.d.Users(Query{Marked: c.m})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, u := range us {
			got = append(got, u.UID)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("Users(%d) = %v, want %v", c.m, got, c.want)
		}
	}
	if g, _ := f.d.Group(staff.ID); len(g.Members) != 2 || !slices.ContainsFunc(g.Members, func(r Ref) bool { return r.ID == team.ID && r.Deleted }) {
		t.Errorf("staff keeps the marked member, flagged: %+v", g.Members)
	}

	// A marked entry is not changed, not marked twice, not added as a
	// member; its login, mail and number stay reserved.
	for name, err := range map[string]error{
		"update": func() error { _, err := f.d.UpdateUser(ann.ID, UserInput{Title: sp("x")}, "alice"); return err }(),
		"delete": func() error { _, err := f.d.DeleteUser(ann.ID, nil, "alice"); return err }(),
		"group": func() error {
			_, err := f.d.UpdateGroup(team.ID, GroupInput{Description: sp("x")}, "alice")
			return err
		}(),
	} {
		if !errors.Is(err, ErrDeleted) {
			t.Errorf("%s of a marked entry: %v", name, err)
		}
	}
	if _, err := f.d.UpdateGroup(staff.ID, GroupInput{AddMembers: []string{ann.ID}}, "alice"); !isField(err, "member", ErrDeleted) {
		t.Errorf("marked member added: %v", err)
	}
	if _, err := f.d.CreateUser(UserInput{UID: sp("ann"), SN: sp("x"), Parent: sp(people)}, "alice"); !isField(err, "uid", ErrExists) {
		t.Errorf("login of a marked user: %v", err)
	}
	if _, err := f.d.CreateUser(UserInput{UID: sp("cid"), SN: sp("x"), Mail: sp("ann@example.org"), Parent: sp(people)}, "alice"); !isField(err, "mail", ErrExists) {
		t.Errorf("mail of a marked user: %v", err)
	}
	if _, err := f.d.UpdateUser(bob.ID, UserInput{UIDNumber: &ann.UIDNumber}, "alice"); !errors.Is(err, ErrExists) {
		t.Errorf("number of a marked user: %v", err)
	}
	// The unit with a marked entry is not empty.
	sales, err := f.d.CreateOU(OUInput{Name: sp("sales"), Parent: sp("")}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	gone := f.user(t, "gone", sales.ID)
	if _, err := f.d.DeleteUser(gone.ID, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := f.d.DeleteOU(sales.ID, nil, "alice"); !errors.Is(err, ErrNotEmpty) || !strings.Contains(err.Error(), "marked for deletion") {
		t.Errorf("unit with a marked entry: %v", err)
	}

	// The mark survives a restart; a restore brings everything back.
	f.reopen(t)
	if _, err := f.d.RestoreUser(bob.ID, "alice"); !errors.Is(err, ErrNotDeleted) {
		t.Errorf("restore of an unmarked user: %v", err)
	}
	f.ev.take()
	back, err := f.d.RestoreUser(ann.ID, "alice")
	if err != nil || back.Deleted != nil || back.Mail != "ann@example.org" || back.UIDNumber != ann.UIDNumber || len(back.Groups) != 1 {
		t.Fatalf("RestoreUser = %+v, %v", back, err)
	}
	if _, err := f.d.RestoreGroup(team.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if evs := f.ev.take(); len(evs) != 2 || evs[0].Data["action"] != ActionRestore || evs[1].Data["kind"] != KindGroup {
		t.Errorf("events = %+v", evs)
	}
	a := byDN(f.d.Snapshot(f.now))["uid=ann,ou=people,dc=example,dc=org"].Attrs
	if !slices.Equal(a["memberOf"], []string{"cn=team,ou=groups,dc=example,dc=org", "cn=staff,ou=groups,dc=example,dc=org"}) {
		t.Errorf("memberOf after restore = %v", a["memberOf"])
	}
	h, err := f.d.User(ann.ID)
	if err != nil || len(h.History) < 3 || h.History[0].Action != ActionRestore || h.History[1].Action != ActionDelete {
		t.Errorf("history = %+v, %v", h.History, err)
	}
}

// TestDelete_PrimaryGroup: the group of directory.posix.primary_group is
// not marked.
func TestDelete_PrimaryGroup(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.posixOn()
	users := f.groupID(t, "users")
	if _, err := f.d.DeleteGroup(users.ID, nil, "alice"); !isField(err, "cn", ErrConflict) {
		t.Errorf("primary group: %v", err)
	}
	if _, err := f.d.DeleteUser(users.ID, nil, "alice"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a group as a user: %v", err)
	}
}

// TestBulk covers TESTING 111 for mass actions: up to mass_guard accounts
// run at once; above it nothing changes until the call carries the
// confirmation of exactly this list.
func TestBulk(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true, MassGuard: 2})
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	uids := []string{"u1", "u2", "u3", "u4"}
	ids := make([]string, 0, len(uids))
	for _, uid := range uids {
		ids = append(ids, f.user(t, uid, people).ID)
	}
	groups := f.groupID(t, "users")
	f.ev.take()

	for _, in := range []BulkInput{
		{Action: "wipe", IDs: ids},
		{Action: BulkDelete},
		{Action: BulkDelete, IDs: []string{groups.ID}},
		{Action: BulkDelete, IDs: []string{"00000000-0000-4000-8000-000000000000"}},
		{Action: BulkDelete, IDs: make([]string, MaxBulk+1)},
	} {
		if _, err := f.d.Bulk(in, "alice"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s %d ids: %v", in.Action, len(in.IDs), err)
		}
	}

	// Two accounts: at once. A repeated id counts once.
	res, err := f.d.Bulk(BulkInput{Action: BulkDisable, IDs: []string{ids[0], ids[1], ids[0]}}, "alice")
	if err != nil || len(res.Changed) != 2 || len(res.Unchanged) != 0 {
		t.Fatalf("disable two = %+v, %v", res, err)
	}
	if evs := f.ev.take(); len(evs) != 2 || evs[0].Data["action"] != ActionDisable {
		t.Errorf("events = %+v", evs)
	}

	// Four accounts, two already disabled: two change, no confirmation.
	res, err = f.d.Bulk(BulkInput{Action: BulkDisable, IDs: ids}, "alice")
	if err != nil || len(res.Changed) != 2 || len(res.Unchanged) != 2 {
		t.Fatalf("disable four = %+v, %v", res, err)
	}

	// Marking three: refused with the list and a confirmation.
	f.ev.take()
	in := BulkInput{Action: BulkDelete, IDs: ids[:3]}
	_, err = f.d.Bulk(in, "alice")
	var ce *BulkConfirmError
	if !errors.As(err, &ce) || !errors.Is(err, ErrConfirm) || ce.Count != 3 || len(ce.Items) != 3 || ce.Token == "" {
		t.Fatalf("above the guard: %v", err)
	}
	if us, _, _ := f.d.Users(Query{Marked: OnlyMarked}); len(us) != 0 || len(f.ev.take()) != 0 {
		t.Fatalf("the refused call changed something: %v", us)
	}
	// The confirmation holds for this list only, and not once an entry
	// changed or the time passed.
	for name, other := range map[string]BulkInput{
		"another list": {Action: BulkDelete, IDs: ids, Confirm: ce.Token},
		"forged":       {Action: BulkDelete, IDs: ids[:3], Confirm: "9999999999.AAAA"},
		"garbage":      {Action: BulkDelete, IDs: ids[:3], Confirm: "x"},
	} {
		if _, err := f.d.Bulk(other, "alice"); !errors.Is(err, ErrConfirm) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.d.UpdateUser(ids[2], UserInput{Title: sp("changed")}, "alice"); err != nil {
		t.Fatal(err)
	}
	in.Confirm = ce.Token
	if _, err := f.d.Bulk(in, "alice"); !errors.Is(err, ErrConfirm) {
		t.Errorf("after a change of an entry: %v", err)
	}
	_, err = f.d.Bulk(BulkInput{Action: BulkDelete, IDs: ids[:3]}, "alice")
	if !errors.As(err, &ce) {
		t.Fatal(err)
	}
	f.now = f.now.Add(bulkConfirmTTL + time.Second)
	in.Confirm = ce.Token
	if _, err := f.d.Bulk(in, "alice"); !errors.Is(err, ErrConfirm) {
		t.Errorf("after the confirmation ended: %v", err)
	}
	_, err = f.d.Bulk(BulkInput{Action: BulkDelete, IDs: ids[:3]}, "alice")
	if !errors.As(err, &ce) {
		t.Fatal(err)
	}
	f.ev.take()
	in.Confirm = ce.Token
	res, err = f.d.Bulk(in, "alice")
	if err != nil || len(res.Changed) != 3 {
		t.Fatalf("confirmed = %+v, %v", res, err)
	}
	if evs := f.ev.take(); len(evs) != 3 {
		t.Errorf("events = %d", len(evs))
	}
	if us, _, _ := f.d.Users(Query{Marked: OnlyMarked}); len(us) != 3 {
		t.Errorf("marked = %d", len(us))
	}
	// Marked accounts are left as they were by both actions.
	for _, action := range []string{BulkDelete, BulkDisable} {
		res, err := f.d.Bulk(BulkInput{Action: action, IDs: ids[:3]}, "alice")
		if err != nil || len(res.Changed) != 0 || len(res.Unchanged) != 3 || !res.Unchanged[0].Deleted {
			t.Errorf("%s of marked accounts = %+v, %v", action, res, err)
		}
	}
}
