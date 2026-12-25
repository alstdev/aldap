package directory

import (
	"errors"
	"testing"
	"time"
)

// TestEndAccess: what a list from outside says ended is ended again, with
// the date it had, a disable of one marked for deletion included; an erased
// user that had no access in the backup already keeps the term it has, an
// end date comes back only when it is earlier, and nothing is written twice.
func TestEndAccess(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	d := f.d
	parent := f.ouID(t, "ou=people,dc=example,dc=org")
	id := map[string]string{}
	for _, uid := range []string{"marked", "off", "both", "erased", "gone", "already", "offlater", "sooner", "later", "never", "stays"} {
		u, err := d.CreateUser(UserInput{UID: &uid, SN: sp("Example"), Parent: &parent}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		id[uid] = u.ID
	}
	yes := true
	if _, err := d.UpdateUser(id["gone"], UserInput{Disabled: &yes}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteUser(id["already"], nil, "admin"); err != nil {
		t.Fatal(err)
	}
	was, err := d.User(id["already"])
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ends := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, uid := range []string{"sooner", "later"} {
		if _, err := d.UpdateUser(id[uid], UserInput{Expires: sp(ends.Format(time.RFC3339))}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	list := []Ended{
		{ID: id["marked"], Deleted: at}, {ID: id["off"], Disabled: true}, {ID: id["both"], Deleted: at, Disabled: true},
		{ID: id["erased"], Deleted: at, Gone: true}, {ID: id["gone"], Deleted: at, Gone: true}, {ID: id["offlater"], Deleted: at, Disabled: true, Gone: true}, {ID: id["already"], Deleted: at, Disabled: true},
		{ID: id["sooner"], Expires: ends.Add(-time.Hour)}, {ID: id["later"], Expires: ends.Add(time.Hour)}, {ID: id["never"], Expires: ends},
		{ID: "no such user", Deleted: at}, {ID: parent, Deleted: at},
	}
	n, err := d.EndAccess(list)
	if err != nil || n != (Repeated{Deleted: 4, Disabled: 4, Expired: 2}) {
		t.Fatalf("%+v %v", n, err)
	}
	for uid, want := range map[string]time.Time{"sooner": ends.Add(-time.Hour), "later": ends, "never": ends} {
		if u, err := d.User(id[uid]); err != nil || u.Expires == nil || !u.Expires.Equal(want) {
			t.Errorf("%s ends at %v, want %v (%v)", uid, u.Expires, want, err)
		}
	}
	for uid, want := range map[string]struct{ marked, off bool }{
		"marked": {true, false}, "off": {false, true}, "both": {true, true}, "erased": {true, false}, "gone": {false, true}, "offlater": {true, true}, "already": {true, true}, "stays": {},
	} {
		u, err := d.User(id[uid])
		if err != nil {
			t.Fatal(err)
		}
		if (u.Deleted != nil) != want.marked || u.Disabled != want.off {
			t.Errorf("%s: marked %v, disabled %v", uid, u.Deleted, u.Disabled)
		}
		if want.marked && uid != "already" && !u.Deleted.Equal(at) {
			t.Errorf("%s: marked at %v", uid, u.Deleted)
		}
	}
	if u, err := d.User(id["already"]); err != nil || !u.Deleted.Equal(*was.Deleted) {
		t.Errorf("the mark of the store was moved: %v %v", u.Deleted, err)
	}
	h, err := d.History(id["marked"])
	if err != nil || len(h) == 0 || h[0].By != By || h[0].Action != ActionDelete {
		t.Errorf("history: %+v %v", h, err)
	}
	if n, err := d.EndAccess(list); err != nil || n != (Repeated{}) {
		t.Errorf("again: %+v %v", n, err)
	}

	users, err := d.Access()
	if err != nil || len(users) != len(id) {
		t.Fatalf("access: %+v %v", users, err)
	}
	if err := d.Anonymise(id["gone"], at); err != nil {
		t.Fatal(err)
	}
	if users, err = d.Access(); err != nil {
		t.Fatal(err)
	}
	gone := 0
	for _, u := range users {
		if u.Gone {
			gone++
			if u.ID != id["gone"] {
				t.Errorf("gone: %q", u.ID)
			}
		}
		if u.ID == id["both"] && (!u.Deleted.Equal(at) || !u.Disabled) {
			t.Errorf("both: %+v", u)
		}
	}
	if gone != 1 || len(users) != len(id) {
		t.Errorf("%d gone of %d", gone, len(users))
	}
}

func TestEndAccess_NotLoaded(t *testing.T) {
	t.Parallel()
	d := New(newFixture(t).st, Options{})
	if _, err := d.Access(); !errors.Is(err, ErrUnavailable) {
		t.Errorf("access: %v", err)
	}
	if _, err := d.EndAccess(nil); !errors.Is(err, ErrUnavailable) {
		t.Errorf("end: %v", err)
	}
}
