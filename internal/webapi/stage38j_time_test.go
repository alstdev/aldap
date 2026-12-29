package webapi

// Stage 38j: a refusal of the pages takes as long as the longest check they
// may make, whoever signs in (N126).

import (
	"net/http"
	"testing"
	"time"

	"aldap/internal/config"
)

// TestRefusal_TimeOfTheDirectory is TESTING.md 648: right after the start,
// before any password was checked, every refusal takes as long as the
// directory takes to check one, and a page that asks no directory is not
// slower for it.
func TestRefusal_TimeOfTheDirectory(t *testing.T) {
	const directory = time.Hour
	padded := func(t *testing.T, e *env, what string, sign func() resp, want bool) {
		t.Helper()
		e.slept = nil
		if r := sign(); r.status != http.StatusUnauthorized {
			t.Fatalf("%s: %d %s", what, r.status, r.body)
		}
		got := len(e.slept) == 1 && e.slept[0] > directory-time.Minute && e.slept[0] <= directory
		if got != want {
			t.Errorf("%s: waited %v, as long as the directory: %v, want %v", what, e.slept, got, want)
		}
	}
	for _, tc := range []struct {
		name string
		took time.Duration
	}{{"with a directory", directory}, {"without one", 0}} {
		t.Run("console, "+tc.name, func(t *testing.T) {
			e, dir := dirEnv(t, withLimits(2, 1000))
			dir.directoryTime = tc.took
			for _, name := range []string{"nobody", "bob", "bob", "bob"} { // the last one is locked
				padded(t, e, name, func() resp { return e.dirLogin(name, "Wrong-Password-1", "000000") }, tc.took > 0)
			}
			dir.disabled = true
			padded(t, e, "accounts of the directory switched off", func() resp { return e.dirLogin("nobody-2", "Wrong-Password-1", "000000") }, tc.took > 0)
			padded(t, e, "the emergency administrator", func() resp {
				return e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken,
					body: LoginRequest{Kind: KindEmergency, Username: "nobody-3", Password: "Wrong-Password-1", Code: "000000"}})
			}, false)
		})
		t.Run("user page, "+tc.name, func(t *testing.T) {
			e, page := pageEnv(t, func(_ *config.Web, r *config.Ratelimit, _ *Options) { r.Account.MaxFailures = 2 })
			page.directoryTime = tc.took
			for _, name := range []string{"nobody", "wendy", "uma", "uma", "uma"} {
				padded(t, e, name, func() resp { return e.pageLogin(name, "Wrong-Password-1") }, tc.took > 0)
			}
		})
	}
}

// slowChecks sets the last checks of a page to one duration.
func slowChecks(c *checkTimes, d time.Duration) {
	for range len(c.last) {
		c.took(d)
	}
}

// TestCheckTimes_Usual (TESTING.md 648): a refusal waits for nearly the
// longest of the last checks, from the start of the request, so a check that
// takes a little longer than the others does not show; one slow check alone
// holds nobody after it.
func TestCheckTimes_Usual(t *testing.T) {
	var c checkTimes
	if got := c.usual(); got != 0 {
		t.Errorf("before the first check: %s", got)
	}
	for i := range 20 {
		c.took(time.Duration(10+i%5) * time.Millisecond) // 10-14 ms
	}
	if got := c.usual(); got != 14*time.Millisecond {
		t.Errorf("checks of 10-14 ms: %s, want the longest of them", got)
	}
	c.took(5 * time.Second)
	if got := c.usual(); got != 14*time.Millisecond {
		t.Errorf("after one slow check: %s", got)
	}
	slowChecks(&c, 30*time.Millisecond)
	if got := c.usual(); got != 30*time.Millisecond {
		t.Errorf("checks before the last %d still count: %s", len(c.last), got)
	}

	// The time before the check counts too: the refusal of a name whose
	// password is checked ends when that of any other does.
	dir := &slowNames{fakeDir: newFakeDir()}
	e := newEnv(t, withLimits(1000, 1000), func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Directory = dir })
	dir.now = e.clk.now
	dir.add(&fakeAdmin{key: "k-alice", name: "alice", role: config.RoleAdmin, password: alicePass, secret: aliceSecret, enrolled: true})
	e.dirLogin("alice", "Wrong-Password-1", "000000")
	if got := e.s.dirFloor.usual(); got < nameSearch {
		t.Errorf("a check after a search of the name of %s counts %s", nameSearch, got)
	}
}

const nameSearch = 30 * time.Millisecond

// slowNames is a directory that takes nameSearch to look a name up.
type slowNames struct{ *fakeDir }

func (d *slowNames) AdminName(name string) (string, string) {
	time.Sleep(nameSearch)
	return d.fakeDir.AdminName(name)
}
