package vdir

// Stage 38j: the time of a refusal tells neither whether a name exists nor
// why it was refused (N121, N126).

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
)

// The time of one request to the directory and of one hash in these tests,
// and the first pause of [ratelimit.delay].
const (
	slowRequest = 15 * time.Millisecond
	slowHash    = 80 * time.Millisecond
	firstPause  = 250 * time.Millisecond
)

// refusedAfter binds from an address of its own and returns how long the
// refusal took.
func (f *fixture) refusedAfter(t *testing.T, sl *sleeps, ip, name, pw string) time.Duration {
	t.Helper()
	sl.take()
	if res, _, _ := f.bindFrom(ip, name, pw); res.Code != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("%s: %+v", name, res)
	}
	return sl.take()
}

// TestRefusal_OneTime is TESTING.md 642: with a directory that answers after
// 15 ms a wrong password of a person, the same person again, a name nobody
// has, a trap and the closed application are answered at one moment, whatever
// each of them asked the directory, and the pause is not shorter than before.
func TestRefusal_OneTime(t *testing.T) {
	t.Parallel()
	disabled := &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: "sn", Value: "a person who left"}
	names := map[string][3]string{ // a person, nobody, a trap
		"UPN":     {"alice.adams@test.aldap", "nobody@test.aldap", "trap@test.aldap"},
		"bare":    {"alice.adams", "nobody", "trap"},
		"domain":  {`TEST\alice.adams`, `TEST\nobody`, `TEST\trap`},
		"virtual": {"cn=alice.adams," + usersDN, "cn=nobody," + usersDN, "cn=trap," + usersDN},
	}
	for _, checks := range []bool{false, true} {
		for form, who := range names {
			t.Run(fmt.Sprintf("%s, more checks %t", form, checks), func(t *testing.T) {
				t.Parallel()
				f := newFixture(t, func(p *config.Profile) {
					p.Honeytokens = []string{"trap"}
					p.UserBind.RequireMembership = checks
				})
				if checks {
					f.d.rules.Disabled = disabled
				}
				_, sl := localGuard(t, f)
				f.d.up = slowDirectory{Searcher: f.up, clock: sl, each: slowRequest, t: t}
				f.d.o.RequestTime = func() time.Duration { return slowRequest }
				binds := f.userBinds()
				person := f.refusedAfter(t, sl, "198.51.100.1", who[0], "wrong-1")
				if f.userBinds() == binds {
					t.Fatal("the wrong password did not reach the directory")
				}
				if person < firstPause+2*slowRequest {
					t.Errorf("a wrong password is answered after %s: the pause is shorter than %s", person, firstPause)
				}
				for _, tc := range []struct{ what, ip, name, pw string }{
					{"the person again", "198.51.100.2", who[0], "wrong-2"},
					{"nobody", "198.51.100.3", who[1], "wrong-3"},
					{"nobody again", "198.51.100.4", who[1], "wrong-4"},
					{"a trap", "198.51.100.5", who[2], "wrong-5"},
				} {
					if got := f.refusedAfter(t, sl, tc.ip, tc.name, tc.pw); got != person {
						t.Errorf("%s is answered after %s, a wrong password after %s", tc.what, got, person)
					}
				}
				f.closeApp(slowRequest)
				for i, name := range who[:2] {
					if got := f.refusedAfter(t, sl, "198.51.100.1"+string(rune('0'+i)), name, "wrong-6"); got != person {
						t.Errorf("the closed application answers %s after %s, an open one after %s", name, got, person)
					}
				}
			})
		}
	}
}

// TestRefusal_OneTimeLocal is TESTING.md 642 for a profile that checks the
// passwords itself, in the transition period too: a person whose password the
// directory checks is answered with everybody else.
func TestRefusal_OneTimeLocal(t *testing.T) {
	t.Parallel()
	for _, transition := range []bool{false, true} {
		name := "own passwords"
		if transition {
			name = "transition period"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, fl := localFixture(t, func(p *config.Profile) { p.Honeytokens = []string{"trap"} })
			fl.pw[f.key(t, "alice.adams")] = ownPW
			fl.cost = slowHash
			_, sl := localGuard(t, f)
			f.d.up = slowDirectory{Searcher: f.up, clock: sl, each: slowRequest}
			f.d.o.RequestTime = func() time.Duration { return slowRequest }
			if transition {
				fl.until = sl.now().Add(time.Hour)
			}
			want := f.refusedAfter(t, sl, "198.51.100.1", "alice.adams", "wrong-1")
			if want < firstPause+slowHash {
				t.Errorf("a wrong password is answered after %s: the pause is shorter than %s", want, firstPause)
			}
			binds := f.userBinds()
			for _, tc := range []struct{ what, ip, name string }{
				{"nobody", "198.51.100.2", "nobody"},
				{"a person without an own password", "198.51.100.3", "bob.brown"},
				{"a trap", "198.51.100.4", "trap"},
			} {
				if got := f.refusedAfter(t, sl, tc.ip, tc.name, "wrong-2"); got != want {
					t.Errorf("%s is answered after %s, a wrong password after %s", tc.what, got, want)
				}
			}
			if asked := f.userBinds() != binds; asked != transition {
				t.Fatalf("the directory was asked: %v, want %v", asked, transition)
			}
			f.closeApp(slowRequest)
			if got := f.refusedAfter(t, sl, "198.51.100.5", "alice.adams", "wrong-3"); got != want {
				t.Errorf("the closed application answers after %s, an open one after %s", got, want)
			}
		})
	}
}

// TestStage38o_OneTimeOfTheEntry: with a directory slower than a hash a person
// whose entry is searched for by the identifier is answered with everybody
// else in the transition period.
func TestStage38o_OneTimeOfTheEntry(t *testing.T) {
	t.Parallel()
	const request = 2 * slowHash
	f, fl := localFixture(t)
	fl.cost = slowHash
	_, sl := localGuard(t, f)
	fl.until = sl.now().Add(time.Hour)
	f.d.up = slowDirectory{Searcher: f.up, clock: sl, each: request, moved: true}
	f.d.o.RequestTime = func() time.Duration { return request }
	binds := f.userBinds()
	moved := f.refusedAfter(t, sl, "198.51.100.1", "bob.brown", "wrong-1")
	if f.userBinds() == binds {
		t.Fatal("the wrong password did not reach the directory")
	}
	if nobody := f.refusedAfter(t, sl, "198.51.100.2", "nobody", "wrong-1"); nobody != moved {
		t.Errorf("nobody is answered after %s, a person whose entry moved after %s", nobody, moved)
	}
}

// TestRefusal_OneTimeCapture is TESTING.md 648 for an application: while
// passwords are kept from the server the people were moved from, a person whom
// that server checks is answered with everybody else.
func TestRefusal_OneTimeCapture(t *testing.T) {
	t.Parallel()
	const server = 3 * slowHash // slower than the hash beside the check
	f, fl := ownFixture(t, nil)
	fl.cost = slowHash
	_, sl := localGuard(t, f)
	c := &fakeCapture{fl: fl, applies: map[string]bool{annID: true}, srcPW: map[string]string{annID: "ann-source-pass"}, took: server}
	f.d.o.Local.Capture = c
	want := f.refusedAfter(t, sl, "198.51.100.1", "ann", "wrong-1")
	if c.count() != 1 {
		t.Fatalf("the server was asked %d times, want once", c.count())
	}
	if want < firstPause+server {
		t.Errorf("a wrong password is answered after %s: the pause is shorter than %s", want, firstPause)
	}
	for i, name := range []string{"nobody", "bob"} {
		if got := f.refusedAfter(t, sl, fmt.Sprintf("198.51.100.%d", 2+i), name, "wrong-2"); got != want {
			t.Errorf("%s is answered after %s, a person the server checks after %s", name, got, want)
		}
	}
}

// TestRefusal_SlowerThanUsual: a refusal that took longer than usual gets the
// whole pause after it, and none is answered before the usual time without a
// pause (an address the limits leave alone).
func TestRefusal_SlowerThanUsual(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	_, sl := localGuard(t, f)
	f.d.up = slowDirectory{Searcher: f.up, clock: sl, each: time.Second}
	f.d.o.RequestTime = func() time.Duration { return slowRequest }
	if got := f.refusedAfter(t, sl, "198.51.100.1", "alice.adams", "wrong-1"); got != 2*time.Second+firstPause {
		t.Errorf("answered after %s, want both requests and the pause", got)
	}
	f = newFixture(t, nil)
	_, sl = localGuard(t, f)
	g := testGuard(t, f.ev, func(c *config.Ratelimit) { c.AllowCIDRs = []string{"198.51.100.0/24"} })
	f.d.o.Guard = g
	f.d.up = slowDirectory{Searcher: f.up, clock: sl, each: slowRequest}
	f.d.o.RequestTime = func() time.Duration { return slowRequest }
	person := f.refusedAfter(t, sl, "198.51.100.1", "alice.adams", "wrong-1")
	if nobody := f.refusedAfter(t, sl, "198.51.100.1", "nobody", "wrong-2"); nobody != person || person < 2*slowRequest {
		t.Errorf("without a pause: a person after %s, nobody after %s", person, nobody)
	}
}
