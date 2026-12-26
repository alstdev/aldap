package vdir

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// noCopyKeys is an application without a copy of a generic directory whose
// records are keyed as scheme tells; alice.adams has the value E-1 of
// employeeNumber.
func noCopyKeys(t *testing.T, scheme *dirstate.KeyScheme, muts ...func(p *config.Profile)) *fixture {
	t.Helper()
	f := newFixture(t, func(p *config.Profile) {
		withAppGroup(p)
		for _, m := range muts {
			m(p)
		}
	})
	f.d.o.Access = &AccessOptions{}
	f.d.o.Keys = func() dirstate.KeyScheme { return *scheme }
	f.d.rules.Kind = "generic"
	for _, u := range []struct{ dn, name, id string }{{aliceUp, "alice.adams", "E-1"}, {bobUp, "bob.brown", "E-2"}} {
		f.setAttr(t, u.dn, "uid", u.name)
		f.setAttr(t, u.dn, "mail", u.name+"@test.aldap")
		f.setAttr(t, u.dn, "employeeNumber", u.id)
	}
	return f
}

// keyNames are the forms of the name of alice.adams.
var keyNames = []string{"alice.adams", `TEST\alice.adams`, "alice.adams@test.aldap", "cn=alice.adams," + usersDN}

// TestStage38b_BlockWithoutCopy: without a copy a block is found by the
// value of id_attribute the directory returns with the account, and while
// the records move by the former key too: at a bind by every form of the
// name, in a search and among the members of a group.
func TestStage38b_BlockWithoutCopy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		scheme dirstate.KeyScheme
		key    string
	}{
		{"by_value", dirstate.KeyScheme{Attr: "employeeNumber"}, dirstate.IDKey("E-1")},
		{"moving", dirstate.KeyScheme{Attr: "employeeNumber", Moving: true}, dirstate.AccountKey("", aliceUp)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := tc.scheme
			f := noCopyKeys(t, &scheme)
			b := newFakeBlocks()
			b.keys[tc.key] = true
			f.d.o.Blocks = b
			for _, name := range keyNames {
				if _, reason, reached := f.bindAs(t, name, "alice.adams-pass"); reason != string(upstream.ReasonBlockedLocal) || reached {
					t.Errorf("%s: reason %q, password sent %v", name, reason, reached)
				}
			}
			if res, reason, _ := f.bindAs(t, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
				t.Errorf("another account: %v %q", res, reason)
			}
			_, es := f.search(t, vb, listener.ScopeSub, "(objectClass=*)", "*")
			seen := map[string]bool{}
			for _, e := range es {
				seen[strings.ToLower(e.DN)] = true
				for _, a := range e.Attrs {
					if strings.EqualFold(a.Name, "employeeNumber") {
						t.Errorf("%s: the attribute of the key reached the client", e.DN)
					}
					if strings.EqualFold(a.Name, "member") && slices.ContainsFunc(a.Values, func(v string) bool { return strings.HasPrefix(strings.ToLower(v), "cn=alice.adams,") }) {
						t.Errorf("%s: the blocked account is a member", e.DN)
					}
				}
			}
			if seen["cn=alice.adams,"+strings.ToLower(usersDN)] || !seen["cn=bob.brown,"+strings.ToLower(usersDN)] {
				t.Errorf("entries %v", dns(es))
			}
		})
	}
}

// TestStage38b_InactiveWithoutCopy: an account locked for inactivity is
// refused by every form of its name in an application without a copy, also
// with no ALDAP block in the store; an account the lock cannot look up is
// refused while the lock is in use.
func TestStage38b_InactiveWithoutCopy(t *testing.T) {
	scheme := dirstate.KeyScheme{Attr: "employeeNumber"}
	f := noCopyKeys(t, &scheme)
	b := newFakeBlocks()
	b.any = false
	in := newFakeInactive()
	f.d.o.Blocks, f.d.o.Inactive = b, in
	in.lock(dirstate.IDKey("E-1"), "")
	for _, name := range keyNames {
		if _, blocked, _, reached := inactiveBind(t, f, name, "alice.adams-pass"); blocked != string(upstream.ReasonAccountInactive) || reached {
			t.Errorf("%s: blocked %q, password sent %v", name, blocked, reached)
		}
	}
	if res, _, _, _ := inactiveBind(t, f, "bob.brown@test.aldap", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("another account: %v", res)
	}
	if _, bound := in.take(); !slices.Equal(bound, []string{dirstate.IDKey("E-2") + "/" + f.d.rules.Name}) {
		t.Errorf("binds marked: %v", bound)
	}
	f.setAttr(t, bobUp, "employeeNumber")
	in.off = true
	if res, _, _, _ := inactiveBind(t, f, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("without a value of id_attribute, the lock not in use: %v", res)
	}
	in.off = false
	if _, _, failed, reached := inactiveBind(t, f, "bob.brown", "bob.brown-pass"); failed != string(upstream.ReasonUnknownAccount) || reached {
		t.Errorf("without a value of id_attribute: %q, password sent %v", failed, reached)
	}
}

// TestStage38b_InactiveWhileMoving: while the records move the lock holds
// under the former key, and a bind is marked under it.
func TestStage38b_InactiveWhileMoving(t *testing.T) {
	scheme := dirstate.KeyScheme{Attr: "employeeNumber", Moving: true}
	f := noCopyKeys(t, &scheme)
	in := newFakeInactive()
	f.d.o.Inactive = in
	in.lock(dirstate.AccountKey("", aliceUp), "")
	if _, blocked, _, reached := inactiveBind(t, f, "alice.adams", "alice.adams-pass"); blocked != string(upstream.ReasonAccountInactive) || reached {
		t.Errorf("blocked %q, password sent %v", blocked, reached)
	}
	if res, _, _, _ := inactiveBind(t, f, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("another account: %v", res)
	}
	if _, bound := in.take(); !slices.Equal(bound, []string{dirstate.AccountKey("", bobUp) + "/" + f.d.rules.Name}) {
		t.Errorf("binds marked: %v", bound)
	}
}

// cutDisabled is an upstream that cuts only the search of the disabled
// accounts (disabled_filter) at its size limit.
type cutDisabled struct{ Searcher }

func (s cutDisabled) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	r, err := s.Searcher.Search(ctx, req)
	if !slices.Equal(req.Attrs, []string{"1.1"}) {
		return r, err
	}
	return cutAt(r, err, req, 0)
}

// TestStage38b_CutDisabledList: the list of the disabled accounts of a
// generic directory is complete or the sync fails, so nobody disabled
// signs in with a password of their own.
func TestStage38b_CutDisabledList(t *testing.T) {
	f := accessFixture(t, false)
	f.disabledFilter(t)
	f.setAttr(t, aliceUp, "nsAccountLock", "TRUE")
	if _, n, err := f.d.SyncReplica(context.Background()); err != nil || n == 0 {
		t.Fatalf("complete sync: %d, %v", n, err)
	}
	f.d.up = cutDisabled{f.d.up}
	if _, n, err := f.d.SyncReplica(context.Background()); !errors.Is(err, errTruncated) {
		t.Fatalf("a cut list of the disabled accounts gave a copy of %d accounts, err=%v; want errTruncated", n, err)
	}
}

// TestStage38b_DirectoryLockLikeUnknownName: in the transition period an
// account whose password no longer goes to the directory is refused as an
// unknown name is, after the same hash computations (SPEC §18.1).
func TestStage38b_DirectoryLockLikeUnknownName(t *testing.T) {
	f, fl := localFixture(t)
	fl.until = time.Now().Add(time.Hour)
	g := testGuard(t, f.ev, func(c *config.Ratelimit) {
		c.IP.MaxFailures, c.Account.MaxFailures, c.AccountTotal.MaxFailures = 1000, 1000, 1000
		c.NegativeCacheTTL = 0
	})
	g.SetDirectory(true, false)
	sl := &sleeps{}
	f.d.o.Guard, f.d.o.Sleep = g, sl.sleep
	for i := 0; !g.DirectoryLocked("bob.brown"); i++ {
		if i > 20 {
			t.Fatal("the directory lock was not set: the test proves nothing")
		}
		f.bindFrom("192.0.2."+string(rune('1'+i%9)), "bob.brown", "wrong-"+string(rune('a'+i)))
	}
	refused := func(ip, name string) (listener.Result, int) {
		fl.hashes()
		res, _, _ := f.bindFrom(ip, name, "wrong-zz")
		checks, dummies := fl.hashes()
		return res, checks + dummies
	}
	before := f.userBinds()
	locked, lockedHashes := refused("198.51.100.1", "bob.brown")
	unknown, unknownHashes := refused("198.51.100.2", "nobody.here")
	if locked.Code != ldap.LDAPResultInvalidCredentials || locked.Code != unknown.Code || locked.Diagnostic != unknown.Diagnostic {
		t.Errorf("locked %v, unknown name %v", locked, unknown)
	}
	if lockedHashes != unknownHashes || unknownHashes == 0 {
		t.Errorf("%d hashes for the locked account, %d for the unknown name", lockedHashes, unknownHashes)
	}
	if f.userBinds() != before {
		t.Error("the password reached the directory")
	}
}
