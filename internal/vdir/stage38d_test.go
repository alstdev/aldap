package vdir

import (
	"fmt"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/upstream"
)

// TestStage38d_LocksUnread: while the locked store does not say by what it
// keys the records, and holds a block or a lock for inactivity known by its
// key alone, everybody hears that the service is not available, a name
// nobody has too, and no password leaves for the directory (SPEC §16.1).
func TestStage38d_LocksUnread(t *testing.T) {
	scheme := dirstate.KeyScheme{Attr: "employeeNumber", Moving: true, Unknown: true}
	f := noCopyKeys(t, &scheme)
	blocks, in := newFakeBlocks(), newFakeInactive()
	f.d.o.Blocks, f.d.o.Inactive = blocks, in
	n := 0
	check := func(when string, held bool) {
		t.Helper()
		n++ // a name refused once waits before the next answer
		for _, name := range []string{"alice.adams", fmt.Sprintf("nobody%d", n)} {
			res, reason, reached := f.bindAs(t, name, name+"-pass")
			if unavailable := res.Code == ldap.LDAPResultUnavailable && reason == string(upstream.ReasonStoreLocked); unavailable != held || held && reached {
				t.Errorf("%s, %s: %v %q, password sent %v", when, name, res, reason, reached)
			}
		}
	}
	check("no lock", false)
	blocks.unread = true
	check("a block", true)
	blocks.unread, in.unread = false, true
	check("a lock for inactivity", true)
	scheme.Unknown = false
	check("the scheme is known", false)
}

// TestStage38d_LeftLock: a lock for inactivity that stayed under a former
// key of the account refuses it, under the DN and under the value of an
// earlier attribute (SPEC §16.1, §34).
func TestStage38d_LeftLock(t *testing.T) {
	for name, key := range map[string]string{"dn": dirstate.AccountKey("", aliceUp), "attribute": dirstate.IDKey("alice.adams")} {
		t.Run(name, func(t *testing.T) {
			scheme := dirstate.KeyScheme{Attr: "employeeNumber", Former: "uid"}
			f := noCopyKeys(t, &scheme)
			in := newFakeInactive()
			f.d.o.Inactive = in
			in.left = map[string]string{key + "/": string(upstream.ReasonAccountInactive)}
			if res, blocked, _, reached := inactiveBind(t, f, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || blocked != string(upstream.ReasonAccountInactive) || reached {
				t.Errorf("alice.adams: %v %q, password sent %v", res, blocked, reached)
			}
			if res, _, _, _ := inactiveBind(t, f, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
				t.Errorf("bob.brown: %v", res)
			}
		})
	}
}
