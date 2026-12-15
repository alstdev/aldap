package vdir

import (
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
)

// disabledFilter makes the fixture a kind = "generic" directory with
// [upstream] disabled_filter = "(nsAccountLock=TRUE)" and gives alice the
// account name of such a directory.
func (f *fixture) disabledFilter(t *testing.T) {
	t.Helper()
	flt, err := ldapfilter.Parse("(nsAccountLock=TRUE)")
	if err != nil {
		t.Fatal(err)
	}
	f.d.rules.Kind = "generic"
	f.d.rules.Disabled = flt
	f.setAttr(t, aliceUp, "uid", "alice.adams")
	if f.d.o.Access != nil {
		f.d.o.Access.Keys = func() dirstate.KeyScheme { return dirstate.KeyScheme{} }
		f.resync(t)
	}
}

// TestDisabledFilter_VaultCopy covers TESTING.md 210 in vault mode: an
// account the filter matches is refused after the next sync, without
// asking the directory, also with an own password; before that sync the
// directory still decides.
func TestDisabledFilter_VaultCopy(t *testing.T) {
	t.Run("directory_password", func(t *testing.T) {
		f := accessFixture(t, false)
		f.disabledFilter(t)
		if res, reason, reached := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
			t.Fatalf("enabled: %v %q", res, reason)
		}
		f.setAttr(t, aliceUp, "nsAccountLock", "TRUE")
		if _, _, reached := f.bindAs(t, "alice.adams", "alice.adams-pass"); !reached {
			t.Fatal("before the sync the copy must not decide")
		}
		f.resync(t)
		if res, reason, reached := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonDisabled) || reached {
			t.Fatalf("disabled after the sync: %v %q reached=%v", res, reason, reached)
		}
		// The value is matched by the directory, not by its spelling here.
		f.setAttr(t, aliceUp, "nsAccountLock", "false")
		f.resync(t)
		if res, _, _ := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
			t.Fatalf("enabled again: %v", res)
		}
	})
	t.Run("own_password", func(t *testing.T) {
		f, fl := localFixture(t)
		f.disabledFilter(t)
		fl.pw[f.key(t, "alice.adams")] = ownPW
		if res, _, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
			t.Fatalf("own password: %v", res)
		}
		f.setAttr(t, aliceUp, "nsAccountLock", "TRUE")
		f.resync(t)
		if res, reason, reached := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonDisabled) || reached {
			t.Fatalf("own password of a disabled account: %v %q reached=%v", res, reason, reached)
		}
	})
}

// TestDisabledFilter_Proxy covers TESTING.md 210 in proxy mode: the
// directory evaluates the filter on the account at the bind, before the
// password goes to it; every bind form is pinned to one account.
func TestDisabledFilter_Proxy(t *testing.T) {
	f := newFixture(t, nil)
	// One account is bound many times: the negative cache and the account
	// lockout (covered by their own tests) would answer first.
	f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) {
		c.NegativeCacheTTL = 0
		c.Account.MaxFailures = 100
		c.IP.MaxFailures = 1000
	})
	f.disabledFilter(t)
	for _, name := range []string{"alice.adams", "cn=alice.adams," + usersDN} {
		if res, reason, reached := f.bindAs(t, name, "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
			t.Fatalf("%s enabled: %v %q", name, res, reason)
		}
	}
	f.setAttr(t, aliceUp, "nsAccountLock", "TRUE")
	for _, name := range []string{"alice.adams", "cn=alice.adams," + usersDN} {
		if res, reason, reached := f.bindAs(t, name, "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonDisabled) || reached {
			t.Errorf("%s disabled: %v %q reached=%v", name, res, reason, reached)
		}
	}
	// A wrong password of a disabled account gets the same answer.
	if res, reason, reached := f.bindAs(t, "alice.adams", "wrong"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonDisabled) || reached {
		t.Errorf("wrong password: %v %q reached=%v", res, reason, reached)
	}
	// Without the filter the bind goes to the directory as before.
	f.d.rules.Disabled = nil
	if res, _, reached := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
		t.Errorf("without disabled_filter: %v reached=%v", res, reached)
	}
}
