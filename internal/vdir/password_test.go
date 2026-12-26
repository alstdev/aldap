package vdir

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/vault"
)

// fakeChange keeps a changed own password in fakeLocal; "weak" breaks
// the policy.
type fakeChange struct {
	mu      sync.Mutex
	fl      *fakeLocal
	calls   int
	profile string
	// set is when each password was set, changeSet when it is not there;
	// code are the accounts that need a 2FA code, codeErr the store that
	// cannot tell.
	set     map[string]time.Time
	code    map[string]bool
	codeErr error
	// meanwhile: another password is set right before the change is kept.
	meanwhile bool
}

// changeSet is when the passwords of changeFixture were set.
var changeSet = time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)

func (c *fakeChange) ChangeOwn(_ context.Context, a *dirstate.Account, password []byte, set time.Time, profile string) (time.Time, error) {
	now := c.SetAt(a.Key())
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.profile = profile
	if string(password) == "weak" {
		return now, &vault.PolicyError{Rules: []vault.Rule{vault.RuleMinLength, vault.RuleDigit}}
	}
	if c.meanwhile || !now.Equal(set) {
		return now, vault.ErrOtherPassword
	}
	c.fl.mu.Lock()
	c.fl.pw[a.Key()] = string(password)
	c.fl.mu.Unlock()
	c.set[a.Key()] = now.Add(time.Minute)
	return c.set[a.Key()], nil
}

func (c *fakeChange) SetAt(key string) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if at, ok := c.set[key]; ok {
		return at
	}
	return changeSet
}

func (c *fakeChange) NeedsCode(key string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.code[key], c.codeErr
}

func (c *fakeChange) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

var changeAddr = &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4000}

// changeFixture is ownFixture with the change of the own password on:
// ann and bob have own passwords.
func changeFixture(t *testing.T, mut func(p *config.Profile)) (*fixture, *fakeLocal, *fakeChange) {
	t.Helper()
	f, fl := ownFixture(t, mut)
	fl.pw[f.key(t, "ann")] = "ann-old-pass"
	fl.pw[f.key(t, "bob")] = "bob-old-pass"
	fc := &fakeChange{fl: fl, set: map[string]time.Time{}, code: map[string]bool{}}
	f.d.o.Local.Change = fc
	return f, fl, fc
}

// boundAs binds name over a connection with or without TLS.
func (f *fixture) boundAs(t *testing.T, tls bool, name, pw string) *listener.Conn {
	t.Helper()
	c := listener.NewConn("c-pw", "app", changeAddr)
	if tls {
		c = listener.NewTLSConn("c-pw", "app", changeAddr)
	}
	if res := f.d.Bind(context.Background(), c, name, []byte(pw)); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("bind %s: %v", name, res)
	}
	return c
}

// changeOf returns a change request; old and identity are optional.
func changeOf(op, identity, old, pw string) *listener.PasswordChange {
	req := &listener.PasswordChange{Op: op, Identity: identity}
	if old != "" {
		req.Old = []byte(old)
	}
	if pw != "" {
		req.New = []byte(pw)
	}
	return req
}

// refusedFor returns the reason of the last op_denied since n events.
func (f *fixture) refusedFor(n int) string {
	f.ev.mu.Lock()
	defer f.ev.mu.Unlock()
	for _, e := range f.ev.ev[n:] {
		if e.Event == events.OpDenied {
			r, _ := e.Data["reason"].(string)
			return r
		}
	}
	return ""
}

// TestOwn_ChangePassword covers TESTING 128 on the profile side: the
// bound account changes its own password over TLS by Password Modify (an
// old password, when sent, is checked) or by a replace of userPassword;
// every other case is refused with op_denied and nothing changes.
func TestOwn_ChangePassword(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, fl, fc := changeFixture(t, nil)
	ann, bob := f.key(t, "ann"), f.key(t, "bob")

	// Password Modify with the right old password.
	c := f.boundAs(t, true, "ann", "ann-old-pass")
	res, offered := f.d.ChangePassword(ctx, c, changeOf(listener.OpPasswordModify, "", "ann-old-pass", "ann-new-pass-1"))
	if !offered || res.Code != ldap.LDAPResultSuccess || fl.pw[ann] != "ann-new-pass-1" || fc.profile != "app" {
		t.Fatalf("password modify: offered %v, %v, password %q, profile %q", offered, res, fl.pw[ann], fc.profile)
	}
	// A replace of userPassword: no old password, the bind proved it.
	res, _ = f.d.ChangePassword(ctx, c, changeOf(listener.OpModify, "", "", "ann-new-pass-2"))
	if res.Code != ldap.LDAPResultSuccess || fl.pw[ann] != "ann-new-pass-2" {
		t.Fatalf("replace: %v, password %q", res, fl.pw[ann])
	}
	// The own account named by another of its names.
	res, _ = f.d.ChangePassword(ctx, c, changeOf(listener.OpPasswordModify, "ann@example.org", "", "ann-new-pass-3"))
	if res.Code != ldap.LDAPResultSuccess || fl.pw[ann] != "ann-new-pass-3" {
		t.Fatalf("own identity: %v, password %q", res, fl.pw[ann])
	}

	tlsAnon := listener.NewTLSConn("c-anon", "app", changeAddr)
	client := listener.NewTLSConn("c-client", "app", changeAddr)
	client.SetBound(listener.Bound{Kind: listener.BindClient, Name: "cn=app,ou=services," + ownBase})
	plain := f.boundAs(t, false, "bob", "bob-old-pass")
	cases := []struct {
		name   string
		conn   *listener.Conn
		req    *listener.PasswordChange
		code   int
		reason string
	}{
		{"no TLS", plain, changeOf(listener.OpModify, "", "", "bob-new-pass"), ldap.LDAPResultConfidentialityRequired, changeNoTLS},
		{"another account", c, changeOf(listener.OpPasswordModify, "bob", "", "bob-new-pass"), ldap.LDAPResultInsufficientAccessRights, changeOtherAccount},
		{"an unknown account", c, changeOf(listener.OpPasswordModify, "nobody", "", "bob-new-pass"), ldap.LDAPResultInsufficientAccessRights, changeOtherAccount},
		{"service account", client, changeOf(listener.OpModify, "", "", "bob-new-pass"), ldap.LDAPResultInsufficientAccessRights, changeService},
		{"not bound", tlsAnon, changeOf(listener.OpPasswordModify, "bob", "bob-old-pass", "bob-new-pass"), ldap.LDAPResultInsufficientAccessRights, changeNotBound},
		{"no new password", c, changeOf(listener.OpPasswordModify, "", "", ""), ldap.LDAPResultUnwillingToPerform, changeNoNewPassword},
		{"wrong old password", c, changeOf(listener.OpPasswordModify, "", "not-the-password", "ann-new-pass-4"), ldap.LDAPResultInvalidCredentials, changeWrongPassword},
		{"policy", c, changeOf(listener.OpModify, "", "", "weak"), ldap.LDAPResultConstraintViolation, "policy"},
	}
	for _, tc := range cases {
		n := f.ev.count()
		calls := fc.count()
		res, offered := f.d.ChangePassword(ctx, tc.conn, tc.req)
		if !offered || res.Code != tc.code || f.refusedFor(n) != tc.reason {
			t.Errorf("%s: offered %v, %v, reason %q", tc.name, offered, res, f.refusedFor(n))
		}
		if tc.reason != "policy" && fc.count() != calls {
			t.Errorf("%s: the change was made", tc.name)
		}
	}
	if fl.pw[ann] != "ann-new-pass-3" || fl.pw[bob] != "bob-old-pass" {
		t.Fatalf("a refused change changed a password: ann %q, bob %q", fl.pw[ann], fl.pw[bob])
	}
	n := f.ev.count()
	if res, _ := f.d.ChangePassword(ctx, c, changeOf(listener.OpModify, "", "", "weak")); !strings.Contains(res.Diagnostic, "min_length") || !strings.Contains(res.Diagnostic, "require_digit") {
		t.Errorf("policy diagnostic = %q", res.Diagnostic)
	}
	if ev := f.ev.last(events.OpDenied); ev == nil || ev.Data["op"] != listener.OpModify || f.refusedFor(n) != "policy" {
		t.Errorf("op_denied = %+v", ev)
	}
}

// TestOwn_ChangePasswordState: an account that lost access, has no own
// password, or sits behind a locked store changes nothing.
func TestOwn_ChangePasswordState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, fl, fc := changeFixture(t, nil)
	c := f.boundAs(t, true, "ann", "ann-old-pass")

	// cid is disabled: a connection that bound before keeps no right.
	cid := listener.NewTLSConn("c-cid", "app", changeAddr)
	cid.SetBound(listener.Bound{Kind: listener.BindUser, Name: "cid", Key: f.key(t, "cid"), PasswordSet: changeSet})
	fl.pw[f.key(t, "cid")] = "cid-old-pass"
	n := f.ev.count()
	if res, _ := f.d.ChangePassword(ctx, cid, changeOf(listener.OpModify, "", "", "cid-new-pass")); res.Code != ldap.LDAPResultInsufficientAccessRights || f.refusedFor(n) != changeNoAccess {
		t.Errorf("disabled account: %v, reason %q", res, f.refusedFor(n))
	}
	// An account without an own password (moved, not captured yet).
	delete(fl.pw, f.key(t, "ann"))
	n = f.ev.count()
	if res, _ := f.d.ChangePassword(ctx, c, changeOf(listener.OpModify, "", "", "ann-new-pass")); res.Code != ldap.LDAPResultUnwillingToPerform || f.refusedFor(n) != changeNoPassword {
		t.Errorf("no own password: %v, reason %q", res, f.refusedFor(n))
	}
	fl.pw[f.key(t, "ann")] = "ann-old-pass"
	// A locked store.
	f.d.o.Store = storeState(true)
	if res, _ := f.d.ChangePassword(ctx, c, changeOf(listener.OpModify, "", "", "ann-new-pass")); res.Code != ldap.LDAPResultUnavailable {
		t.Errorf("locked store: %v", res)
	}
	if fc.count() != 0 {
		t.Fatalf("changes made: %d", fc.count())
	}
}

// TestOwn_ChangePasswordNotOffered: without the setting, in a profile
// with 2FA and outside the own passwords the change is a write as before.
func TestOwn_ChangePasswordNotOffered(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, fl := ownFixture(t, nil)
	fl.pw[f.key(t, "ann")] = "ann-old-pass"
	c := f.boundAs(t, true, "ann", "ann-old-pass")
	if _, offered := f.d.ChangePassword(ctx, c, changeOf(listener.OpModify, "", "", "ann-new-pass")); offered {
		t.Error("offered without directory.local.ldap_password_change")
	}

	// A profile with 2FA offers the change only to refuse it.
	f2, fl2, fc := changeFixture(t, func(p *config.Profile) { p.SecondFactor = "totp" })
	fl2.code[f2.key(t, "ann")] = "123456"
	c2 := f2.boundAs(t, true, "ann", "ann-old-pass123456")
	n := f2.ev.count()
	if res, offered := f2.d.ChangePassword(ctx, c2, changeOf(listener.OpModify, "", "", "ann-new-pass")); !offered || res.Code != ldap.LDAPResultUnwillingToPerform || f2.refusedFor(n) != changeTOTP || fc.count() != 0 {
		t.Errorf("2FA profile: offered %v, %v, reason %q, changes %d", offered, res, f2.refusedFor(n), fc.count())
	}

	// A profile that checks passwords in the directory.
	f3 := newFixture(t, nil)
	if _, offered := f3.d.ChangePassword(ctx, boundZeroConn(), changeOf(listener.OpModify, "", "", "new-pass")); offered {
		t.Error("offered by a directory profile")
	}
}

// TestOwn_ChangePasswordOldLimited: a wrong old password counts as a
// failed bind of the account: once the account is locked, the right old
// password and a bind are refused alike.
func TestOwn_ChangePasswordOldLimited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, fl, fc := changeFixture(t, nil)
	f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) {
		c.NegativeCacheTTL = 0
		c.Account.MaxFailures = 2
		c.IP.MaxFailures = 1000
	})
	c := f.boundAs(t, true, "ann", "ann-old-pass")
	for range 2 {
		if res, _ := f.d.ChangePassword(ctx, c, changeOf(listener.OpPasswordModify, "", "wrong-old-pass", "ann-new-pass")); res.Code != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("wrong old password: %v", res)
		}
	}
	n := f.ev.count()
	if res, _ := f.d.ChangePassword(ctx, c, changeOf(listener.OpPasswordModify, "", "ann-old-pass", "ann-new-pass")); res.Code == ldap.LDAPResultSuccess || f.refusedFor(n) != changeRateLimited {
		t.Fatalf("locked account: %v, reason %q", res, f.refusedFor(n))
	}
	if res := f.d.Bind(ctx, listener.NewTLSConn("c-2", "app", changeAddr), "ann", []byte("ann-old-pass")); res.Code == ldap.LDAPResultSuccess {
		t.Fatal("the account is not locked for a bind")
	}
	if fc.count() != 0 || fl.pw[f.key(t, "ann")] != "ann-old-pass" {
		t.Fatalf("changed behind the limit: %d", fc.count())
	}
}
