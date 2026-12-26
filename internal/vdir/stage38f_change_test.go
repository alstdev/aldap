package vdir

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/listener"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// TestStage38f_ChangeOfTheBoundAccount: a change over LDAP is of the
// account the connection was opened as, whoever has its name now, and only
// while an application would accept the password that opened it and nothing
// asks for a 2FA code. Nothing is computed or counted for a refused one.
func TestStage38f_ChangeOfTheBoundAccount(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		do     func(f *fixture, fc *fakeChange, c *listener.Conn, key string)
		code   int
		reason string
	}{
		"as it was opened": {func(*fixture, *fakeChange, *listener.Conn, string) {}, ldap.LDAPResultSuccess, ""},
		"the name is of another person": {func(_ *fixture, _ *fakeChange, c *listener.Conn, _ string) {
			b := c.Bound()
			b.Name = "bob"
			c.SetBound(b)
		}, ldap.LDAPResultSuccess, ""},
		"no such account any more": {func(_ *fixture, _ *fakeChange, c *listener.Conn, _ string) {
			b := c.Bound()
			b.Key = "gone"
			c.SetBound(b)
		}, ldap.LDAPResultInsufficientAccessRights, changeNotBound},
		"an account without a key": {func(_ *fixture, _ *fakeChange, c *listener.Conn, _ string) {
			b := c.Bound()
			b.Key = ""
			c.SetBound(b)
		}, ldap.LDAPResultInsufficientAccessRights, changeNotBound},
		"another password since": {func(_ *fixture, fc *fakeChange, _ *listener.Conn, key string) {
			fc.set[key] = changeSet.Add(time.Hour)
		}, ldap.LDAPResultInsufficientAccessRights, changeOtherPassword},
		"another password at the last moment": {func(_ *fixture, fc *fakeChange, _ *listener.Conn, _ string) {
			fc.meanwhile = true
		}, ldap.LDAPResultInsufficientAccessRights, changeOtherPassword},
		"opened without an own password": {func(_ *fixture, _ *fakeChange, c *listener.Conn, key string) {
			c.PasswordChanged(key, changeSet, time.Time{})
		}, ldap.LDAPResultInsufficientAccessRights, changeOtherPassword},
		"nobody knows either password": {func(_ *fixture, fc *fakeChange, c *listener.Conn, key string) {
			c.PasswordChanged(key, changeSet, time.Time{})
			fc.set[key] = time.Time{}
		}, ldap.LDAPResultInsufficientAccessRights, changeOtherPassword},
		"a role or 2FA": {func(_ *fixture, fc *fakeChange, _ *listener.Conn, key string) {
			fc.code[key] = true
		}, ldap.LDAPResultUnwillingToPerform, changeTOTP},
		"nobody can tell the role": {func(_ *fixture, fc *fakeChange, _ *listener.Conn, _ string) {
			fc.codeErr = errors.New("the selection cannot be read")
		}, ldap.LDAPResultUnavailable, ""},
		"expired": {func(f *fixture, _ *fakeChange, _ *listener.Conn, key string) {
			f.d.o.Local.Expired = func(k, kind string) bool { return k == key && kind == vault.AgeMain }
		}, ldap.LDAPResultUnwillingToPerform, string(upstream.ReasonPasswordExpired)},
		"must be changed": {func(f *fixture, _ *fakeChange, _ *listener.Conn, key string) {
			f.d.o.Local.MustChange = func(k, kind string) bool { return k == key && kind == vault.AgeMain }
		}, ldap.LDAPResultUnwillingToPerform, string(upstream.ReasonMustChange)},
		"locked for inactivity": {func(f *fixture, _ *fakeChange, _ *listener.Conn, key string) {
			in := newFakeInactive()
			in.lock(key, "")
			f.d.o.Inactive = in
		}, ldap.LDAPResultInsufficientAccessRights, changeNoAccess},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, fl, fc := changeFixture(t, nil)
			ann, bob := f.key(t, "ann"), f.key(t, "bob")
			c := f.boundAs(t, true, "ann", "ann-old-pass")
			tt.do(f, fc, c, ann)
			n, checks := f.ev.count(), fl.checks
			// The old password is named: it is not even compared when the
			// change is refused.
			res, offered := f.d.ChangePassword(context.Background(), c, changeOf(listener.OpPasswordModify, "", "ann-old-pass", "ann-new-pass"))
			if !offered || res.Code != tt.code || f.refusedFor(n) != tt.reason {
				t.Errorf("offered %v, %v, reason %q, want %d %q", offered, res, f.refusedFor(n), tt.code, tt.reason)
			}
			want := "ann-old-pass"
			if tt.code == ldap.LDAPResultSuccess {
				want = "ann-new-pass"
			} else if fl.checks != checks && !fc.meanwhile {
				t.Error("a hash was computed for a refused change")
			}
			if fl.pw[ann] != want || fl.pw[bob] != "bob-old-pass" {
				t.Errorf("passwords: ann %q, want %q; bob %q", fl.pw[ann], want, fl.pw[bob])
			}
		})
	}
}

// laterPasswords sets another password of the account while the bind
// checks the one it was sent.
type laterPasswords struct {
	*fakeLocal
	fc *fakeChange
}

func (l laterPasswords) Check(ctx context.Context, key string, password []byte) (vault.Outcome, error) {
	out, err := l.fakeLocal.Check(ctx, key, password)
	l.fc.mu.Lock()
	defer l.fc.mu.Unlock()
	l.fc.set[key] = changeSet.Add(time.Hour)
	return out, err
}

// TestStage38f_ChangeAfterASetDuringTheBind: a password set while a bind
// with the former one is checked counts as another one, and the connection
// has the time of its own password after a bind and after a change.
func TestStage38f_ChangeAfterASetDuringTheBind(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, fl, fc := changeFixture(t, nil)
	key := f.key(t, "ann")
	c := f.boundAs(t, true, "ann", "ann-old-pass")
	if b := c.Bound(); b.Key != key || !b.PasswordSet.Equal(changeSet) {
		t.Fatalf("after a bind: %+v", b)
	}
	if res, _ := f.d.ChangePassword(ctx, c, changeOf(listener.OpModify, "", "", "ann-new-pass")); res.Code != ldap.LDAPResultSuccess || !c.Bound().PasswordSet.Equal(fc.SetAt(key)) {
		t.Fatalf("after a change: %v, %+v", res, c.Bound())
	}
	delete(fc.set, key)
	f.d.o.Local.Passwords = laterPasswords{fl, fc}
	c = f.boundAs(t, true, "ann", "ann-new-pass")
	n := f.ev.count()
	if res, _ := f.d.ChangePassword(ctx, c, changeOf(listener.OpModify, "", "", "ann-third-pass")); res.Code != ldap.LDAPResultInsufficientAccessRights || f.refusedFor(n) != changeOtherPassword {
		t.Errorf("a password set during the bind: %v, %q", res, f.refusedFor(n))
	}
}
