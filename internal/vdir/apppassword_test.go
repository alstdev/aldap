package vdir

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

const appPW = "App-password-of-alice-1"

// TestAppPassword_PerProfile covers TESTING 214: a profile with password =
// "per_profile" accepts only the password of the application; the own
// password is a wrong password, and an account without the password of
// the application is refused as without an own password (one
// placeholder, no check).
func TestAppPassword_PerProfile(t *testing.T) {
	f, fl := localFixture(t, func(p *config.Profile) { p.Password = config.PasswordPerProfile })
	alice := f.key(t, "alice.adams")
	fl.pw[alice] = ownPW
	fl.app[alice+"/app"] = appPW
	fl.pw[f.key(t, "bob.brown")] = ownPW
	fl.hashes()

	res, _, reached := f.bindAs(t, "alice.adams", appPW)
	if res.Code != ldap.LDAPResultSuccess || reached {
		t.Fatalf("password of the application: %v reached=%v", res, reached)
	}
	if ev := f.ev.last(events.BindOK); ev.Data["password"] != vault.PasswordApp || ev.Data["via"] != "local" {
		t.Fatalf("bind_ok data = %v", ev.Data)
	}
	if fl.touched[len(fl.touched)-1] != alice+"/app" {
		t.Fatalf("last sign-in not marked: %v", fl.touched)
	}
	if c, d := fl.hashes(); c != 1 || d != 0 {
		t.Fatalf("hash computations: %d checks, %d placeholders", c, d)
	}

	tests := []struct {
		name, bind, pw string
		reason         upstream.Reason
		checks, dummy  int
	}{
		{"own password", "alice.adams", ownPW, upstream.ReasonInvalidPassword, 1, 0},
		{"wrong password", "alice.adams", "not-the-password", upstream.ReasonInvalidPassword, 1, 0},
		{"no password of the application", "bob.brown", ownPW, upstream.ReasonNoAppPassword, 0, 1},
		{"unknown account", "nobody", appPW, upstream.ReasonUnknownAccount, 0, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, reason, reached := f.bindAs(t, tc.bind, tc.pw)
			if res.Code != ldap.LDAPResultInvalidCredentials || reason != string(tc.reason) || reached {
				t.Errorf("result %v, reason %q (want %q), reached=%v", res, reason, tc.reason, reached)
			}
			if c, d := fl.hashes(); c != tc.checks || d != tc.dummy {
				t.Errorf("hash computations: %d checks, %d placeholders; want %d, %d", c, d, tc.checks, tc.dummy)
			}
		})
	}
	if ev := f.ev.last(events.BindFail); ev.Reason != string(upstream.ReasonUnknownAccount) {
		t.Fatalf("last bind_fail = %+v", ev)
	}
}

// TestAppPassword_PerProfileTransition: the transition period concerns
// only the own password, so a profile with password = "per_profile" never
// asks the directory.
func TestAppPassword_PerProfileTransition(t *testing.T) {
	f, fl := localFixture(t, func(p *config.Profile) { p.Password = config.PasswordPerProfile })
	fl.until = time.Now().Add(time.Hour)
	if res, reason, reached := f.bindAs(t, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonNoAppPassword) || reached {
		t.Fatalf("directory password in the transition period: %v %q reached=%v", res, reason, reached)
	}
}

// TestAppPassword_MainOrProfile covers TESTING 215: password =
// "main_or_per_profile" accepts either password and every bind of a
// known account with a password spends two hash computations, whichever
// passwords the account has and whichever matched.
func TestAppPassword_MainOrProfile(t *testing.T) {
	f, fl := localFixture(t, func(p *config.Profile) { p.Password = config.PasswordMainOrProfile })
	alice, bob, dan := f.key(t, "alice.adams"), f.key(t, "bob.brown"), f.key(t, "dan.davis")
	fl.pw[alice] = ownPW
	fl.app[alice+"/app"] = appPW
	fl.pw[bob] = ownPW
	fl.app[dan+"/app"] = appPW
	fl.hashes()
	tests := []struct {
		name, bind, pw string
		ok             bool
		which          string
	}{
		{"both, own password", "alice.adams", ownPW, true, vault.PasswordMain},
		{"both, password of the application", "alice.adams", appPW, true, vault.PasswordApp},
		{"both, wrong", "alice.adams", "not-the-password", false, ""},
		{"own only, own password", "bob.brown", ownPW, true, vault.PasswordMain},
		{"own only, wrong", "bob.brown", appPW, false, ""},
		{"application only, its password", "dan.davis", appPW, true, vault.PasswordApp},
		{"application only, wrong", "dan.davis", ownPW, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, reason, reached := f.bindAs(t, tc.bind, tc.pw)
			if reached {
				t.Fatal("the directory was asked")
			}
			if c, d := fl.hashes(); c+d != 2 {
				t.Errorf("hash computations: %d checks, %d placeholders; want 2 in all", c, d)
			}
			if !tc.ok {
				if res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonInvalidPassword) {
					t.Errorf("result %v, reason %q", res, reason)
				}
				return
			}
			if res.Code != ldap.LDAPResultSuccess {
				t.Fatalf("result %v, reason %q", res, reason)
			}
			if ev := f.ev.last(events.BindOK); ev.Data["password"] != tc.which {
				t.Errorf("bind_ok data = %v, want password %q", ev.Data, tc.which)
			}
		})
	}
	// Every refusal costs what a wrong password costs: two computations,
	// so the time tells an account with a password from neither an
	// account without one nor an unknown name.
	for _, tc := range []struct{ name, bind, reason string }{
		{"neither password", "eve.evans", string(upstream.ReasonNoLocalPassword)},
		{"unknown name", "nobody", string(upstream.ReasonUnknownAccount)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, reason, _ := f.bindAs(t, tc.bind, "not-the-password"); reason != tc.reason {
				t.Fatalf("reason %q, want %q", reason, tc.reason)
			}
			if c, d := fl.hashes(); c+d != 2 {
				t.Errorf("hash computations: %d checks, %d placeholders; want 2", c, d)
			}
		})
	}
}

// TestAppPassword_MainOrProfileTransition: in the transition period an
// account without an own password is still checked by the directory, and
// the password of its application works too.
func TestAppPassword_MainOrProfileTransition(t *testing.T) {
	f, fl := localFixture(t, func(p *config.Profile) { p.Password = config.PasswordMainOrProfile })
	bob := f.key(t, "bob.brown")
	fl.app[bob+"/app"] = appPW
	fl.until = time.Now().Add(time.Hour)
	if res, _, reached := f.bindAs(t, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
		t.Fatalf("directory password: %v reached=%v", res, reached)
	}
	if res, _, reached := f.bindAs(t, "bob.brown", appPW); res.Code != ldap.LDAPResultSuccess || reached {
		t.Fatalf("password of the application: %v reached=%v", res, reached)
	}
	if ev := f.ev.last(events.BindOK); ev.Data["password"] != vault.PasswordApp {
		t.Fatalf("bind_ok data = %v", ev.Data)
	}
}

// TestAppPassword_MainKeepsEvents: a profile with password = "main" adds
// nothing to the events of its binds.
func TestAppPassword_MainKeepsEvents(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	fl.app[f.key(t, "alice.adams")+"/app"] = appPW
	if res, _, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("own password: %v", res)
	}
	if ev := f.ev.last(events.BindOK); ev.Data["password"] != nil {
		t.Fatalf("bind_ok data = %v", ev.Data)
	}
	if _, reason, _ := f.bindAs(t, "alice.adams", appPW); reason != string(upstream.ReasonInvalidPassword) {
		t.Fatalf("password of the application in a main profile: %q", reason)
	}
}

// TestAppPassword_TOTP: the code of second_factor follows any password of
// the profile.
func TestAppPassword_TOTP(t *testing.T) {
	f, fl := localFixture(t, func(p *config.Profile) {
		p.Password = config.PasswordPerProfile
		p.SecondFactor = "totp"
	})
	alice := f.key(t, "alice.adams")
	fl.app[alice+"/app"] = appPW
	fl.code[alice] = "123456"
	if res, _, _ := f.bindAs(t, "alice.adams", appPW+"123456"); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("password of the application with the code: %v", res)
	}
	if _, reason, _ := f.bindAs(t, "alice.adams", appPW+"654321"); reason != string(upstream.ReasonTOTPInvalid) {
		t.Fatalf("wrong code: %q", reason)
	}
}

// TestAppPassword_NoChangeOverLDAP: a profile with password =
// "per_profile" refuses a change of the own password over LDAP
// (SPEC §31.3).
func TestAppPassword_NoChangeOverLDAP(t *testing.T) {
	t.Parallel()
	f, fl, fc := changeFixture(t, func(p *config.Profile) { p.Password = config.PasswordPerProfile })
	fl.app[f.key(t, "ann")+"/"+f.d.rules.Name] = appPW
	c := f.boundAs(t, true, "ann", appPW)
	n := f.ev.count()
	res, offered := f.d.ChangePassword(context.Background(), c, changeOf(listener.OpModify, "", "", "ann-new-pass"))
	if !offered || res.Code != ldap.LDAPResultUnwillingToPerform || f.refusedFor(n) != changeAppPassword || fc.count() != 0 {
		t.Fatalf("offered %v, %v, reason %q, changes %d", offered, res, f.refusedFor(n), fc.count())
	}
}

// TestAppPassword_MainOrProfileLockedOtherName: in a main_or_per_profile
// profile a bind under the UPN of an account locked under its account name
// waits as long as an unknown name, whose refusal costs two placeholders.
func TestAppPassword_MainOrProfileLockedOtherName(t *testing.T) {
	f, fl := localFixture(t, func(p *config.Profile) { p.Password = config.PasswordMainOrProfile })
	g, sl := localGuard(t, f)
	f.setAttr(t, aliceDN, "userPrincipalName", "a.adams@test.aldap")
	f.resync(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	fl.cost = 40 * time.Millisecond
	g.Limiter().LockAccount("alice.adams", time.Now().Add(time.Hour), ratelimit.SourceAPI)
	fl.hashes()
	sl.take()
	if res, _, blocked := f.bindFrom("192.0.2.30", "a.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultInvalidCredentials || blocked != ratelimit.ReasonAccountLocked {
		t.Fatalf("locked account under another name: %v %q", res, blocked)
	}
	locked := sl.take()
	if c, d := fl.hashes(); c != 0 || d != 0 {
		t.Fatalf("%d checks, %d placeholders; want no hash", c, d)
	}
	if res, failed, _ := f.bindFrom("198.51.100.30", "z.zorro@test.aldap", ownPW); res.Code != ldap.LDAPResultInvalidCredentials || failed != string(upstream.ReasonUnknownAccount) {
		t.Fatalf("unknown name: %v %q", res, failed)
	}
	if c, d := fl.hashes(); c != 0 || d != 2 {
		t.Fatalf("unknown name: %d checks, %d placeholders; want 2", c, d)
	}
	if unknown := sl.take(); locked != unknown || locked < 2*fl.cost {
		t.Fatalf("waits: locked account %s, unknown name %s", locked, unknown)
	}
}
