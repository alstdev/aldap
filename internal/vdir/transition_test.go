package vdir

import (
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/upstream"
)

// pageFixture is localFixture in a running transition period while the
// user page takes the password of the directory (SPEC §35.7); alice has
// 2FA with the codes 111111 to 333333 of the steps 1 to 3.
func pageFixture(t *testing.T, muts ...func(p *config.Profile)) (*fixture, *fakeLocal, *fakeCodes) {
	t.Helper()
	f, fl := localFixture(t, muts...)
	fl.until = time.Now().Add(time.Hour)
	fc := &fakeCodes{steps: map[string]map[string]uint64{}, last: map[string]uint64{}}
	alice := f.key(t, "alice.adams")
	fc.steps[alice] = map[string]uint64{"111111": 1, "222222": 2, "333333": 3}
	fl.code[alice] = "333333"
	f.d.o.Codes = fc
	f.d.o.Local.DirectoryPage = func() bool { return true }
	return f, fl, fc
}

// TestTransition_PerProfile covers TESTING 396: until the end of the
// transition period an account without the password of the application
// signs in with the password of the directory, by one bind; with one,
// only with it; after the period, with neither.
func TestTransition_PerProfile(t *testing.T) {
	f, fl, _ := pageFixture(t, func(p *config.Profile) { p.Password = config.PasswordPerProfile })
	alice := f.key(t, "alice.adams")
	// The own password opens the page, not this application.
	fl.pw[alice] = ownPW
	before := f.userBinds()
	if res, reason, _ := f.bindAs(t, "alice.adams", alicePW); res.Code != ldap.LDAPResultSuccess || f.userBinds()-before != 1 {
		t.Fatalf("password of the directory: %v %q, %d binds", res, reason, f.userBinds()-before)
	}
	if ev := f.ev.last(events.BindOK); ev.Data["via"] != "directory" || ev.Data["password"] != nil {
		t.Errorf("bind_ok data = %v", ev.Data)
	}
	if res, reason, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("own password: %v %q", res, reason)
	}
	fl.app[alice+"/app"] = appPW
	before = f.userBinds()
	if res, reason, _ := f.bindAs(t, "alice.adams", alicePW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonInvalidPassword) {
		t.Errorf("password of the directory beside one of the application: %v %q", res, reason)
	}
	if res, reason, _ := f.bindAs(t, "alice.adams", appPW); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("password of the application: %v %q", res, reason)
	}
	delete(fl.app, alice+"/app")
	fl.until = time.Now().Add(-time.Minute)
	if res, reason, _ := f.bindAs(t, "alice.adams", alicePW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonNoAppPassword) {
		t.Errorf("after the period: %v %q", res, reason)
	}
	if n := f.userBinds() - before; n != 0 {
		t.Errorf("the directory saw %d binds of an account that signs in here", n)
	}
}

// TestTransition_Code covers TESTING 397: in a profile with 2FA the
// password of the directory goes with a code, which is checked first and
// used up once; the window of totp_reuse_window does not apply, and
// nothing derived from the password is kept.
func TestTransition_Code(t *testing.T) {
	for _, mode := range []string{config.PasswordMain, config.PasswordPerProfile, config.PasswordMainOrProfile} {
		t.Run(mode, func(t *testing.T) {
			f, fl, _ := pageFixture(t, func(p *config.Profile) {
				p.Password, p.SecondFactor, p.TOTPReuseWindow = mode, config.SecondFactorTOTP, config.Duration(10*time.Minute)
			})
			alice := f.key(t, "alice.adams")
			for _, s := range []struct {
				name, bind, pw string
				reason         upstream.Reason // "" = success
				sent           int64
			}{
				{"no code", "alice.adams", alicePW, upstream.ReasonTOTPInvalid, 0},
				{"wrong code", "alice.adams", alicePW + "999999", upstream.ReasonTOTPInvalid, 0},
				{"wrong password keeps the code", "alice.adams", "not-her-pass111111", upstream.ReasonInvalidPassword, 1},
				{"both right", "alice.adams", alicePW + "111111", "", 1},
				{"the code again", "alice.adams", alicePW + "111111", upstream.ReasonTOTPReplayed, 0},
				{"with the separator", "alice.adams", alicePW + "@222222", "", 1},
				{"2FA not connected", "bob.brown", "bob.brown-pass111111", upstream.ReasonTOTPNotEnrolled, 0},
			} {
				before := f.userBinds()
				res, reason, _ := f.bindAs(t, s.bind, s.pw)
				if (res.Code == ldap.LDAPResultSuccess) != (s.reason == "") || reason != string(s.reason) || f.userBinds()-before != s.sent {
					t.Errorf("%s: %v %q, %d binds; want %q, %d", s.name, res, reason, f.userBinds()-before, s.reason, s.sent)
				}
			}
			if fl.bound != "" || fl.window != 0 {
				t.Errorf("a window of the code was bound to the password: %q %v", fl.bound, fl.window)
			}
			// The guard knows only the code, unless the name has a password here.
			if a, b := f.d.guardHash("alice.adams", []byte(alicePW+"333333")), f.d.guardHash("alice.adams", []byte("another-password333333")); a != b {
				t.Error("the guard keeps a value derived from the password of the directory")
			}
			fl.pw[alice], fl.app[alice+"/app"] = ownPW, appPW
			if a, b := f.d.guardHash("alice.adams", []byte(ownPW+"333333")), f.d.guardHash("alice.adams", []byte("another-password333333")); a == b {
				t.Error("the guard does not tell two own passwords apart")
			}
			before := f.userBinds()
			if res, reason, _ := f.bindAs(t, "alice.adams", alicePW+"333333"); res.Code != ldap.LDAPResultInvalidCredentials || f.userBinds() != before {
				t.Errorf("the password of the directory beside one of ALDAP: %v %q", res, reason)
			}
		})
	}
}

// TestTransition_OwnPage covers the unchanged rules of [web.portal]
// password = "aldap": a profile with 2FA never takes the password of the
// directory, in its transition period either (SPEC §35.2).
func TestTransition_OwnPage(t *testing.T) {
	for _, mode := range []string{config.PasswordMain, config.PasswordMainOrProfile, config.PasswordPerProfile} {
		f, _, fc := pageFixture(t, func(p *config.Profile) { p.Password, p.SecondFactor = mode, config.SecondFactorTOTP })
		f.d.o.Local.DirectoryPage = func() bool { return false }
		before := f.userBinds()
		for _, pw := range []string{alicePW + "111111", alicePW + "@111111", alicePW} {
			if res, reason, _ := f.bindAs(t, "alice.adams", pw); res.Code != ldap.LDAPResultInvalidCredentials {
				t.Errorf("%s: %q accepted: %v %q", mode, pw, res, reason)
			}
		}
		if f.userBinds() != before || fc.looks != 0 {
			t.Errorf("%s: %d binds, %d codes looked at", mode, f.userBinds()-before, fc.looks)
		}
	}
}
