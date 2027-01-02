package vdir

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/store"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// fakeLocal is an in-memory OwnPasswords: the flow of the bind is under
// test here, the hashes and the codes in internal/vault.
type fakeLocal struct {
	mu      sync.Mutex
	pw      map[string]string // account key → own password
	app     map[string]string // account key + "/" + profile → password of the application
	touched []string          // TouchApp calls: key + "/" + profile
	code    map[string]string // account key → the code that is accepted
	until   time.Time         // end of the transition period
	err     error             // answers every call when set
	checks  int               // hash computations for a stored password
	dummies int               // placeholder hash computations
	cost    time.Duration     // what DummyCost answers and a hash takes
	clock   *sleeps           // the clock a hash moves; nil: none
	scope   string            // arguments of the last code check
	bound   string
	window  time.Duration
}

// spend moves the clock by one hash. l.mu must be held.
func (l *fakeLocal) spend() {
	if l.clock != nil {
		l.clock.sleep(context.Background(), l.cost)
	}
}

func (l *fakeLocal) Check(_ context.Context, key string, password []byte) (vault.Outcome, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return vault.Wrong, l.err
	}
	want, ok := l.pw[key]
	if !ok {
		return vault.NoPassword, nil
	}
	l.checks++
	l.spend()
	if want != string(password) {
		return vault.Wrong, nil
	}
	return vault.OK, nil
}

func (l *fakeLocal) Dummy(context.Context, []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	l.dummies++
	l.spend()
	return nil
}

func (l *fakeLocal) DummyCost(int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cost
}

func (l *fakeLocal) Has(key string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.pw[key]
	return ok, l.err
}

func (l *fakeLocal) TOTPEnrolled(key string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.code[key]
	return ok, l.err
}

func (l *fakeLocal) CheckTOTPReuse(key, scope string, bound []byte, code string, window time.Duration) (vault.CodeState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scope, l.bound, l.window = scope, string(bound), window
	want, ok := l.code[key]
	if !ok {
		return vault.CodeWrong, vault.ErrNotFound
	}
	switch code {
	case want:
		return vault.CodeGood, l.err
	case neighborCode:
		return vault.CodeNeighbor, l.err
	}
	return vault.CodeWrong, l.err
}

func (l *fakeLocal) HasApp(key, profile string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.app[key+"/"+profile]
	return ok, l.err
}

func (l *fakeLocal) CheckApp(_ context.Context, key, profile string, password []byte) (vault.Outcome, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return vault.Wrong, l.err
	}
	want, ok := l.app[key+"/"+profile]
	if !ok {
		return vault.NoPassword, nil
	}
	l.checks++
	l.spend()
	if want != string(password) {
		return vault.Wrong, nil
	}
	return vault.OK, nil
}

// CheckMainOrApp spends two computations like the vault: a placeholder
// for a password the account does not have.
func (l *fakeLocal) CheckMainOrApp(ctx context.Context, key, profile string, password []byte) (main, app vault.Outcome, err error) {
	main, err = l.Check(ctx, key, password)
	if err != nil {
		return vault.Wrong, vault.Wrong, err
	}
	if main == vault.NoPassword {
		_ = l.Dummy(ctx, password) // l.err answered Check
	}
	app, err = l.CheckApp(ctx, key, profile, password)
	if err != nil {
		return vault.Wrong, vault.Wrong, err
	}
	if app == vault.NoPassword {
		_ = l.Dummy(ctx, password) // l.err answered CheckApp
	}
	return main, app, nil
}

func (l *fakeLocal) TouchApp(key, profile string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.touched = append(l.touched, key+"/"+profile)
}

// hashes returns the hash computations since the last call.
func (l *fakeLocal) hashes() (checks, dummies int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	checks, dummies = l.checks, l.dummies
	l.checks, l.dummies = 0, 0
	return checks, dummies
}

// localFixture is an auth = "local" profile in vault mode with a synced
// copy and an open store.
func localFixture(t *testing.T, muts ...func(p *config.Profile)) (*fixture, *fakeLocal) {
	t.Helper()
	f := accessFixture(t, false, append([]func(p *config.Profile){func(p *config.Profile) { p.Auth = "local" }}, muts...)...)
	fl := &fakeLocal{pw: map[string]string{}, app: map[string]string{}, code: map[string]string{}}
	f.d.o.Store = storeState(false)
	f.d.o.Local = &LocalOptions{Passwords: fl, Transition: func() time.Time {
		fl.mu.Lock()
		defer fl.mu.Unlock()
		return fl.until
	}}
	return f, fl
}

// key returns the account key of a user of the copy.
func (f *fixture) key(t *testing.T, sam string) string {
	t.Helper()
	rd, err := f.d.replicaData()
	if err != nil {
		t.Fatal(err)
	}
	u := f.d.accountNamed(rd, &rd.people, sam, profile.BindName{Form: profile.FormAccount, Account: sam})
	if u == nil {
		t.Fatalf("no account %s in the copy", sam)
	}
	return u.acct.Key()
}

// upstreamCalls counts what the test directory saw.
func (f *fixture) upstreamCalls() (binds, searches int64) {
	c := f.dc.Calls()
	return c.Binds, c.Searches
}

const ownPW = "Own-password-of-alice-1"

// TestLocal_BindForms covers TESTING 71: an own password is accepted for
// every form of the name and the upstream is not asked.
func TestLocal_BindForms(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	binds, searches := f.upstreamCalls()
	for _, name := range []string{"alice.adams@test.aldap", "ALICE.ADAMS@TEST.ALDAP", `TEST\alice.adams`, "alice.adams", "Alice.Adams",
		"cn=alice.adams," + usersDN, "CN=Alice.Adams, " + usersDN} {
		res, _, _ := f.bindAs(t, name, ownPW)
		if res.Code != ldap.LDAPResultSuccess {
			t.Errorf("%s: %v", name, res)
			continue
		}
		ev := f.ev.last(events.BindOK)
		if ev.Data["via"] != "local" || ev.Data["upstream_dn"] != aliceUp {
			t.Errorf("%s: bind_ok data = %v", name, ev.Data)
		}
	}
	// The password of the directory is not ALDAP's.
	if res, reason, _ := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonInvalidPassword) {
		t.Errorf("directory password: %v %q", res, reason)
	}
	// A real directory DN is not a name of the virtual tree.
	if res, reason, _ := f.bindAs(t, aliceUp, ownPW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) {
		t.Errorf("upstream DN: %v %q", res, reason)
	}
	if b, s := f.upstreamCalls(); b != binds || s != searches {
		t.Fatalf("the upstream was asked: binds %d→%d, searches %d→%d", binds, b, searches, s)
	}
}

// TestLocal_ImplicitUPN: an account whose userPrincipalName differs from
// sAMAccountName@domain is found by both; the explicit one wins.
func TestLocal_ImplicitUPN(t *testing.T) {
	f, fl := localFixture(t)
	f.setAttr(t, aliceUp, "userPrincipalName", "a.adams@corp.example.org")
	f.resync(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	for _, name := range []string{"a.adams@corp.example.org", "alice.adams@test.aldap"} {
		if res, reason, _ := f.bindAs(t, name, ownPW); res.Code != ldap.LDAPResultSuccess {
			t.Errorf("%s: %v %q", name, res, reason)
		}
	}
	for _, name := range []string{"alice.adams@other.example.org", "a.adams@test.aldap", "@test.aldap"} {
		if res, reason, _ := f.bindAs(t, name, ownPW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) {
			t.Errorf("%s: %v %q", name, res, reason)
		}
	}
	// Bob's explicit UPN is Alice's implicit one: the explicit one wins.
	f.setAttr(t, "CN=Bob Brown,OU=Office,DC=test,DC=aldap", "userPrincipalName", "alice.adams@test.aldap")
	f.resync(t)
	fl.pw[f.key(t, "bob.brown")] = "Own-password-of-bob-22"
	if res, _, _ := f.bindAs(t, "alice.adams@test.aldap", "Own-password-of-bob-22"); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("explicit UPN: %v", res)
	}
	if res, _, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("implicit UPN shadowed by an explicit one: %v", res)
	}
}

// TestLocal_RefusalsCostOneHash covers TESTING 72: a wrong password and
// an unknown account get the same answer, and every refusal after the
// lookup costs exactly one hash computation, whatever the reason.
func TestLocal_RefusalsCostOneHash(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	fl.pw[f.key(t, "carol.clark")] = ownPW // disabled in the directory
	fl.pw[f.key(t, "dan.davis")] = ownPW
	f.d.o.Blocks = newFakeBlocks("CN=Dan Davis,OU=Office,DC=test,DC=aldap")
	fl.hashes()
	tests := []struct {
		name, bind, pw string
		reason         upstream.Reason
		checks, dummy  int
	}{
		{"wrong password", "alice.adams", "not-the-password", upstream.ReasonInvalidPassword, 1, 0},
		{"unknown account", "nobody", ownPW, upstream.ReasonUnknownAccount, 0, 1},
		{"unknown UPN", "nobody@test.aldap", ownPW, upstream.ReasonUnknownAccount, 0, 1},
		{"unknown virtual DN", "cn=nobody," + usersDN, ownPW, upstream.ReasonUnknownAccount, 0, 1},
		{"no own password", "bob.brown", "bob.brown-pass", upstream.ReasonNoLocalPassword, 0, 1},
		{"disabled", "carol.clark", ownPW, upstream.ReasonDisabled, 0, 1},
		{"ALDAP block", "dan.davis", ownPW, upstream.ReasonBlockedLocal, 0, 1},
	}
	binds, searches := f.upstreamCalls()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, reason, _ := f.bindAs(t, tc.bind, tc.pw)
			if res.Code != ldap.LDAPResultInvalidCredentials || res.Diagnostic != "" {
				t.Errorf("result = %v", res)
			}
			if reason != string(tc.reason) {
				t.Errorf("reason = %q, want %q", reason, tc.reason)
			}
			if c, d := fl.hashes(); c != tc.checks || d != tc.dummy {
				t.Errorf("hash computations: %d checks, %d placeholders; want %d, %d", c, d, tc.checks, tc.dummy)
			}
		})
	}
	if b, s := f.upstreamCalls(); b != binds || s != searches {
		t.Fatalf("the upstream was asked: binds %d→%d, searches %d→%d", binds, b, searches, s)
	}
}

// TestLocal_AccessState covers the own-password side of TESTING 64-66:
// the state of the copy decides without the directory, and a temporary
// lockout of the directory does not block an own password.
func TestLocal_AccessState(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	f.setAttr(t, aliceUp, "lockoutTime", strconv.FormatInt(dirstate.ToFileTime(time.Now()), 10))
	f.resync(t)
	if res, reason, reached := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess || reached {
		t.Fatalf("locked out in the directory: %v %q reached=%v", res, reason, reached)
	}
	f.d.o.Access.RespectLockout = true
	f.resync(t)
	if _, reason, _ := f.bindAs(t, "alice.adams", ownPW); reason != string(upstream.ReasonLockedInAD) {
		t.Fatalf("respect_lockout: %q", reason)
	}
	f.d.o.Access.RespectLockout = false
	f.setAttr(t, aliceUp, "lockoutTime", "0")
	end := time.Now().Add(time.Hour)
	f.setAttr(t, aliceUp, "accountExpires", strconv.FormatInt(dirstate.ToFileTime(end), 10))
	f.resync(t)
	if res, _, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("before the end: %v", res)
	}
	f.d.now = func() time.Time { return end.Add(time.Second) }
	if _, reason, reached := f.bindAs(t, "alice.adams", ownPW); reason != string(upstream.ReasonExpired) || reached {
		t.Fatalf("after the end: %q reached=%v", reason, reached)
	}
}

// TestLocal_Transition covers TESTING 74: in the transition period an
// account without an own password is checked by the directory, one with
// an own password only by ALDAP; after the date nobody reaches the
// directory.
func TestLocal_Transition(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	fl.until = time.Now().Add(time.Hour)

	res, _, reached := f.bindAs(t, "bob.brown@test.aldap", "bob.brown-pass")
	if res.Code != ldap.LDAPResultSuccess || !reached {
		t.Fatalf("directory password in the transition period: %v reached=%v", res, reached)
	}
	if ev := f.ev.last(events.BindOK); ev.Data["via"] != "directory" {
		t.Fatalf("bind_ok data = %v", ev.Data)
	}
	if _, reason, reached := f.bindAs(t, "bob.brown", "wrong"); reason != string(upstream.ReasonInvalidPassword) || !reached {
		t.Fatalf("wrong directory password: %q reached=%v", reason, reached)
	}
	// An own password excludes the directory's.
	if res, reason, reached := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonInvalidPassword) || reached {
		t.Fatalf("directory password of an account with an own one: %v %q reached=%v", res, reason, reached)
	}
	if res, _, reached := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess || reached {
		t.Fatalf("own password: %v reached=%v", res, reached)
	}
	// The state of the copy applies before the directory is asked.
	if _, reason, reached := f.bindAs(t, "carol.clark", "carol.clark-pass"); reason != string(upstream.ReasonDisabled) || reached {
		t.Fatalf("disabled account in the transition period: %q reached=%v", reason, reached)
	}

	fl.mu.Lock()
	fl.until = time.Now().Add(-time.Second)
	fl.mu.Unlock()
	if res, reason, reached := f.bindAs(t, "bob.brown@test.aldap", "bob.brown-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonNoLocalPassword) || reached {
		t.Fatalf("after the date: %v %q reached=%v", res, reason, reached)
	}
	fl.mu.Lock()
	fl.until = time.Time{}
	fl.mu.Unlock()
	if _, reason, reached := f.bindAs(t, "bob.brown", "bob.brown-pass"); reason != string(upstream.ReasonNoLocalPassword) || reached {
		t.Fatalf("no transition period: %q reached=%v", reason, reached)
	}
}

// TestLocal_UpstreamDown: without the directory an own password still
// works; an account without one cannot sign in (SPEC §18.2).
func TestLocal_UpstreamDown(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	fl.until = time.Now().Add(time.Hour)
	f.dc.Stop()
	if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("own password without the upstream: %v %q", res, reason)
	}
	res, reason, _ := f.bindAs(t, "bob.brown", "bob.brown-pass")
	if res.Code != ldap.LDAPResultUnavailable || reason != string(upstream.ReasonUpstreamError) {
		t.Fatalf("directory password without the upstream: %v %q", res, reason)
	}
}

// TestLocal_TOTP covers the bind side of TESTING 80: the password and the
// code in one string.
func TestLocal_TOTP(t *testing.T) {
	f, fl := localFixture(t, func(p *config.Profile) {
		p.SecondFactor = "totp"
		p.TOTPReuseWindow = config.Duration(5 * time.Minute)
	})
	alice := f.key(t, "alice.adams")
	fl.pw[alice], fl.code[alice] = ownPW, "123456"
	fl.pw[f.key(t, "bob.brown")] = ownPW // no 2FA
	fl.until = time.Now().Add(time.Hour)
	fl.hashes()
	tests := []struct {
		name, bind, pw string
		code           int
		reason         upstream.Reason
		checks, dummy  int
	}{
		{"password and code", "alice.adams", ownPW + "123456", ldap.LDAPResultSuccess, "", 1, 0},
		{"wrong code", "alice.adams", ownPW + "654321", ldap.LDAPResultInvalidCredentials, upstream.ReasonTOTPInvalid, 1, 0},
		{"the code of the 30 seconds before or after", "alice.adams", ownPW + neighborCode, ldap.LDAPResultInvalidCredentials, upstream.ReasonTOTPNeighbor, 1, 0},
		{"password alone", "alice.adams", ownPW, ldap.LDAPResultInvalidCredentials, upstream.ReasonTOTPInvalid, 0, 1},
		{"code alone", "alice.adams", "123456", ldap.LDAPResultInvalidCredentials, upstream.ReasonTOTPInvalid, 0, 1},
		{"wrong password, right code", "alice.adams", "wrong-password123456", ldap.LDAPResultInvalidCredentials, upstream.ReasonInvalidPassword, 1, 0},
		{"account without 2FA", "bob.brown", ownPW + "123456", ldap.LDAPResultInvalidCredentials, upstream.ReasonTOTPNotEnrolled, 0, 1},
		{"account without 2FA, password alone", "bob.brown", ownPW, ldap.LDAPResultInvalidCredentials, upstream.ReasonTOTPNotEnrolled, 0, 1},
		// The transition period does not open a profile with 2FA.
		{"no own password in the transition period", "dan.davis", "dan.davis-pass", ldap.LDAPResultInvalidCredentials, upstream.ReasonTOTPNotEnrolled, 0, 1},
	}
	binds, _ := f.upstreamCalls()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, reason, _ := f.bindAs(t, tc.bind, tc.pw)
			if res.Code != tc.code || reason != string(tc.reason) {
				t.Errorf("%v %q, want %d %q", res, reason, tc.code, tc.reason)
			}
			if c, d := fl.hashes(); c != tc.checks || d != tc.dummy {
				t.Errorf("hash computations: %d checks, %d placeholders; want %d, %d", c, d, tc.checks, tc.dummy)
			}
		})
	}
	if b, _ := f.upstreamCalls(); b != binds {
		t.Fatal("a profile with 2FA sent a password to the upstream")
	}
	// The code check is bound to the profile, the client address and the
	// whole string, with the window of the profile.
	c := &listener.Conn{}
	if res := f.d.Bind(context.Background(), c, "alice.adams", []byte(ownPW+"123456")); res.Code != ldap.LDAPResultSuccess {
		t.Fatal(res)
	}
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.scope != "app\x00"+c.ClientIP() || fl.bound != ownPW+"123456" || fl.window != 5*time.Minute {
		t.Fatalf("code check: scope %q bound %q window %s", fl.scope, fl.bound, fl.window)
	}
}

// TestLocal_Separator is TESTING.md 302: with 2FA both ways to write the
// password and the code are accepted; a password that ends with the
// separator is accepted and reported as one to change; every refusal
// costs the same hashes, and the readings are one attempt.
func TestLocal_Separator(t *testing.T) {
	const atPW = ownPW + "@"
	type marked struct{ key, name, kind string }
	for _, tc := range []struct {
		mode  string
		kind  string
		own   bool
		costs int // hash computations of one reading
	}{
		{config.PasswordMain, vault.AgeMain, true, 1},
		{config.PasswordPerProfile, vault.AgeApp("app"), false, 1},
		{config.PasswordMainOrProfile, vault.AgeApp("app"), false, 2},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f, fl := localFixture(t, func(p *config.Profile) { p.SecondFactor, p.Password = "totp", tc.mode })
			var got []marked
			f.d.o.Local.EndsWithSeparator = func(key, name, kind string) { got = append(got, marked{key, name, kind}) }
			alice, bob := f.key(t, "alice.adams"), f.key(t, "bob.brown")
			set := func(key, pw string) {
				if tc.own {
					fl.pw[key] = pw
				} else {
					fl.app[key+"/app"] = pw
				}
			}
			set(alice, ownPW)
			set(bob, atPW)
			fl.code[alice], fl.code[bob] = "123456", "123456"
			fl.hashes()
			one, both := tc.costs, 2*tc.costs
			for _, c := range []struct {
				name, bind, pw string
				reason         upstream.Reason
				hashes         int // of a refusal; 0 = accepted
				marked         bool
			}{
				{"no separator", "alice.adams", ownPW + "123456", "", 0, false},
				{"separator", "alice.adams", ownPW + "@123456", "", 0, false},
				{"two separators", "alice.adams", ownPW + "@@123456", upstream.ReasonInvalidPassword, both, false},
				{"wrong password", "alice.adams", "wrong123456", upstream.ReasonInvalidPassword, one, false},
				{"wrong password, separator", "alice.adams", "wrong@123456", upstream.ReasonInvalidPassword, both, false},
				{"separator, wrong code", "alice.adams", ownPW + "@654321", upstream.ReasonTOTPInvalid, both, false},
				{"unknown name, separator", "nobody", ownPW + "@123456", upstream.ReasonUnknownAccount, both, false},
				{"no 2FA, separator", "dan.davis", ownPW + "@123456", upstream.ReasonTOTPNotEnrolled, both, false},
				{"ends with it, no separator", "bob.brown", atPW + "123456", "", 0, true},
				{"ends with it, separator", "bob.brown", atPW + "@123456", "", 0, false},
				{"ends with it, wrong code", "bob.brown", atPW + "654321", upstream.ReasonTOTPInvalid, both, false},
				{"ends with it, typed without it", "bob.brown", ownPW + "123456", upstream.ReasonInvalidPassword, one, false},
			} {
				got = nil
				res, reason, _ := f.bindAs(t, c.bind, c.pw)
				if (res.Code == ldap.LDAPResultSuccess) != (c.hashes == 0) || reason != string(c.reason) {
					t.Errorf("%s: %v %q, want %q", c.name, res, reason, c.reason)
				}
				checks, dummies := fl.hashes()
				if c.hashes != 0 && checks+dummies != c.hashes {
					t.Errorf("%s: %d hashes and %d placeholders, want %d together", c.name, checks, dummies, c.hashes)
				}
				if want := []marked{{bob, "bob.brown", tc.kind}}; c.marked && !slices.Equal(got, want) || !c.marked && len(got) != 0 {
					t.Errorf("%s: marked %+v", c.name, got)
				}
			}
		})
	}
	// Without 2FA the sign belongs to the password: one reading.
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	if _, reason, _ := f.bindAs(t, "alice.adams", ownPW+"@"); reason != string(upstream.ReasonInvalidPassword) {
		t.Errorf("a profile without 2FA took a separator: %q", reason)
	}
	if c, d := fl.hashes(); c+d != 1 {
		t.Errorf("a profile without 2FA: %d hashes", c+d)
	}
	// Two readings of one bind are one failure of the account.
	f, fl = localFixture(t, func(p *config.Profile) { p.SecondFactor = "totp" })
	alice := f.key(t, "alice.adams")
	fl.pw[alice], fl.code[alice] = ownPW, "123456"
	f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) {
		c.NegativeCacheTTL = 0
		c.Account.MaxFailures = 3
		c.IP.MaxFailures = 1000
	})
	for i := range 2 {
		f.bindAs(t, "alice.adams", "wrong-"+strconv.Itoa(i)+"@123456")
	}
	if res := f.d.Bind(context.Background(), &listener.Conn{}, "alice.adams", []byte(ownPW+"@123456")); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("two failed binds locked the account at 3 failures: %v", res)
	}
}

// TestLocal_Unavailable: a locked store, a missing copy, a full hash
// queue (TESTING 73) and an unreadable record are answered without a
// verdict on the password and count against nobody.
func TestLocal_Unavailable(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	copyOf := f.d.o.Replica
	tests := []struct {
		name   string
		set    func()
		code   int
		reason upstream.Reason
	}{
		{"store locked", func() { f.d.o.Store = storeState(true) }, ldap.LDAPResultUnavailable, upstream.ReasonStoreLocked},
		{"no store", func() { f.d.o.Store = nil }, ldap.LDAPResultUnavailable, upstream.ReasonStoreLocked},
		{"no copy", func() { f.d.o.Replica = staticReplica{} }, ldap.LDAPResultUnavailable, upstream.ReasonUpstreamError},
		{"hash queue full", func() { fl.err = vault.ErrBusy }, ldap.LDAPResultBusy, upstream.ReasonBusy},
		{"store locked meanwhile", func() { fl.err = store.ErrLocked }, ldap.LDAPResultUnavailable, upstream.ReasonStoreLocked},
		{"unreadable record", func() { fl.err = errors.New("damaged") }, ldap.LDAPResultUnavailable, upstream.ReasonStoreError},
	}
	binds, searches := f.upstreamCalls()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f.d.o.Store, f.d.o.Replica, fl.err = storeState(false), copyOf, nil
			tc.set()
			// More attempts than any lock threshold: none of them counts.
			for i := 0; i < 12; i++ {
				for _, name := range []string{"alice.adams", "nobody"} {
					res, reason, _ := f.bindAs(t, name, ownPW)
					if res.Code != tc.code || reason != string(tc.reason) {
						t.Fatalf("%s #%d: %v %q, want %d %q", name, i, res, reason, tc.code, tc.reason)
					}
				}
			}
		})
	}
	f.d.o.Store, f.d.o.Replica, fl.err = storeState(false), copyOf, nil
	if res, reason, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("after the outages: %v %q", res, reason)
	}
	if b, s := f.upstreamCalls(); b != binds || s != searches {
		t.Fatal("the upstream was asked")
	}
}

// TestLocal_OneBudgetAcrossForms: the failures of every form of a name
// count against one account, which is then locked for all of them.
func TestLocal_OneBudgetAcrossForms(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) {
		c.NegativeCacheTTL = 0
		c.Account.MaxFailures = 4
		c.IP.MaxFailures = 1000
	})
	forms := []string{"alice.adams@test.aldap", `TEST\alice.adams`, "alice.adams", "cn=alice.adams," + usersDN}
	for i, name := range forms {
		if _, reason, _ := f.bindAs(t, name, "wrong-"+strconv.Itoa(i)); reason != string(upstream.ReasonInvalidPassword) {
			t.Fatalf("%s: %q", name, reason)
		}
	}
	for _, name := range forms {
		res := f.d.Bind(context.Background(), &listener.Conn{}, name, []byte(ownPW))
		if res.Code == ldap.LDAPResultSuccess || f.ev.last(events.BindBlocked) == nil {
			t.Fatalf("%s after the lock: %v", name, res)
		}
	}
}

// TestLocal_GenericDirectory: a kind = generic copy keeps uid and mail as
// the names of the account.
func TestLocal_GenericDirectory(t *testing.T) {
	rd := &replicaData{users: []replicaUser{
		{rdn: "jdoe", full: &entry{dn: "uid=jdoe,ou=users,dc=example,dc=org"}, up: "uid=jdoe,ou=people,dc=example,dc=org",
			acct: dirstate.Account{DN: "uid=jdoe,ou=people,dc=example,dc=org", SAM: "jdoe", UPN: "j.doe@example.org"}},
		{rdn: "asmith", full: &entry{dn: "uid=asmith,ou=users,dc=example,dc=org"}, up: "uid=asmith,ou=people,dc=example,dc=org",
			acct: dirstate.Account{DN: "uid=asmith,ou=people,dc=example,dc=org", SAM: "asmith", UPN: "j.doe@example.org"}},
	}}
	rd.index()
	d := &Directory{rules: &profile.Rules{Kind: "generic"}}
	tests := []struct {
		name string
		bn   profile.BindName
		want string
	}{
		{"jdoe", profile.BindName{Form: profile.FormAccount, Account: "JDoe"}, "jdoe"},
		{`EXAMPLE\asmith`, profile.BindName{Form: profile.FormDomain, Account: "asmith"}, "asmith"},
		{"UID=jdoe, OU=users,dc=example,dc=org", profile.BindName{Form: profile.FormVirtualDN, Leaf: profile.Leaf{Name: "jdoe"}}, "jdoe"},
		{"not a dn", profile.BindName{Form: profile.FormVirtualDN}, ""},
		// Two accounts share the mail: neither is the one.
		{"j.doe@example.org", profile.BindName{Form: profile.FormUPN, Upstream: "j.doe@example.org"}, ""},
		// No implicit user@domain outside Active Directory.
		{"jdoe@example.org", profile.BindName{Form: profile.FormUPN, Upstream: "jdoe@example.org"}, ""},
		{"uid=jdoe,ou=people,dc=example,dc=org", profile.BindName{Form: profile.FormOtherDN}, ""},
	}
	for _, tc := range tests {
		got := ""
		if u := d.accountNamed(rd, &rd.people, tc.name, tc.bn); u != nil {
			got = u.acct.SAM
		}
		if got != tc.want {
			t.Errorf("%s: found %q, want %q", tc.name, got, tc.want)
		}
	}
	if d := dnsDomain("CN=x,OU=y,DC=Test,DC=ALDAP"); d != "test.aldap" {
		t.Errorf("dnsDomain = %q", d)
	}
	if d := dnsDomain("not a dn"); d != "" {
		t.Errorf("dnsDomain of a bad DN = %q", d)
	}
}
