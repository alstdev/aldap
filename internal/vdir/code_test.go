package vdir

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ids"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// fakeCodes is an in-memory AccountCodes: every account has the codes of
// a few steps; the arithmetic of the codes is tested in internal/vault.
type fakeCodes struct {
	mu    sync.Mutex
	steps map[string]map[string]uint64 // account key → code → step
	last  map[string]uint64
	err   error
	looks int
	// used runs before UseTOTP looks at the step (another bind).
	used func()
}

func (c *fakeCodes) TOTPEnrolled(key string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.steps[key] != nil, c.err
}

// neighborCode is the right code of the 30 seconds before or after of every
// account of the fakes.
const neighborCode = "909090"

func (c *fakeCodes) LookTOTP(key, code string) (vault.CodeState, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.looks++
	step, ok := c.steps[key][code]
	switch {
	case c.err != nil:
		return vault.CodeWrong, 0, c.err
	case code == neighborCode:
		return vault.CodeNeighbor, 0, nil
	case !ok:
		return vault.CodeWrong, 0, nil
	case step <= c.last[key]:
		return vault.CodeUsed, 0, nil
	}
	return vault.CodeGood, step, nil
}

func (c *fakeCodes) UseTOTP(key string, step uint64) (bool, error) {
	if c.used != nil {
		c.used()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.steps[key] == nil {
		return false, vault.ErrNotFound
	}
	if step <= c.last[key] {
		return false, nil
	}
	c.last[key] = step
	return true, nil
}

const (
	alicePW = "alice.adams-pass"
	bobUp   = "CN=Bob Brown,OU=Office,DC=test,DC=aldap"
)

// codeFixture is an auth = "upstream" profile with second_factor = "totp"
// and a synced copy; alice has 2FA with the codes 111111, 222222 and
// 333333 of the steps 1 to 3.
func codeFixture(t *testing.T, muts ...func(p *config.Profile)) (*fixture, *fakeCodes) {
	t.Helper()
	f := accessFixture(t, false, append([]func(p *config.Profile){func(p *config.Profile) { p.SecondFactor = config.SecondFactorTOTP }}, muts...)...)
	fc := &fakeCodes{steps: map[string]map[string]uint64{}, last: map[string]uint64{}}
	f.d.o.Store, f.d.o.Codes = storeState(false), fc
	fc.steps[f.key(t, "alice.adams")] = map[string]uint64{"111111": 1, "222222": 2, "333333": 3}
	return f, fc
}

// TestCode_DirectoryBind covers TESTING 298, 300 and 301: the code is
// checked first, the directory sees the password without the code and the
// separator exactly once, and a code is used only by a bind it accepted.
func TestCode_DirectoryBind(t *testing.T) {
	f, _ := codeFixture(t)
	steps := []struct {
		name, bind, pw string
		reason         upstream.Reason // "" = success
		sent           int64           // binds the directory saw
	}{
		{"wrong password keeps the code", "alice.adams", "not-her-pass111111", upstream.ReasonInvalidPassword, 1},
		{"without the separator", "alice.adams", alicePW + "111111", "", 1},
		{"used code", "alice.adams", alicePW + "111111", upstream.ReasonTOTPReplayed, 0},
		{"used code with the separator", "alice.adams", alicePW + "@111111", upstream.ReasonTOTPReplayed, 0},
		{"used code, wrong password", "alice.adams", "not-her-pass111111", upstream.ReasonTOTPReplayed, 0},
		{"with the separator, by UPN", "alice.adams@test.aldap", alicePW + "@222222", "", 1},
		{"wrong code", "alice.adams", alicePW + "@999999", upstream.ReasonTOTPInvalid, 0},
		{"the code of the 30 seconds before or after", "alice.adams", alicePW + "@" + neighborCode, upstream.ReasonTOTPNeighbor, 0},
		{"no code", "alice.adams", alicePW, upstream.ReasonTOTPInvalid, 0},
		{"code only", "alice.adams", "333333", upstream.ReasonTOTPInvalid, 0},
		{"separator and code only", "alice.adams", "@333333", upstream.ReasonTOTPInvalid, 0},
		{"two separators are a password that ends with one", "alice.adams", alicePW + "@@333333", upstream.ReasonInvalidPassword, 1},
		{"by the virtual DN", "cn=alice.adams," + usersDN, alicePW + "@333333", "", 1},
		{"2FA not connected", "bob.brown", "bob.brown-pass111111", upstream.ReasonTOTPNotEnrolled, 0},
		{"2FA not connected, no code", "bob.brown", "bob.brown-pass", upstream.ReasonTOTPNotEnrolled, 0},
		{"unknown account", "nobody.here", "some-password111111", upstream.ReasonUnknownAccount, 0},
	}
	for _, s := range steps {
		before := f.userBinds()
		res, reason, _ := f.bindAs(t, s.bind, s.pw)
		if n := f.userBinds() - before; n != s.sent {
			t.Errorf("%s: the directory saw %d binds, want %d", s.name, n, s.sent)
		}
		if ok := res.Code == ldap.LDAPResultSuccess; ok != (s.reason == "") || reason != string(s.reason) {
			t.Errorf("%s: %v %q, want %q", s.name, res, reason, s.reason)
		}
		if s.reason != "" && res.Code != ldap.LDAPResultInvalidCredentials {
			t.Errorf("%s: code %d, want invalidCredentials", s.name, res.Code)
		}
	}
	if ev := f.ev.last(events.BindOK); ev == nil || ev.Data["upstream_dn"] != aliceUp {
		t.Errorf("bind_ok = %+v", ev)
	}
}

// TestCode_SeparatorPassword covers TESTING 301: a directory password that
// itself ends with the separator is typed with two; no other string tries
// it.
func TestCode_SeparatorPassword(t *testing.T) {
	f, fc := codeFixture(t)
	f.setAttr(t, bobUp, "userPassword", "ends-with@")
	fc.steps[f.key(t, "bob.brown")] = map[string]uint64{"111111": 1}
	for _, tc := range []struct {
		pw string
		ok bool
	}{{"ends-with111111", false}, {"ends-with@111111", false}, {"ends-with@@111111", true}} {
		before := f.userBinds()
		res, reason, _ := f.bindAs(t, "bob.brown", tc.pw)
		if (res.Code == ldap.LDAPResultSuccess) != tc.ok || f.userBinds()-before != 1 {
			t.Errorf("%s: %v %q, %d binds", tc.pw, res, reason, f.userBinds()-before)
		}
	}
}

// TestCode_UsedMeanwhile: of two binds with one code the directory
// accepted, one is let in; a reset of 2FA during the bind refuses it.
func TestCode_UsedMeanwhile(t *testing.T) {
	f, fc := codeFixture(t)
	key := f.key(t, "alice.adams")
	fc.used = func() {
		fc.mu.Lock()
		defer fc.mu.Unlock()
		fc.last[key] = 1
	}
	if res, reason, sent := f.bindAs(t, "alice.adams", alicePW+"@111111"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonTOTPReplayed) || !sent {
		t.Errorf("code used meanwhile: %v %q %v", res, reason, sent)
	}
	fc.used = func() {
		fc.mu.Lock()
		defer fc.mu.Unlock()
		delete(fc.steps, key)
	}
	if res, reason, _ := f.bindAs(t, "alice.adams", alicePW+"@222222"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonTOTPNotEnrolled) {
		t.Errorf("2FA reset meanwhile: %v %q", res, reason)
	}
}

// TestCode_StateFirst: the access state and an ALDAP block refuse before
// the code is looked at (SPEC §35.2, item 1).
func TestCode_StateFirst(t *testing.T) {
	f, fc := codeFixture(t)
	f.setAttr(t, aliceUp, "userAccountControl", "514")
	f.resync(t)
	if _, reason, sent := f.bindAs(t, "alice.adams", alicePW+"@111111"); reason != string(upstream.ReasonDisabled) || sent {
		t.Errorf("disabled account: %q %v", reason, sent)
	}
	f.setAttr(t, aliceUp, "userAccountControl", "512")
	f.resync(t)
	f.d.o.Blocks = newFakeBlocks(aliceUp)
	if _, reason, sent := f.bindAs(t, "alice.adams", alicePW+"@111111"); reason != string(upstream.ReasonBlockedLocal) || sent {
		t.Errorf("blocked account: %q %v", reason, sent)
	}
	if fc.looks != 0 {
		t.Errorf("the code was looked at %d times", fc.looks)
	}
}

// TestCode_Unavailable: without the store, its records or a copy the bind
// is unavailable for every name, and nothing reaches the directory.
func TestCode_Unavailable(t *testing.T) {
	tests := []struct {
		name   string
		spoil  func(f *fixture, fc *fakeCodes)
		reason upstream.Reason
	}{
		{"store locked", func(f *fixture, _ *fakeCodes) { f.d.o.Store = storeState(true) }, upstream.ReasonStoreLocked},
		{"no store", func(f *fixture, _ *fakeCodes) { f.d.o.Store, f.d.o.Codes = nil, nil }, upstream.ReasonStoreLocked},
		{"no copy", func(f *fixture, _ *fakeCodes) { f.d.o.Replica = nil }, upstream.ReasonUpstreamError},
		{"first sync not done", func(f *fixture, _ *fakeCodes) { f.d.o.Replica = staticReplica{} }, upstream.ReasonUpstreamError},
		{"record unreadable", func(_ *fixture, fc *fakeCodes) { fc.err = errors.New("broken record") }, upstream.ReasonStoreError},
		{"locked meanwhile", func(_ *fixture, fc *fakeCodes) { fc.err = store.ErrLocked }, upstream.ReasonStoreLocked},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, fc := codeFixture(t)
			tc.spoil(f, fc)
			res, reason, sent := f.bindAs(t, "alice.adams", alicePW+"@111111")
			if res.Code != ldap.LDAPResultUnavailable || reason != string(tc.reason) || sent {
				t.Errorf("%v %q sent=%v, want unavailable %q", res, reason, sent, tc.reason)
			}
		})
	}
}

// TestCode_ClientBind: the technical login of the profile has no code.
func TestCode_ClientBind(t *testing.T) {
	f, _ := codeFixture(t)
	if res, reason, _ := f.bindAs(t, clientDN, clientPW); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("technical login: %v %q", res, reason)
	}
}

// recordingGuard notes what the guard is told and asked to remember.
type recordingGuard struct {
	Guard
	mu     sync.Mutex
	hashed []string
}

func (g *recordingGuard) HashPassword(p []byte) string {
	g.mu.Lock()
	g.hashed = append(g.hashed, string(p))
	g.mu.Unlock()
	return g.Guard.HashPassword(p)
}

// TestCode_NothingOfThePassword covers TESTING 303 for the guard and the
// detectors: not even a salted hash is made of the directory password in a
// profile with a code (SPEC §35.1); the technical login is hashed as
// before.
func TestCode_NothingOfThePassword(t *testing.T) {
	f, _ := codeFixture(t)
	g := &recordingGuard{Guard: f.d.o.Guard}
	obs := &hashObserver{}
	f.d.o.Guard, f.d.o.Observer = g, obs
	for _, pw := range []string{alicePW + "@111111", alicePW + "@999999", alicePW, "wrong-pass@222222"} {
		f.bindAs(t, "alice.adams", pw)
	}
	for _, h := range g.hashed {
		if strings.Contains(h, "pass") {
			t.Errorf("the guard hashed %q", h)
		}
	}
	if len(g.hashed) != 4 || len(obs.seen) != 4 {
		t.Errorf("%d hashes, %d observations, want 4 and 4", len(g.hashed), len(obs.seen))
	}
	f.bindAs(t, clientDN, clientPW)
	if last := g.hashed[len(g.hashed)-1]; last != clientPW {
		t.Errorf("the technical login was hashed as %q", last)
	}
}

// hashObserver keeps the hashes the detectors see.
type hashObserver struct{ seen []string }

func (o *hashObserver) Bind(b ids.BindObs)   { o.seen = append(o.seen, b.PwHash) }
func (o *hashObserver) Search(ids.SearchObs) {}

// TestCode_Limits: a wrong code counts like a wrong password and its
// repeat is answered from the negative cache; a used code and an account
// without 2FA do not lock the person; a wrong password does not keep the
// right one with the same code from the directory.
func TestCode_Limits(t *testing.T) {
	const limit = 3
	setup := func(t *testing.T) (*fixture, *fakeCodes) {
		t.Helper()
		f, fc := codeFixture(t)
		f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) {
			c.Account.MaxFailures, c.IP.MaxFailures = limit, 1000
		}).SetDirectory(true, true)
		return f, fc
	}
	const ip = "192.0.2.10"
	t.Run("repeated wrong code", func(t *testing.T) {
		f, fc := setup(t)
		for range 3 * limit {
			f.bindFrom(ip, "alice.adams", alicePW+"@999999")
		}
		if fc.looks != 1 || len(f.lockKeys()) != 0 {
			t.Errorf("%d looks at the code, locks %v, want one look and no lock", fc.looks, f.lockKeys())
		}
	})
	t.Run("different wrong codes", func(t *testing.T) {
		f, _ := setup(t)
		for _, code := range []string{"900001", "900002", "900003"} {
			f.bindFrom(ip, "alice.adams", alicePW+"@"+code)
		}
		if _, failed, blocked := f.bindFrom(ip, "alice.adams", alicePW+"@111111"); blocked != ratelimit.ReasonAccountLocked {
			t.Errorf("after %d wrong codes: %q %q, want a lock", limit, failed, blocked)
		}
		if f.userBinds() != 0 {
			t.Errorf("the directory saw %d binds", f.userBinds())
		}
	})
	t.Run("repeated used code", func(t *testing.T) {
		f, fc := setup(t)
		f.bindFrom(ip, "alice.adams", alicePW+"@111111")
		before := f.userBinds()
		for range 3 * limit {
			if _, failed, blocked := f.bindFrom(ip, "alice.adams", alicePW+"@111111"); failed != string(upstream.ReasonTOTPReplayed) {
				t.Fatalf("used code: %q %q", failed, blocked)
			}
		}
		if f.userBinds() != before {
			t.Error("a used code reached the directory")
		}
		if res, failed, blocked := f.bindFrom(ip, "alice.adams", alicePW+"@222222"); res.Code != ldap.LDAPResultSuccess {
			t.Errorf("fresh code after the repeats: %v %q %q (last %v)", res, failed, blocked, fc.last)
		}
	})
	t.Run("without 2FA", func(t *testing.T) {
		f, fc := setup(t)
		for range 3 * limit {
			f.bindFrom(ip, "bob.brown", "bob.brown-pass")
		}
		fc.mu.Lock()
		fc.steps[f.key(t, "bob.brown")] = map[string]uint64{"111111": 1}
		fc.mu.Unlock()
		if res, failed, blocked := f.bindFrom(ip, "bob.brown", "bob.brown-pass111111"); res.Code != ldap.LDAPResultSuccess {
			t.Errorf("after 2FA was connected: %v %q %q", res, failed, blocked)
		}
	})
	t.Run("wrong password then the right one with the same code", func(t *testing.T) {
		f, _ := setup(t)
		f.bindFrom(ip, "alice.adams", "not-her-pass@111111")
		if res, failed, blocked := f.bindFrom(ip, "alice.adams", alicePW+"@111111"); res.Code != ldap.LDAPResultSuccess {
			t.Errorf("%v %q %q", res, failed, blocked)
		}
	})
	t.Run("wrong passwords lock the directory counter", func(t *testing.T) {
		f, _ := setup(t)
		for _, s := range []string{"wrong-a@111111", "wrong-b@111111", "wrong-c@111111"} {
			f.bindFrom(ip, "alice.adams", s)
		}
		before := f.userBinds()
		if _, failed, blocked := f.bindFrom(ip, "alice.adams", alicePW+"@111111"); blocked != ratelimit.ReasonAccountLocked || f.userBinds() != before {
			t.Errorf("after %d wrong passwords: %q %q, want a lock without a bind", limit, failed, blocked)
		}
	})
}

// TestCode_Concurrent: binds in flight with one code reach the directory
// once.
func TestCode_Concurrent(t *testing.T) {
	f, _ := codeFixture(t)
	f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) { c.IP.MaxFailures = 1000 })
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if res := f.d.Bind(context.Background(), testConn("192.0.2.10"), "alice.adams", []byte(alicePW+"@111111")); res.Code == ldap.LDAPResultSuccess {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 || f.userBinds() != 1 {
		t.Errorf("%d sign-ins, %d binds in the directory, want one and one", ok, f.userBinds())
	}
}
