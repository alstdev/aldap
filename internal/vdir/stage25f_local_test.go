package vdir

// Stage 25f: the refusals of an auth = "local" profile for the state of an
// account (E-21) and for another name of a locked account (E-22).

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
)

const (
	aliceDN = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"
	danDN   = "CN=Dan Davis,OU=Office,DC=test,DC=aldap"
)

// sleeps is the clock of the binds of a fixture: only the delays a bind asks
// for, the hashes it computes and the requests to the directory move it.
type sleeps struct {
	mu         sync.Mutex
	start      time.Time
	sum, taken time.Duration
}

func (s *sleeps) sleep(_ context.Context, w time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sum += w
}

func (s *sleeps) now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.start.Add(s.sum)
}

// take returns how long the binds since the last call took.
func (s *sleeps) take() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.sum - s.taken
	s.taken = s.sum
	return d
}

// slowDirectory is a directory every request to takes the same time.
type slowDirectory struct {
	Searcher
	clock *sleeps
	each  time.Duration
	// t, when set, fails for a search that is not marked as one of a bind:
	// its time would not count for RequestTime.
	t *testing.T
	// moved makes BindPerson take as long as for a person whose entry is no
	// longer where the copy has it.
	moved bool
}

func (s slowDirectory) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	if s.t != nil && !req.OfBind {
		s.t.Errorf("a bind searches %s for %v and does not say so", req.Base, req.Filter)
	}
	s.clock.sleep(ctx, s.each)
	return s.Searcher.Search(ctx, req)
}

func (s slowDirectory) UserBind(ctx context.Context, name, password string) error {
	s.clock.sleep(ctx, s.each)
	return s.Searcher.UserBind(ctx, name, password)
}

func (s slowDirectory) BindPerson(ctx context.Context, p upstream.Person, password string) (upstream.Entry, error) {
	requests := 1
	if p.Server == "" {
		requests++ // the entry is read first
	}
	if s.moved {
		requests = p.Requests()
	}
	s.clock.sleep(ctx, time.Duration(requests)*s.each)
	return s.Searcher.BindPerson(ctx, p, password)
}

// localGuard gives a local fixture the guard of the defaults (negative
// cache, account lockout, progressive delay) and a clock of its own.
func localGuard(t *testing.T, f *fixture) (*ratelimit.Policy, *sleeps) {
	t.Helper()
	g := testGuard(t, f.ev, func(c *config.Ratelimit) { c.IP.MaxFailures = 1000 })
	s := &sleeps{start: time.Now()}
	f.d.o.Guard, f.d.o.Sleep, f.d.now = g, s.sleep, s.now
	if f.d.o.Local != nil {
		if l, ok := f.d.o.Local.Passwords.(*fakeLocal); ok {
			l.mu.Lock()
			l.clock = s
			l.mu.Unlock()
		}
	}
	return g, s
}

// bindFrom binds from ip and returns the result with the reasons of the
// bind_fail and the bind_blocked events it emitted.
func (f *fixture) bindFrom(ip, name, pw string) (res listener.Result, failed, blocked string) {
	f.ev.mu.Lock()
	n := len(f.ev.ev)
	f.ev.mu.Unlock()
	res = f.d.Bind(context.Background(), testConn(ip), name, []byte(pw))
	f.ev.mu.Lock()
	defer f.ev.mu.Unlock()
	for _, e := range f.ev.ev[n:] {
		switch e.Event {
		case events.BindFail:
			failed = e.Reason
		case events.BindBlocked:
			blocked = e.Reason
		}
	}
	return res, failed, blocked
}

// TestStage25f_LocalStateRepeat covers TESTING 154 (E-21): a refusal for
// the state of an account (no own password, no 2FA, an ALDAP block) is
// counted and cached as that of an unknown name under <account>:<reason>.
// The repeat of the pair costs no hash, the state is locked after
// account.max_failures, and once the state changes the valid pair is
// accepted at once.
func TestStage25f_LocalStateRepeat(t *testing.T) {
	const code = "123456"
	totpProfile := func(p *config.Profile) { p.SecondFactor = config.SecondFactorTOTP }
	tests := []struct {
		name    string
		profile func(p *config.Profile)
		setup   func(f *fixture, fl *fakeLocal, key func(string) string)
		bind    string
		pw      string
		reason  upstream.Reason
		fix     func(f *fixture, fl *fakeLocal, key func(string) string)
	}{
		{"no own password", nil, nil, "bob.brown", ownPW, upstream.ReasonNoLocalPassword,
			func(_ *fixture, fl *fakeLocal, key func(string) string) { fl.pw[key("bob.brown")] = ownPW }},
		{"ALDAP block", nil,
			func(f *fixture, fl *fakeLocal, key func(string) string) {
				fl.pw[key("dan.davis")] = ownPW
				f.d.o.Blocks = newFakeBlocks(danDN)
			},
			"dan.davis", ownPW, upstream.ReasonBlockedLocal,
			func(f *fixture, _ *fakeLocal, _ func(string) string) {
				bl := f.d.o.Blocks.(*fakeBlocks)
				bl.mu.Lock()
				delete(bl.dns, strings.ToLower(danDN))
				bl.mu.Unlock()
			}},
		{"no 2FA", totpProfile,
			func(_ *fixture, fl *fakeLocal, key func(string) string) { fl.pw[key("bob.brown")] = ownPW },
			"bob.brown", ownPW + code, upstream.ReasonTOTPNotEnrolled,
			func(_ *fixture, fl *fakeLocal, key func(string) string) { fl.code[key("bob.brown")] = code }},
		{"transition reset", nil, nil, "bob.brown", "bob.brown-pass", upstream.ReasonNoLocalPassword,
			func(_ *fixture, fl *fakeLocal, _ func(string) string) {
				fl.mu.Lock()
				fl.until = time.Now().Add(time.Hour)
				fl.mu.Unlock()
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var muts []func(p *config.Profile)
			if tc.profile != nil {
				muts = append(muts, tc.profile)
			}
			f, fl := localFixture(t, muts...)
			g, _ := localGuard(t, f)
			key := func(sam string) string { return f.key(t, sam) }
			if tc.setup != nil {
				tc.setup(f, fl, key)
			}
			const ip = "192.0.2.20"
			fl.hashes()
			res, failed, _ := f.bindFrom(ip, tc.bind, tc.pw)
			if res.Code != ldap.LDAPResultInvalidCredentials || failed != string(tc.reason) {
				t.Fatalf("first bind: %v %q, want invalidCredentials %q", res, failed, tc.reason)
			}
			if c, d := fl.hashes(); c != 0 || d != 1 {
				t.Fatalf("first bind: %d checks, %d placeholders; want one placeholder", c, d)
			}
			state := ratelimit.AccountKey(tc.bind) + ":" + string(tc.reason)
			if _, n := g.Failures(ip, state); n != 1 {
				t.Fatalf("failures under %q = %d, want 1", state, n)
			}
			if _, n := g.Failures(ip, tc.bind); n != 0 {
				t.Fatalf("failures under the account = %d, want 0", n)
			}
			// The repeat is answered from the negative cache: no hash.
			res, _, blocked := f.bindFrom(ip, tc.bind, tc.pw)
			if res.Code != ldap.LDAPResultInvalidCredentials || blocked != ratelimit.ReasonNegativeCache {
				t.Fatalf("repeat: %v %q", res, blocked)
			}
			if c, d := fl.hashes(); c != 0 || d != 0 {
				t.Fatalf("repeat: %d checks, %d placeholders; want none", c, d)
			}
			// account.max_failures locks the state, not the account.
			for i := 2; ; i++ {
				res, _, blocked = f.bindFrom(ip, tc.bind, tc.pw+"-wrong-"+string(rune('a'+i)))
				if blocked == ratelimit.ReasonAccountLocked {
					break
				}
				if i > 10 || res.Code != ldap.LDAPResultInvalidCredentials {
					t.Fatalf("the state was not locked: %v", res)
				}
			}
			fl.hashes()
			tc.fix(f, fl, key)
			if res, failed, blocked := f.bindFrom(ip, tc.bind, tc.pw); res.Code != ldap.LDAPResultSuccess {
				t.Fatalf("the valid pair after the change: %v %q %q", res, failed, blocked)
			}
		})
	}
}

// TestStage25f_LocalStateProxyUnchanged: in the proxy mode an ALDAP block
// stays out of the negative cache and the count of the account (SPEC
// §18.1: the proxy mode does not change).
func TestStage25f_LocalStateProxyUnchanged(t *testing.T) {
	f := newFixture(t, func(p *config.Profile) { p.Filter = allUsers })
	g, _ := localGuard(t, f)
	f.d.o.Blocks = newFakeBlocks(danDN)
	const ip = "192.0.2.21"
	for i := 0; i < 2; i++ {
		res, failed, _ := f.bindFrom(ip, "dan.davis", "dan.davis-pass")
		if res.Code != ldap.LDAPResultInvalidCredentials || failed != string(upstream.ReasonBlockedLocal) {
			t.Fatalf("bind %d: %v %q", i, res, failed)
		}
	}
	for _, key := range []string{"dan.davis", "dan.davis:blocked_local"} {
		if _, n := g.Failures(ip, key); n != 0 {
			t.Fatalf("failures under %q = %d, want 0", key, n)
		}
	}
}

// TestStage25f_LockedOtherName covers TESTING 155 (E-22): a bind under a
// UPN or a DN of an account locked under its account name is counted under
// the presented name and the address, computes no hash and waits as long
// as an unknown name of the same form.
func TestStage25f_LockedOtherName(t *testing.T) {
	// The virtual DN carries the display name: a DN form whose key is not
	// the account name.
	f, fl := localFixture(t, func(p *config.Profile) {
		p.RDNAttr = "displayName"
		if !slices.Contains(p.Attrs.Allow, "displayName") {
			p.Attrs.Allow = append(p.Attrs.Allow, "displayName")
		}
	})
	g, sl := localGuard(t, f)
	f.setAttr(t, aliceDN, "userPrincipalName", "a.adams@test.aldap")
	f.resync(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	fl.cost = 40 * time.Millisecond
	g.Limiter().LockAccount("alice.adams", time.Now().Add(time.Hour), ratelimit.SourceAPI)
	for i, tc := range []struct{ name, bind, unknown string }{
		{"UPN", "a.adams@test.aldap", "z.zorro@test.aldap"},
		{"DN", "cn=Alice Adams," + usersDN, "cn=Nobody Here," + usersDN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, other := "192.0.2."+string(rune('3'+i))+"0", "198.51.100."+string(rune('3'+i))+"0"
			fl.hashes()
			sl.take()
			res, failed, blocked := f.bindFrom(ip, tc.bind, ownPW)
			if res.Code != ldap.LDAPResultInvalidCredentials || failed != "" || blocked != ratelimit.ReasonAccountLocked {
				t.Fatalf("locked account under another name: %v fail %q blocked %q", res, failed, blocked)
			}
			if c, d := fl.hashes(); c != 0 || d != 0 {
				t.Fatalf("%d checks, %d placeholders; want no hash", c, d)
			}
			locked := sl.take()
			presented := f.d.guardAccount(tc.bind)
			if ipN, n := g.Failures(ip, presented); ipN != 1 || n != 1 {
				t.Fatalf("counted %d under the address, %d under %q; want 1 and 1", ipN, n, presented)
			}
			if _, n := g.Failures(ip, "alice.adams"); n != 0 {
				t.Fatalf("counted %d under the account, want 0", n)
			}
			// An unknown name of the same form, first failure of its address.
			res, failed, _ = f.bindFrom(other, tc.unknown, ownPW)
			if res.Code != ldap.LDAPResultInvalidCredentials || failed != string(upstream.ReasonUnknownAccount) {
				t.Fatalf("unknown name: %v %q", res, failed)
			}
			if c, d := fl.hashes(); c != 0 || d != 1 {
				t.Fatalf("unknown name: %d checks, %d placeholders", c, d)
			}
			// The placeholder of the unknown name takes fl.cost.
			if unknown := sl.take(); locked != unknown || locked < fl.cost {
				t.Fatalf("waits: locked account %s, unknown name %s", locked, unknown)
			}
			// The repeat is answered from the negative cache of the
			// presented name, as for an unknown name.
			if _, _, blocked := f.bindFrom(ip, tc.bind, ownPW); blocked != ratelimit.ReasonNegativeCache {
				t.Fatalf("repeat: blocked %q", blocked)
			}
		})
	}
	// A pair cached under the account is answered the same way.
	g.Limiter().Unlock(ratelimit.TargetAccount, "alice.adams", ratelimit.SourceAPI)
	const ip = "203.0.113.50"
	if res, failed, _ := f.bindFrom(ip, "alice.adams", "Wrong-password-1"); failed != string(upstream.ReasonInvalidPassword) {
		t.Fatalf("wrong password: %v %q", res, failed)
	}
	fl.hashes()
	sl.take()
	if _, _, blocked := f.bindFrom(ip, "cn=Alice Adams,"+usersDN, "Wrong-password-1"); blocked != ratelimit.ReasonNegativeCache {
		t.Fatalf("cached pair under the DN: blocked %q", blocked)
	}
	if c, d := fl.hashes(); c != 0 || d != 0 || sl.take() < fl.cost {
		t.Fatalf("cached pair under the DN: %d checks, %d placeholders", c, d)
	}
	// Before a placeholder was timed, one is computed instead of the wait.
	fl.cost = 0
	g.Limiter().LockAccount("alice.adams", time.Now().Add(time.Hour), ratelimit.SourceAPI)
	if res, _, blocked := f.bindFrom("203.0.113.51", "a.adams@test.aldap", "Wrong-password-2"); res.Code != ldap.LDAPResultInvalidCredentials || blocked != ratelimit.ReasonAccountLocked {
		t.Fatalf("without a timed placeholder: %v %q", res, blocked)
	}
	if c, d := fl.hashes(); c != 0 || d != 1 {
		t.Fatalf("without a timed placeholder: %d checks, %d placeholders; want one", c, d)
	}
}
