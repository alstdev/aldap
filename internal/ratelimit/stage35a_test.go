package ratelimit

// Stage 35a: the three counters of an account (SPEC §38.1).

import (
	"fmt"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
)

// policies returns policies of the named profiles on one limiter; dir
// marks the profiles the directory checks.
func policies(t *testing.T, l *Limiter, cfg config.Ratelimit, dir map[string]bool, names ...string) map[string]*Policy {
	t.Helper()
	out := map[string]*Policy{}
	for _, n := range names {
		p, err := l.Policy(n, cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Every profile may check the directory password in a transition
		// period; the directory lock closes the auth = "upstream" ones.
		p.SetDirectory(true, dir[n])
		p.Sleep = func(time.Duration) {}
		out[n] = p
	}
	return out
}

// fail runs one admitted failed bind; it reports whether the bind was
// admitted.
func fail(l *Limiter, p *Policy, ip, acct string, i int, directory bool) bool {
	h := l.HashPassword([]byte(fmt.Sprintf("guess-%s-%d", p.profile, i)))
	if !p.PreBind(ip, acct, h).Allowed {
		return false
	}
	p.Record(Outcome{IP: ip, Account: acct, PwHash: h, Reason: "invalid_password", Directory: directory, Elapsed: time.Millisecond})
	return true
}

// probe asks whether a bind would be admitted now and gives back the
// reservation of an admitted one.
func probe(p *Policy, ip, acct string) Verdict {
	v := p.PreBind(ip, acct, "probe")
	if v.Allowed {
		p.release(ip, normAccount(acct), "probe", p.Exempt(ip))
	}
	return v
}

// TestScope_AppLock: wrong passwords in one application lock only it;
// the other application and the user page stay open (scenario 344).
func TestScope_AppLock(t *testing.T) {
	l, _, ev, _ := newTest(t, nil)
	ps := policies(t, l, config.Default().Ratelimit, nil, "chat", "mail")
	for i := 0; i < 3; i++ {
		if !fail(l, ps["chat"], "10.0.0.1", "alice", i, false) {
			t.Fatalf("attempt %d refused", i)
		}
	}
	v := probe(ps["chat"], "10.0.0.1", "alice")
	if v.Allowed || v.Reason != ReasonAccountLocked || v.Scope != ScopeApp {
		t.Fatalf("chat after 3 failures: %+v", v)
	}
	if v := probe(ps["mail"], "10.0.0.1", "alice"); !v.Allowed {
		t.Fatalf("mail refused after failures in chat: %+v", v)
	}
	page, err := l.UserPage(config.Default().Ratelimit)
	if err != nil {
		t.Fatal(err)
	}
	if _, locked := page.PageLocked("alice", false); locked {
		t.Error("user page closed by a lock of one application")
	}
	if ev.count(events.Lock, func(e events.Event) bool {
		return e.Data["scope"] == ScopeApp && e.Data["profile"] == "chat" && e.Account == "alice"
	}) != 1 {
		t.Errorf("lock{scope=app, profile=chat} not emitted: %+v", ev.ev)
	}
	locks := l.AccountLocks("alice", l.now())
	if len(locks) != 1 || locks[0].Scope != ScopeApp || locks[0].Profile != "chat" {
		t.Errorf("locks = %+v", locks)
	}
}

// TestScope_TotalLock: account_total wrong passwords spread over several
// applications lock the account everywhere, the user page included
// (scenario 345).
func TestScope_TotalLock(t *testing.T) {
	l, _, ev, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	names := []string{"a", "b", "c", "d", "e", "f"}
	ps := policies(t, l, cfg, nil, names...)
	n := 0
	for i := 0; n < cfg.AccountTotal.MaxFailures; i++ {
		p := ps[names[i%len(names)]]
		if fail(l, p, "10.0.0.2", "bob", i, false) {
			n++
		}
		if i > 100 {
			t.Fatal("never locked")
		}
	}
	for _, name := range names {
		v := probe(ps[name], "10.0.0.2", "bob")
		if v.Allowed || v.Scope != ScopeAll {
			t.Errorf("%s after the total budget: %+v", name, v)
		}
	}
	page, _ := l.UserPage(cfg)
	if li, locked := page.PageLocked("BOB", false); !locked || li.Scope != ScopeAll {
		t.Error("user page open after the total lock")
	}
	if ev.count(events.Lock, func(e events.Event) bool { return e.Data["scope"] == ScopeAll && e.Account == "bob" }) != 1 {
		t.Error("lock{scope=all} not emitted")
	}
	if _, ok := l.TotalLocked("bob@example.org", l.now()); !ok {
		t.Error("TotalLocked does not fold the forms of the name")
	}
}

// TestScope_PageCountsTotal: wrong passwords on the user page count
// towards account_total and its lock closes the applications.
func TestScope_PageCountsTotal(t *testing.T) {
	l, _, _, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	ps := policies(t, l, cfg, nil, "a")
	page, _ := l.UserPage(cfg)
	for i := 0; i < cfg.AccountTotal.MaxFailures-1; i++ {
		a, ok := page.PageTry("carol", false)
		if !ok {
			t.Fatalf("attempt %d refused", i)
		}
		a.Failed(false)
	}
	if v := probe(ps["a"], "10.0.0.3", "carol"); !v.Allowed {
		t.Fatalf("locked before the budget: %+v", v)
	}
	if !fail(l, ps["a"], "10.0.0.3", "carol", 0, false) {
		t.Fatal("refused")
	}
	if v := probe(ps["a"], "10.0.0.3", "carol"); v.Allowed || v.Scope != ScopeAll {
		t.Fatalf("not locked everywhere: %+v", v)
	}
	if _, locked := page.PageLocked("carol", false); !locked {
		t.Error("page open")
	}
}

// TestScope_DirectoryLock: wrong directory passwords in several auth =
// upstream profiles lock every such profile; an own-password profile
// stays open and its failures do not count towards the directory
// (scenario 346).
func TestScope_DirectoryLock(t *testing.T) {
	l, _, ev, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	ps := policies(t, l, cfg, map[string]bool{"crm": true, "wiki": true}, "crm", "wiki", "own")
	// Wrong own passwords do not count towards the directory.
	for i := 0; i < 2; i++ {
		fail(l, ps["own"], "10.0.0.4", "dave", i, false)
	}
	for i, name := range []string{"crm", "wiki", "crm", "wiki"} {
		if !fail(l, ps[name], "10.0.0.4", "dave", i, true) {
			t.Fatalf("directory attempt %d refused", i)
		}
	}
	for _, name := range []string{"crm", "wiki"} {
		v := probe(ps[name], "10.0.0.4", "dave")
		if v.Allowed || v.Scope != ScopeDirectory {
			t.Errorf("%s open after the directory budget: %+v", name, v)
		}
		if !ps[name].DirectoryLocked("Dave") {
			t.Errorf("%s: DirectoryLocked", name)
		}
	}
	if v := probe(ps["own"], "10.0.0.4", "dave"); !v.Allowed {
		t.Errorf("own-password profile closed by the directory lock: %+v", v)
	}
	if ev.count(events.Lock, func(e events.Event) bool { return e.Data["scope"] == ScopeDirectory && e.Account == "dave" }) != 1 {
		t.Error("lock{scope=directory} not emitted")
	}
	// Failures the directory does not count for its lockout do not count.
	l2, _, _, _ := newTest(t, nil)
	ps2 := policies(t, l2, cfg, map[string]bool{"crm": true}, "crm", "wiki")
	for i, reason := range []string{"unknown_account", "not_member", "must_change", "disabled"} {
		h := l2.HashPassword([]byte(fmt.Sprint(i)))
		p := ps2[[]string{"crm", "wiki"}[i%2]]
		if p.PreBind("10.0.0.5", "erin", h).Allowed {
			p.Record(Outcome{IP: "10.0.0.5", Account: "erin", PwHash: h, Reason: reason, Directory: true})
		}
	}
	if _, n := ps2["crm"].FailuresIn(ScopeDirectory, "", "erin"); n != 0 {
		t.Errorf("directory counted %d failures the directory does not count", n)
	}
}

// TestScope_DirectoryBeforeADLockout: a continuous attack that rotates
// over every auth = "upstream" application never brings the directory's
// bad-password count to 5 (Samba, the strictest common threshold) with
// the defaults: the directory lock lasts as long as the lockout
// observation window (G-05, SPEC §38.1).
func TestScope_DirectoryBeforeADLockout(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	names := []string{"a", "b", "c", "d", "e"}
	dir := map[string]bool{}
	for _, n := range names {
		dir[n] = true
	}
	ps := policies(t, l, cfg, dir, names...)
	const observation = 30 * time.Minute
	const samba = 5
	var bad int
	var last time.Time
	maxBad, i := 0, 0
	for step := 0; step < 12*60; step++ { // one attempt per application every 10 s for 2 h
		for _, n := range names {
			if fail(l, ps[n], fmt.Sprintf("10.1.%d.%d", step%250, i%250), "frank", i, true) {
				// The directory: a bad password after a quiet observation
				// window starts the count again.
				if !last.IsZero() && cl.now().Sub(last) > observation {
					bad = 0
				}
				bad++
				last = cl.now()
				maxBad = max(maxBad, bad)
			}
			i++
		}
		cl.add(10 * time.Second)
	}
	if maxBad >= samba {
		t.Errorf("FINDING: the directory saw %d bad passwords within its observation window (threshold %d)", maxBad, samba)
	}
}

// TestScope_SuccessClearsOnlyApp: a success clears the counter of its
// application only; the total and directory counters keep their failures
// until the window passes.
func TestScope_SuccessClearsOnlyApp(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	ps := policies(t, l, cfg, map[string]bool{"a": true}, "a")
	for i := 0; i < 2; i++ {
		fail(l, ps["a"], "10.0.0.6", "gina", i, true)
	}
	h := l.HashPassword([]byte("right"))
	ps["a"].PreBind("10.0.0.6", "gina", h)
	ps["a"].Record(Outcome{IP: "10.0.0.6", Account: "gina", PwHash: h, OK: true, Directory: true})
	for sc, want := range map[string]int{ScopeApp: 0, ScopeAll: 2, ScopeDirectory: 2} {
		if _, n := ps["a"].FailuresIn(sc, "", "gina"); n != want {
			t.Errorf("%s: %d failures, want %d", sc, n, want)
		}
	}
	cl.add(cfg.AccountTotal.Window.D() + time.Second)
	if _, n := ps["a"].FailuresIn(ScopeAll, "", "gina"); n != 0 {
		t.Errorf("total failures outlived the window: %d", n)
	}
}

// TestScope_NegativeCachePerApp: a password refused in one application
// may be the separate password of another (SPEC §31.3): the negative
// cache does not refuse it there.
func TestScope_NegativeCachePerApp(t *testing.T) {
	l, _, _, _ := newTest(t, nil)
	ps := policies(t, l, config.Default().Ratelimit, nil, "a", "b")
	h := l.HashPassword([]byte("app-password-of-b"))
	ps["a"].PreBind("10.0.0.7", "hana", h)
	ps["a"].Record(Outcome{IP: "10.0.0.7", Account: "hana", PwHash: h, Reason: "invalid_password"})
	if v := ps["a"].PreBind("10.0.0.7", "hana", h); v.Allowed || v.Reason != ReasonNegativeCache {
		t.Errorf("a: %+v", v)
	}
	if v := ps["b"].PreBind("10.0.0.7", "hana", h); !v.Allowed {
		t.Errorf("b refused a pair cached in a: %+v", v)
	}
}

// TestScope_EscalationPerScope: an expired lock of one application puts
// only that application on probation.
func TestScope_EscalationPerScope(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	ps := policies(t, l, cfg, nil, "a", "b")
	for i := 0; i < 3; i++ {
		fail(l, ps["a"], "10.0.0.8", "ivan", i, false)
	}
	cl.add(cfg.Account.LockDuration.D() + time.Second)
	fail(l, ps["a"], "10.0.0.8", "ivan", 10, false)
	if v := probe(ps["a"], "10.0.0.8", "ivan"); v.Allowed || v.Scope != ScopeApp {
		t.Errorf("a not re-locked on probation: %+v", v)
	}
	fail(l, ps["b"], "10.0.0.8", "ivan", 11, false)
	if v := probe(ps["b"], "10.0.0.8", "ivan"); !v.Allowed {
		t.Errorf("b on probation after a lock of a: %+v", v)
	}
}

// TestScope_UnlockEverywhere: Unlock of an account removes the locks of
// every scope and application and reports each one.
func TestScope_UnlockEverywhere(t *testing.T) {
	l, _, ev, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	ps := policies(t, l, cfg, map[string]bool{"a": true, "b": true}, "a", "b")
	for i := 0; i < 3; i++ {
		fail(l, ps["a"], "10.0.0.9", "jane", i, true)
	}
	fail(l, ps["b"], "10.0.0.9", "jane", 9, true)
	if got := len(l.AccountLocks("jane", l.now())); got != 2 { // app a and directory
		t.Fatalf("locks = %+v", l.AccountLocks("jane", l.now()))
	}
	if !l.Unlock(TargetAccount, "Jane", SourceAPI) {
		t.Fatal("unlock")
	}
	if len(l.AccountLocks("jane", l.now())) != 0 {
		t.Error("locks left")
	}
	if ev.count(events.Unlock, func(e events.Event) bool { return e.Account == "jane" && e.Data["source"] == SourceAPI }) != 2 {
		t.Errorf("unlock events: %+v", ev.ev)
	}
	for _, sc := range []string{ScopeApp, ScopeAll, ScopeDirectory} {
		if _, n := ps["a"].FailuresIn(sc, "", "jane"); n != 0 {
			t.Errorf("%s window kept after unlock: %d", sc, n)
		}
	}
}

// TestScope_DirectoryInFlightLocal: a profile with own passwords that
// may check the directory password (transition period, capture) reserves
// its binds in the directory counter, so binds sent at once from it do
// not take the directory past its budget; the directory lock does not
// close its own-password binds (G-05, SPEC §38.1).
func TestScope_DirectoryInFlightLocal(t *testing.T) {
	l, _, _, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	cfg.Account.MaxFailures = 10
	ps := policies(t, l, cfg, map[string]bool{"crm": true}, "crm", "own")
	for i := 0; i < 3; i++ {
		if !fail(l, ps["crm"], "10.0.0.6", "frank", i, true) {
			t.Fatalf("directory attempt %d refused", i)
		}
	}
	// One more directory password fits the budget: the second bind sent
	// at once is refused before the directory.
	h1, h2 := l.HashPassword([]byte("burst-1")), l.HashPassword([]byte("burst-2"))
	if !ps["own"].PreBind("10.0.0.6", "frank", h1).Allowed {
		t.Fatal("the first bind of the burst refused")
	}
	if v := ps["own"].PreBind("10.0.0.6", "frank", h2); v.Allowed {
		t.Fatal("FINDING: a second bind in flight past the directory budget admitted")
	}
	ps["own"].Record(Outcome{IP: "10.0.0.6", Account: "frank", PwHash: h1, Reason: "invalid_password", Directory: true, Elapsed: time.Millisecond})
	if !ps["own"].DirectoryLocked("frank") {
		t.Fatal("the fourth directory password did not lock the account in the directory")
	}
	if v := probe(ps["own"], "10.0.0.6", "frank"); !v.Allowed {
		t.Errorf("the directory lock closed the own passwords: %+v", v)
	}
	if v := probe(ps["crm"], "10.0.0.6", "frank"); v.Allowed || v.Scope != ScopeDirectory {
		t.Errorf("the directory lock left an auth = \"upstream\" profile open: %+v", v)
	}
}
