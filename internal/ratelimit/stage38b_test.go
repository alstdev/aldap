package ratelimit

import (
	"fmt"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
)

// slowAttempts makes one wrong attempt every pace for a day, rotating over
// the profiles, and returns the highest count a directory reached that
// forgets wrong passwords 30 minutes after the last one.
func slowAttempts(t *testing.T, pace time.Duration, names ...string) (highest int) {
	t.Helper()
	l, _, _, cl := newTest(t, nil)
	dir := map[string]bool{}
	for _, n := range names {
		dir[n] = true
	}
	ps := policies(t, l, config.Default().Ratelimit, dir, names...)
	start := cl.now()
	var last time.Time
	bad := 0
	for i := 0; cl.now().Sub(start) < 24*time.Hour; i++ {
		if fail(l, ps[names[i%len(names)]], "10.1.0.1", "frank", i, true) {
			if !last.IsZero() && cl.now().Sub(last) >= config.DirectoryCounterReset {
				bad = 0
			}
			bad++
			last, highest = cl.now(), max(highest, bad)
		}
		cl.add(pace)
	}
	return highest
}

// TestDirectoryLock_AnyPace: whatever the pace of the wrong passwords, the
// directory never counts more than account_directory.max_failures of them,
// so it does not lock the account itself (SPEC §38.1).
func TestDirectoryLock_AnyPace(t *testing.T) {
	limit := config.Default().Ratelimit.AccountDirectory.MaxFailures
	for _, c := range []struct {
		pace  time.Duration
		names []string
	}{
		{time.Second, []string{"a"}},
		{3*time.Minute + 21*time.Second, []string{"a", "b"}},
		{5*time.Minute + time.Second, []string{"a"}},
		{12 * time.Minute, []string{"a"}},
		{20 * time.Minute, []string{"a", "b"}},
		{29 * time.Minute, []string{"a"}},
		{31 * time.Minute, []string{"a"}},
	} {
		t.Run(fmt.Sprintf("%s_%d", c.pace, len(c.names)), func(t *testing.T) {
			if n := slowAttempts(t, c.pace, c.names...); n > limit {
				t.Errorf("the directory counted %d wrong passwords in a row, the limit is %d", n, limit)
			}
		})
	}
}

// TestDirectoryLock_SuccessEndsRun: a right password the directory
// accepted ends the run of slow failures, as in the directory itself.
func TestDirectoryLock_SuccessEndsRun(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	p := policies(t, l, cfg, map[string]bool{"a": true}, "a")["a"]
	for i := range 20 {
		if !fail(l, p, "10.1.0.1", "frank", i, true) {
			t.Fatalf("attempt %d refused", i)
		}
		cl.add(20 * time.Minute)
		if i%2 == 1 {
			h := l.HashPassword([]byte("right"))
			if v := p.PreBind("10.1.0.2", "frank", h); !v.Allowed {
				t.Fatalf("the right password after attempt %d: %+v", i, v)
			}
			p.Record(Outcome{IP: "10.1.0.2", Account: "frank", PwHash: h, OK: true, Directory: true, Elapsed: time.Millisecond})
			cl.add(20 * time.Minute)
		}
	}
}

// TestTechnicalLogin_ByAddress: wrong passwords of the technical login of
// an application close the address they came from, in that application; the
// login keeps working from other addresses (SPEC §42.7, TESTING 456).
func TestTechnicalLogin_ByAddress(t *testing.T) {
	l, _, ev, cl := newTest(t, nil)
	const app = "cn=app,ou=services,dc=aldap"
	ps := policies(t, l, config.Default().Ratelimit, nil, "wiki", "chat")
	p := ps["wiki"]
	p.SetTechnical(app, nil)
	good := l.HashPassword([]byte("right"))
	refusedStranger := 0
	for i := range 24 * 60 {
		if v := p.PreBind("10.1.0.9", app, good); !v.Allowed {
			t.Fatalf("minute %d: the login is refused from its own address: %+v", i, v)
		}
		p.Record(Outcome{IP: "10.1.0.9", Account: app, PwHash: good, OK: true, Elapsed: time.Millisecond})
		for j := range 3 {
			if !fail(l, p, "10.1.0.1", app, i*3+j, false) {
				refusedStranger++
			}
		}
		cl.add(time.Minute)
	}
	if refusedStranger == 0 {
		t.Error("the address with the wrong passwords was never closed")
	}
	if n := ev.count(events.Lock, func(e events.Event) bool { return e.Data["target"] != TargetIP }); n != 0 {
		t.Errorf("%d locks of something else than an address", n)
	}
	if n := ev.count(events.Lock, func(e events.Event) bool {
		return e.Data["target"] == TargetIP && e.Data["scope"] == ScopeApp && e.Data["profile"] == "wiki"
	}); n == 0 {
		t.Error("no lock of the address in the application")
	}
	if locks := l.AccountLocks(app, cl.now()); len(locks) != 0 {
		t.Errorf("the login itself is locked: %+v", locks)
	}
	for i := 0; probe(p, "10.1.0.1", "somebody").Allowed; i++ { // close it once more
		if i > 10 {
			t.Fatal("the address stays open")
		}
		fail(l, p, "10.1.0.1", app, 100000+i, false)
	}
	if v := probe(ps["chat"], "10.1.0.1", "somebody"); !v.Allowed {
		t.Errorf("the address is closed in another application: %+v", v)
	}
	if v := probe(p, "10.1.0.1", app); v.Allowed || v.Reason != ReasonIPLocked {
		t.Errorf("the address signs in with the login: %+v", v)
	}
	if !l.Unlock(TargetIP, "10.1.0.1", SourceAPI) {
		t.Fatal("nothing unlocked")
	}
	if v := probe(p, "10.1.0.1", app); !v.Allowed {
		t.Errorf("after the unlock: %+v", v)
	}
}

// TestTechnicalLogin_InFlight: binds of the technical login sent at once
// from one address cannot go past the limit either, and a lock by hand of
// the login still holds everywhere.
func TestTechnicalLogin_InFlight(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	const app = "cn=app,ou=services,dc=aldap"
	cfg := config.Default().Ratelimit
	p := policies(t, l, cfg, nil, "wiki")["wiki"]
	p.SetTechnical(app, nil)
	admitted := 0
	for i := range 20 {
		if p.PreBind("10.1.0.1", app, l.HashPassword([]byte(fmt.Sprintf("w-%d", i)))).Allowed {
			admitted++
		}
	}
	if admitted != cfg.Account.MaxFailures {
		t.Errorf("%d binds admitted at once, want %d", admitted, cfg.Account.MaxFailures)
	}
	if v := p.PreBind("10.1.0.9", app, l.HashPassword([]byte("right"))); !v.Allowed {
		t.Errorf("another address waits for them: %+v", v)
	}
	l.Lock(TargetAccount, app, cl.now().Add(time.Hour), SourceAPI, "by hand", false)
	if v := probe(p, "10.1.0.9", app); v.Allowed {
		t.Error("a lock by hand does not hold")
	}
}

// TestPageTry_SharesBudget: passwords in flight on the pages and in the
// applications share the budget of the directory counter (SPEC §38.1).
func TestPageTry_SharesBudget(t *testing.T) {
	l, _, _, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	cfg.AccountDirectory.MaxFailures = 7
	ps := policies(t, l, cfg, map[string]bool{"crm": true, "wiki": true}, "crm", "wiki")
	page, err := l.UserPage(cfg)
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	for i := range 10 {
		for _, n := range []string{"crm", "wiki"} {
			if ps[n].PreBind("10.0.0.6", "frank", l.HashPassword([]byte(fmt.Sprintf("b-%s-%d", n, i)))).Allowed {
				asked++
			}
		}
	}
	if want := 2 * cfg.Account.MaxFailures; asked != want {
		t.Fatalf("%d binds in flight, want %d", asked, want)
	}
	first, ok := page.PageTry("frank", true)
	if !ok {
		t.Fatal("the last place is refused")
	}
	if _, ok := page.PageTry("frank", true); ok {
		t.Error("the page goes past the budget of the directory")
	}
	if _, ok := page.PageTry("frank", false); !ok {
		t.Error("a password the directory does not check is refused by its budget")
	}
	if v := ps["crm"].PreBind("10.0.0.7", "frank", l.HashPassword([]byte("more"))); v.Allowed {
		t.Error("an application goes past the budget with the page in flight")
	}
	first.Done()
	first.Done()
	again, ok := page.PageTry("frank", true)
	if !ok {
		t.Fatal("the place of an attempt that ended is not given back")
	}
	if _, ok := page.PageTry("frank", true); ok {
		t.Error("Done twice gave two places back")
	}
	again.Failed(true)
	if li, locked := page.PageLocked("frank", true); locked {
		t.Errorf("one failure locks: %+v", li)
	}
}

// TestPageTry_CountsAndLocks: a wrong password of a page counts for all
// applications and, checked by the directory, for the directory; a lost
// answer counts for the directory only.
func TestPageTry_CountsAndLocks(t *testing.T) {
	l, _, _, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	page, err := l.UserPage(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cfg.AccountDirectory.MaxFailures {
		a, ok := page.PageTry("Frank", true)
		if !ok {
			t.Fatalf("attempt %d refused", i)
		}
		if i%2 == 0 {
			a.Failed(true)
		} else {
			a.NoAnswer()
		}
		a.Done()
	}
	if li, locked := page.PageLocked("frank", true); !locked || li.Scope != ScopeDirectory {
		t.Errorf("after %d passwords: %+v %v", cfg.AccountDirectory.MaxFailures, li, locked)
	}
	if _, ok := page.PageTry("frank", true); ok {
		t.Error("the directory is asked under its lock")
	}
	if _, locked := page.PageLocked("frank", false); locked {
		t.Error("the lock of the directory closes the page itself")
	}
	own := 0
	for ; own < 100; own++ {
		a, ok := page.PageTry("frank", false)
		if !ok {
			break
		}
		if own == 0 && a.Directory() {
			t.Error("an attempt under the lock of the directory may ask it")
		}
		a.Failed(false)
	}
	if want := cfg.AccountTotal.MaxFailures - (cfg.AccountDirectory.MaxFailures+1)/2; own != want {
		t.Errorf("the account is locked after %d more, want %d: a lost answer counts for the directory only", own, want)
	}
}

// TestPageTry_Resolve: an attempt moves to the account the typed name
// belongs to and gives the place of the name back.
func TestPageTry_Resolve(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	cfg.AccountTotal.MaxFailures = 1
	cfg.AllowAccounts = []string{"svc-monitor"}
	page, err := l.UserPage(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := page.PageTry("frank@example.org", false)
	if !ok || !a.Resolve("franklin") {
		t.Fatal("refused")
	}
	if b, ok := page.PageTry("frank@example.org", false); !ok {
		t.Error("the place of the typed name is not given back")
	} else {
		b.Done()
	}
	if _, ok := page.PageTry("franklin", false); ok {
		t.Error("the resolved account holds no place")
	}
	a.Failed(false)
	if _, locked := page.PageLocked("franklin", false); !locked {
		t.Error("the resolved account is not counted")
	}
	b, ok := page.PageTry("frank@example.org", false)
	if !ok || b.Resolve("franklin") {
		t.Error("an attempt moves to a locked account")
	}
	b.Done()
	for range 5 {
		for _, name := range []string{"svc-monitor", ""} {
			a, ok := page.PageTry(name, true)
			if !ok {
				t.Fatalf("%q is limited", name)
			}
			a.Failed(true)
		}
	}
	if locks := l.AccountLocks("svc-monitor", cl.now()); len(locks) != 0 {
		t.Errorf("an account that is never locked: %+v", locks)
	}
}

// TestRecord_NoAnswer: a password sent to the directory without an answer
// may have been counted there, so it counts towards the directory lock; it
// does not count as a wrong password of the application or the address.
func TestRecord_NoAnswer(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	ps := policies(t, l, cfg, map[string]bool{"crm": true, "wiki": false}, "crm", "wiki")
	p, sent := ps["crm"], 0
	for i := range 20 {
		h := l.HashPassword([]byte(fmt.Sprintf("lost-%d", i)))
		if !p.PreBind("10.0.0.6", "frank", h).Allowed {
			break
		}
		sent++
		p.Record(Outcome{IP: "10.0.0.6", Account: "frank", PwHash: h, Reason: ReasonNoAnswer, Directory: true})
		cl.add(time.Second)
	}
	if sent != cfg.AccountDirectory.MaxFailures {
		t.Errorf("%d passwords sent without an answer, want %d", sent, cfg.AccountDirectory.MaxFailures)
	}
	if v := probe(ps["wiki"], "10.0.0.6", "frank"); !v.Allowed {
		t.Errorf("an application with passwords of its own is closed: %+v", v)
	}
	locks := l.AccountLocks("frank", cl.now())
	if len(locks) != 1 || locks[0].Scope != ScopeDirectory {
		t.Errorf("locks = %+v", locks)
	}
	// Without the password sent, nothing is counted.
	for i := range 20 {
		h := l.HashPassword([]byte(fmt.Sprintf("down-%d", i)))
		if v := p.PreBind("10.0.0.6", "grace", h); !v.Allowed {
			t.Fatalf("attempt %d while the directory is down: %+v", i, v)
		}
		p.Record(Outcome{IP: "10.0.0.6", Account: "grace", PwHash: h, Reason: ReasonNoAnswer})
		cl.add(time.Second)
	}
}

// TestClosed: a look at the locks that counts nothing.
func TestClosed(t *testing.T) {
	for name, set := range map[string]func(l *Limiter, until time.Time){
		"account":  func(l *Limiter, until time.Time) { l.Lock(TargetAccount, "frank", until, SourceAPI, "", false) },
		"address":  func(l *Limiter, until time.Time) { l.LockIP("10.0.0.6", until, SourceAPI) },
		"lockdown": func(l *Limiter, _ time.Time) { l.SetLockdown(true, SourceAPI) },
	} {
		t.Run(name, func(t *testing.T) {
			l, _, _, cl := newTest(t, nil)
			p := policies(t, l, config.Default().Ratelimit, nil, "crm")["crm"]
			for range 100 {
				if v, closed := p.Closed("10.0.0.6", "frank"); closed {
					t.Fatalf("closed without a lock: %+v", v)
				}
			}
			set(l, cl.now().Add(time.Hour))
			if v, closed := p.Closed("10.0.0.6", "frank"); !closed || v.Allowed {
				t.Errorf("%+v %v", v, closed)
			}
		})
	}
}

// TestAccountKey_Printable: the key of a name can be shown and typed: a
// character that is not printed is U+FFFD in it, and a name without one
// keeps its key.
func TestAccountKey_Printable(t *testing.T) {
	for in, want := range map[string]string{
		" Frank ": "frank", "Іван.Коваль@example.org": "іван.коваль", `CORP\Frank`: "frank", "o'neil (it)": "o'neil (it)",
		"fra\x1b[2Knk": "fra\uFFFD[2knk", "frank\r\nroot": "frank\uFFFD\uFFFDroot", "fr\u202eank": "fr\uFFFDank", "fr\xffank": "fr\uFFFDank", "fr\u0085ank": "fr\uFFFDank",
	} {
		if got := AccountKey(in); got != want {
			t.Errorf("AccountKey(%q) = %q, want %q", in, got, want)
		}
	}
}
