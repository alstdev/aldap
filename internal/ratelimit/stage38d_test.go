package ratelimit

import (
	"testing"
	"time"

	"aldap/internal/config"
)

// TestTechnicalLogin_ElsewhereUnknown is TESTING.md 476: the name of a
// technical login typed in another application locks an unknown name there,
// as any other, and never the login in its own application (SPEC §43.7).
func TestTechnicalLogin_ElsewhereUnknown(t *testing.T) {
	const app = "cn=app,ou=services,dc=aldap"
	run := func(name string) (refusals []string) {
		l, _, _, cl := newTest(t, nil)
		others := []string{"chat", "mail", "crm", "vpn", "print"}
		ps := policies(t, l, config.Default().Ratelimit, map[string]bool{"mail": true}, append([]string{"wiki"}, others...)...)
		ps["wiki"].SetTechnical(app, nil)
		good := l.HashPassword([]byte("right"))
		for i := range 24 * 60 {
			for j, n := range others {
				pw := l.HashPassword([]byte{byte(i), byte(i >> 8), byte(j)})
				v := ps[n].PreBind("10.9.0.1", name, pw)
				refusals = append(refusals, v.Reason)
				if v.Allowed {
					ps[n].Record(Outcome{IP: "10.9.0.1", Account: name, PwHash: pw, Reason: "unknown_account", Elapsed: time.Millisecond})
				}
			}
			if v := ps["wiki"].PreBind("10.1.0.9", app, good); !v.Allowed {
				t.Fatalf("after %d minutes the application cannot sign in: %+v", i, v)
			}
			ps["wiki"].Record(Outcome{IP: "10.1.0.9", Account: app, PwHash: good, OK: true, Elapsed: time.Millisecond})
			cl.add(time.Minute)
		}
		if len(l.AccountLocks(name, cl.now())) == 0 {
			t.Errorf("%s is not locked where it is unknown", name)
		}
		return refusals
	}
	login, stranger := run(app), run("cn=nobody,ou=services,dc=aldap")
	for i := range login {
		if login[i] != stranger[i] {
			t.Fatalf("attempt %d: %q for the login, %q for an unknown name", i, login[i], stranger[i])
		}
	}
	l, _, _, cl := newTest(t, nil)
	p := policies(t, l, config.Default().Ratelimit, nil, "wiki")["wiki"].SetTechnical(app, nil)
	l.Lock(TargetAccount, app, cl.now().Add(time.Hour), SourcePanel, "by hand", false)
	if probe(p, "10.1.0.9", app).Allowed {
		t.Error("a lock by hand does not hold")
	}
}

// TestTechnicalLogin_KnownAddress is TESTING.md 477 and 478 at the counters:
// wrong passwords from a known address do not close it, one after another
// and at once; those from another address close that one. The rate of binds
// holds for both.
func TestTechnicalLogin_KnownAddress(t *testing.T) {
	const app = "cn=app,ou=services,dc=aldap"
	l, _, _, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	p := policies(t, l, cfg, nil, "wiki")["wiki"].SetTechnical(app, func(ip string) bool { return ip == "10.1.0.9" })
	for i := range 100 {
		if !fail(l, p, "10.1.0.9", app, i, false) {
			t.Fatalf("wrong password %d is not checked", i)
		}
		cl.add(time.Second)
	}
	if v := probe(p, "10.1.0.9", "somebody"); !v.Allowed {
		t.Errorf("people cannot sign in through the application: %+v", v)
	}
	if locks := l.Locks(); len(locks) != 0 {
		t.Errorf("locks: %+v", locks)
	}
	cl.add(time.Minute)
	admitted := 0
	for i := range 3 * cfg.IP.BindBurst {
		if p.PreBind("10.1.0.9", app, l.HashPassword([]byte{byte(i), 'x'})).Allowed {
			admitted++
		}
	}
	if admitted != cfg.IP.BindBurst {
		t.Errorf("%d binds at once are admitted, want the rate limit of %d", admitted, cfg.IP.BindBurst)
	}
	for i := range cfg.Account.MaxFailures {
		fail(l, p, "10.1.0.1", app, i, false)
	}
	if v := probe(p, "10.1.0.1", app); v.Allowed || v.Reason != ReasonIPLocked {
		t.Errorf("an address the login never signed in from stays open: %+v", v)
	}
}
