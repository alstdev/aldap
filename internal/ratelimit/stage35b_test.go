package ratelimit

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
)

// TestAddress_RepeatedAccount: repeated wrong passwords of one account do
// not lock the address; the account counters cover them (scenario 347).
func TestAddress_RepeatedAccount(t *testing.T) {
	l, _, ev, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	cfg.IP.MaxFailures = 3
	cfg.Account.MaxFailures = 50
	cfg.AccountTotal.MaxFailures = 50
	ps := policies(t, l, cfg, nil, "chat")
	for i := 0; i < 20; i++ {
		if !fail(l, ps["chat"], "198.51.100.7", "gina", i, false) {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if ip, _ := ps["chat"].Failures("198.51.100.7", "gina"); ip != 1 {
		t.Errorf("address counted %d accounts, want 1", ip)
	}
	if n := ev.count(events.Lock, func(e events.Event) bool { return e.Data["target"] == TargetIP }); n != 0 {
		t.Errorf("FINDING: one account locked the address (%d locks)", n)
	}
}

// TestAddress_DistinctAccountsOneApp: ip.max_failures different accounts
// lock the address in their application only; the other application on
// the same address keeps working, binds and searches (scenario 347).
func TestAddress_DistinctAccountsOneApp(t *testing.T) {
	l, _, ev, _ := newTest(t, nil)
	cfg := config.Default().Ratelimit
	cfg.IP.MaxFailures = 5
	ps := policies(t, l, cfg, nil, "chat", "mail")
	for i := 0; i < 5; i++ {
		if !fail(l, ps["chat"], "198.51.100.8", fmt.Sprintf("user%d", i), i, false) {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if ev.count(events.Lock, func(e events.Event) bool {
		return e.Data["target"] == TargetIP && e.Data["scope"] == ScopeApp && e.Data["profile"] == "chat" && e.Failures == 5
	}) != 1 {
		t.Fatalf("lock{ip, scope=app, profile=chat} missing: %+v", ev.ev)
	}
	if v := probe(ps["chat"], "198.51.100.8", "user9"); v.Allowed || v.Reason != ReasonIPLocked || v.Scope != ScopeApp {
		t.Errorf("chat open to the locked address: %+v", v)
	}
	if v := ps["chat"].PreSearch("198.51.100.8", ""); v.Allowed || v.Reason != ReasonIPLocked || v.Code != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("chat search from the locked address: %+v", v)
	}
	if v := probe(ps["mail"], "198.51.100.8", "user9"); !v.Allowed {
		t.Errorf("mail closed by the lock of chat: %+v", v)
	}
	if v := ps["mail"].PreSearch("198.51.100.8", ""); !v.Allowed {
		t.Errorf("mail search closed by the lock of chat: %+v", v)
	}
	if _, ok := l.IPLocked("198.51.100.8", l.now()); !ok {
		t.Error("IPLocked does not report the lock of one application")
	}
}

// TestAddress_EverywhereByHand: a lock by hand and a trap lock close every
// application, as before (SPEC §38.2).
func TestAddress_EverywhereByHand(t *testing.T) {
	l, _, _, cl := newTest(t, nil)
	ps := policies(t, l, config.Default().Ratelimit, nil, "chat", "mail")
	l.Lock(TargetIP, "198.51.100.9", cl.now().Add(time.Hour), SourceAPI, "scan", false)
	l.LockIP("198.51.100.10", cl.now().Add(time.Hour), "honeytoken")
	for _, ip := range []string{"198.51.100.9", "198.51.100.10"} {
		for _, name := range []string{"chat", "mail"} {
			if v := probe(ps[name], ip, "anyone"); v.Allowed || v.Scope != ScopeAll {
				t.Errorf("%s open to %s: %+v", name, ip, v)
			}
		}
	}
}

// TestUnlockIn: one lock of an account or an address is removed in its
// application; the others stay (scenario 348).
func TestUnlockIn(t *testing.T) {
	l, _, ev, cl := newTest(t, nil)
	cfg := config.Default().Ratelimit
	cfg.IP.MaxFailures = 3
	ps := policies(t, l, cfg, nil, "chat", "mail")
	for i := 0; i < 3; i++ {
		fail(l, ps["chat"], "198.51.100.11", "hana", i, false)
	}
	l.LockAccount("hana", cl.now().Add(time.Hour), SourceAPI)
	for i := 0; i < 3; i++ {
		fail(l, ps["mail"], "198.51.100.12", fmt.Sprintf("u%d", i), i, false)
	}
	if !l.UnlockIn(TargetAccount, "Hana", ScopeApp, "chat", SourcePanel) {
		t.Fatal("the lock of chat not removed")
	}
	if l.UnlockIn(TargetAccount, "hana", ScopeApp, "chat", SourcePanel) {
		t.Error("a removed lock removed twice")
	}
	if v := probe(ps["mail"], "198.51.100.13", "hana"); v.Allowed || v.Scope != ScopeAll {
		t.Errorf("the lock everywhere went with the lock of chat: %+v", v)
	}
	if ev.count(events.Unlock, func(e events.Event) bool {
		return e.Data["scope"] == ScopeApp && e.Data["profile"] == "chat" && e.Data["source"] == SourcePanel
	}) != 1 {
		t.Error("unlock{scope=app, profile=chat} missing")
	}
	if !l.UnlockIn(TargetIP, "198.51.100.12", ScopeApp, "mail", SourceAPI) {
		t.Fatal("the lock of the address in mail not removed")
	}
	if v := probe(ps["mail"], "198.51.100.12", "u9"); !v.Allowed {
		t.Errorf("mail closed after the lock was removed: %+v", v)
	}
	if ip, _ := ps["mail"].Failures("198.51.100.12", ""); ip != 0 {
		t.Errorf("the window of the removed lock keeps %d accounts", ip)
	}
	if l.UnlockIn("group", "x", ScopeAll, "", SourceAPI) {
		t.Error("an unknown target unlocked")
	}
}
