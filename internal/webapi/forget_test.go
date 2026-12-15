package webapi

import (
	"strings"
	"testing"
)

// TestForgetAccount: the sign-in counters of an account go from memory and
// from the store under every name it is counted by; the counters of an
// address and of another account stay (SPEC §27.5).
func TestForgetAccount(t *testing.T) {
	st := &memStore{m: map[string][]byte{}}
	e := newEnv(t, withCounters(st))
	now := e.clk.now()
	// An account key; any value works, its form does not matter here.
	key := strings.Repeat("d", 32)
	c := e.s.counters
	c.fail(AppPortal, "198.51.100.7", accountCounter("Dan.Brown", key), auditLimits, now)
	c.fail(AppAdmin, "198.51.100.7", "dan.brown", auditLimits, now)
	c.fail(AppPortal, "198.51.100.8", "eve", auditLimits, now)
	before := len(st.m)
	if n := e.s.ForgetAccount(key, " DAN.BROWN "); n != 2 {
		t.Fatalf("dropped %d counters, want 2", n)
	}
	if len(st.m) != before-2 {
		t.Fatalf("stored counters %d, want %d", len(st.m), before-2)
	}
	if c.blocked(AppPortal, "192.0.2.1", "eve", auditLimits, now) {
		t.Fatal("eve is locked after one failure")
	}
	if _, ok := c.m[counterID(AppPortal, TargetAccount, "eve")]; !ok {
		t.Fatal("the counter of another account went")
	}
	if n := e.s.ForgetAccount("", "nobody"); n != 0 {
		t.Fatalf("dropped %d for an unknown name", n)
	}
}
