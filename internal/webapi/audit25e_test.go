package webapi

import (
	"fmt"
	"testing"
	"time"
)

// Stage 25e audit: regression tests of the findings in the web API of the
// core (docs/AUDIT.md, «Stage 25e»).

// auditLimits are the default web sign-in limits ([ratelimit.ip] and
// [ratelimit.account]).
var auditLimits = limits{
	ip:      limit{max: 20, window: 5 * time.Minute, lock: 15 * time.Minute},
	account: limit{max: 3, window: 10 * time.Minute, lock: 15 * time.Minute},
}

// floodCounters fills the counter table with one failure for each of many
// invented names, as cheap failed checks from the internet do.
func floodCounters(c *counters, app string, n int, now time.Time) {
	for i := 0; i < n; i++ {
		c.fail(app, "203.0.113.1", fmt.Sprintf("flood%d", i), auditLimits, now)
	}
}

// TestAudit25e_CountersFull_NewTargetIsCounted: a table filled by a flood
// of invented names must not stop counting new targets (finding E-1, the
// class of Stage 14 A5-4). Before the fix a full table answered «not
// counted»: the victim was never locked and could be guessed without end.
func TestAudit25e_CountersFull_NewTargetIsCounted(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	floodCounters(c, AppPortal, maxCounters, now)
	later := now.Add(time.Minute)
	for i := 0; i < auditLimits.account.max; i++ {
		c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, later)
	}
	if !c.blocked(AppPortal, "192.0.2.9", "victim", auditLimits, later) {
		t.Error("the account is not locked after the limit: a full table switched the account limit off")
	}
	if len(c.m) > maxCounters {
		t.Errorf("the table grew past its bound: %d", len(c.m))
	}
	// The admin panel shares the table: its limits hold as well.
	for i := 0; i < auditLimits.account.max; i++ {
		c.fail(AppAdmin, "198.51.100.8", "admin1", auditLimits, later)
	}
	if !c.blocked(AppAdmin, "192.0.2.9", "admin1", auditLimits, later) {
		t.Error("the panel account is not locked: the page's flood switched the panel limit off")
	}
}

// TestAudit25e_CountersFull_PartialCountSurvives: the flood that makes room
// must not wipe a count in progress; otherwise a flood resets the victim's
// failures and buys new guesses.
func TestAudit25e_CountersFull_PartialCountSurvives(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < auditLimits.account.max-1; i++ {
		c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, now)
	}
	// One and a half tables of new names pass through.
	floodCounters(c, AppPortal, maxCounters*3/2, now.Add(time.Second))
	later := now.Add(time.Minute)
	c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, later)
	if !c.blocked(AppPortal, "192.0.2.9", "victim", auditLimits, later) {
		t.Error("the flood dropped the victim's failures: the last one did not lock the account")
	}
}

// TestAudit25e_CountersFull_OfLocksStillCounts: a table full of locks must
// make room too; a lock that expires first goes, a new target is counted.
func TestAudit25e_CountersFull_OfLocksStillCounts(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < maxCounters; i++ {
		id := counterID(AppPortal, TargetAccount, fmt.Sprintf("locked%d", i))
		c.m[id] = &counter{Key: fmt.Sprintf("locked%d", i), Target: TargetAccount, App: AppPortal, Failures: 3, First: now,
			Until: now.Add(time.Duration(i+1) * time.Second)}
	}
	later := now.Add(time.Millisecond)
	for i := 0; i < auditLimits.account.max; i++ {
		c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, later)
	}
	if !c.blocked(AppPortal, "192.0.2.9", "victim", auditLimits, later) {
		t.Error("a table of locks stopped counting a new account")
	}
	if len(c.m) > maxCounters {
		t.Errorf("the table grew past its bound: %d", len(c.m))
	}
	// The locks that expire last are kept.
	if r := c.m[counterID(AppPortal, TargetAccount, fmt.Sprintf("locked%d", maxCounters-1))]; r == nil {
		t.Error("the lock that lasts longest was dropped")
	}
}

// TestAudit25e_IPv6Rotation_SameNetworkCounts: the addresses of one IPv6
// /64 are one target of the address limit (finding E-2). Before the fix
// every address of the network had its own budget, so one client with a
// /64 never reached the limit.
func TestAudit25e_IPv6Rotation_SameNetworkCounts(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < auditLimits.ip.max; i++ {
		c.fail(AppPortal, fmt.Sprintf("2001:db8:1:2::%x", i+1), fmt.Sprintf("name%d", i), auditLimits, now)
	}
	if !c.blocked(AppPortal, "2001:db8:1:2:ffff:ffff:ffff:fffe", "fresh", auditLimits, now) {
		t.Error("another address of the same /64 is not locked")
	}
	if !c.blocked(AppPortal, "2001:db8:1:2::1%eth0", "fresh", auditLimits, now) {
		t.Error("a zone changed the counted address")
	}
	if c.blocked(AppPortal, "2001:db8:1:3::1", "fresh", auditLimits, now) {
		t.Error("the next /64 is locked too")
	}
	// IPv4 addresses stay separate.
	for i := 0; i < auditLimits.ip.max; i++ {
		c.fail(AppPortal, "198.51.100.1", fmt.Sprintf("v4name%d", i), auditLimits, now)
	}
	if !c.blocked(AppPortal, "198.51.100.1", "fresh", auditLimits, now) || c.blocked(AppPortal, "198.51.100.2", "fresh", auditLimits, now) {
		t.Error("IPv4 addresses are not counted one by one")
	}
}

// TestAudit25e_PageChecksAreWebCalls: the password checks of the API for
// web containers run as web calls, so the hashing of the pages keeps to
// its share and the binds of applications keep the rest (finding E-3).
func TestAudit25e_PageChecksAreWebCalls(t *testing.T) {
	e, page := pageEnv(t)
	e.pageLogin("uma", "Not-the-Password-0")
	e.pageLogin("nobody", umaPass)
	if page.checks == 0 || page.notWeb != 0 {
		t.Fatalf("%d of %d password checks of the page were not web calls", page.notWeb, page.checks)
	}
}
