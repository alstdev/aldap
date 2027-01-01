package webapi

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// TestCounters_AddressCountsAccounts: the counter of an address on a web
// page counts different accounts; repeated failures of one account do not
// lock the address (SPEC §38.2).
func TestCounters_AddressCountsAccounts(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	lim := limits{ip: limit{max: 3, window: 5 * time.Minute, lock: 15 * time.Minute}, account: limit{max: 50, window: 10 * time.Minute, lock: 15 * time.Minute}}
	now := time.Unix(1_800_000_000, 0)
	for range 20 {
		c.fail(AppPortal, "198.51.100.20", "ivan", lim, now)
	}
	if c.blocked(AppPortal, "198.51.100.20", "", lim, now) {
		t.Fatal("FINDING: one account locked the address")
	}
	var blocks []Block
	for i := range 2 {
		blocks = c.fail(AppPortal, "198.51.100.20", fmt.Sprintf("other%d", i), lim, now)
	}
	if len(blocks) != 1 || blocks[0].Target != TargetIP || !c.blocked(AppPortal, "198.51.100.20", "", lim, now) {
		t.Fatalf("three accounts did not lock the address: %+v", blocks)
	}
	if c.blocked(AppAdmin, "198.51.100.20", "", lim, now) {
		t.Error("the lock of the page closed the admin panel")
	}
}

// TestCounters_ForgetKeepsAddressCount: forgetting an account removes its
// name from the counters of addresses and keeps their count.
func TestCounters_ForgetKeepsAddressCount(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	lim := limits{ip: limit{max: 5, window: 5 * time.Minute, lock: 15 * time.Minute}, account: limit{max: 5, window: 10 * time.Minute, lock: 15 * time.Minute}}
	now := time.Unix(1_800_000_000, 0)
	c.fail(AppPortal, "198.51.100.21", "jana", lim, now)
	c.fail(AppPortal, "198.51.100.21", "kyrylo", lim, now)
	c.forgetAccount("Jana")
	r := c.m[counterID(AppPortal, TargetIP, "198.51.100.21")]
	if r == nil || r.Failures != 2 || slices.Contains(r.Names, "jana") || !slices.Contains(r.Names, "kyrylo") {
		t.Fatalf("address counter after forgetting: %+v", r)
	}
}
