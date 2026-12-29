package webapi

import (
	"testing"
	"time"
)

// TestStage38j_CountersClockPutBack: a lock and a count kept over a restart
// are counted from now on when the clock was put back meanwhile: the lock
// lasts as long as it was set and not until the old time comes again.
func TestStage38j_CountersClockPutBack(t *testing.T) {
	lim := limits{ip: limit{max: 50, window: time.Hour, lock: time.Hour}, account: limit{max: 3, window: 10 * time.Minute, lock: 15 * time.Minute}}
	log := New(Options{}).log
	begin := time.Unix(1_800_000_000, 0)
	fail := func(c *counters, name string, n int, now time.Time) {
		for range n {
			if end, ok := c.begin(AppAdmin, "192.0.2.1", name, lim, now); ok {
				c.fail(AppAdmin, "192.0.2.1", name, lim, now)
				end()
			}
		}
	}
	for _, back := range []time.Duration{0, time.Minute, 24 * time.Hour, 400 * 24 * time.Hour} {
		t.Run(back.String(), func(t *testing.T) {
			st := &memStore{m: map[string][]byte{}}
			c := newCounters("b", st, log)
			fail(c, "locked", 3, begin)
			fail(c, "counted", 2, begin)
			// The process starts again, and the clock is put back.
			c = newCounters("b", st, log)
			now := begin.Add(-back)
			if !c.blocked(AppAdmin, "192.0.2.2", "locked", lim, now) {
				t.Fatal("the lock is gone")
			}
			if c.blocked(AppAdmin, "192.0.2.2", "counted", lim, now) {
				t.Fatal("two failures of three lock")
			}
			if now = now.Add(lim.account.lock - time.Second); !c.blocked(AppAdmin, "192.0.2.2", "locked", lim, now) {
				t.Error("the lock is shorter than it was set")
			}
			if now = now.Add(time.Second); c.blocked(AppAdmin, "192.0.2.2", "locked", lim, now) {
				t.Error("the lock outlives its time")
			}
			// The window of the two failures has passed too.
			fail(c, "counted", 1, now)
			if c.blocked(AppAdmin, "192.0.2.2", "counted", lim, now) {
				t.Error("failures of a window that passed still count")
			}
			fail(c, "counted", 2, now)
			if !c.blocked(AppAdmin, "192.0.2.2", "counted", lim, now) {
				t.Error("three failures of one window do not lock")
			}
		})
	}
}
