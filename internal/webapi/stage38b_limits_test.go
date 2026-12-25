package webapi

import (
	"fmt"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
)

// TestStage38b_PageAddressLimit: the pages close an address after
// ip.web_max_failures different accounts with a wrong password, whatever
// ip.max_failures of the applications is; repeated wrong passwords of one
// account do not close it (SPEC §42.6, TESTING 455).
func TestStage38b_PageAddressLimit(t *testing.T) {
	e := newEnv(t)
	e.rl = config.Default().Ratelimit
	e.rl.IP.WebMaxFailures = 4
	if err := e.s.Configure(e.web, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	lim := e.s.state.Load().lim
	if lim.ip.max != 4 || lim.ip.window != e.rl.IP.Window.D() || lim.ip.lock != e.rl.IP.LockDuration.D() {
		t.Fatalf("the limit of an address on the pages is %+v", lim.ip)
	}
	for _, app := range []string{AppPortal, AppAdmin} {
		t.Run(app, func(t *testing.T) {
			c := newCounters("b", nil, New(Options{}).log)
			now, tried := time.Unix(1_800_000_000, 0), 0
			for range 50 { // one account again and again
				if end, ok := c.begin(app, "192.0.2.9", "somebody", lim, now); ok {
					c.fail(app, "192.0.2.9", "somebody", lim, now)
					end()
				}
			}
			if c.blocked(app, "192.0.2.9", "", lim, now) {
				t.Error("wrong passwords of one account close the address")
			}
			for ; tried < 1000 && !c.blocked(app, "192.0.2.1", "", lim, now); tried++ {
				name := fmt.Sprintf("person-%d", tried)
				end, ok := c.begin(app, "192.0.2.1", name, lim, now)
				if !ok {
					break
				}
				c.fail(app, "192.0.2.1", name, lim, now)
				end()
			}
			if tried != 4 {
				t.Errorf("an address is closed after %d accounts, want 4", tried)
			}
		})
	}
}
