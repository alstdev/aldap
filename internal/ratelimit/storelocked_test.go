package ratelimit

import (
	"fmt"
	"testing"
	"time"

	"aldap/internal/config"
)

// An auth = "local" profile answers unavailable while the store is locked
// (SPEC §16.3): like a directory outage, it is not the client's failure
// and locks neither the address nor the account. Any other reason does.
func TestPostBind_StoreLockedNotCounted(t *testing.T) {
	for _, c := range []struct {
		reason string
		lock   bool
	}{{"store_locked", false}, {"no_local_password", true}, {"no_app_password", true}, {"blocked_local", true}} {
		t.Run(c.reason, func(t *testing.T) {
			l, p, _, cl := newTest(t, func(c *config.Ratelimit) { c.IP.MaxFailures = 20 })
			for i := 0; i < 40; i++ {
				h := l.HashPassword([]byte(fmt.Sprintf("pw-%d", i)))
				acct := fmt.Sprintf("user%d", i)
				if !p.PreBind("10.0.0.7", acct, h).Allowed {
					break
				}
				p.PostBind("10.0.0.7", acct, h, false, c.reason, time.Millisecond)
			}
			if _, locked := l.IPLocked("10.0.0.7", cl.now()); locked != c.lock {
				t.Fatalf("IP locked = %v, want %v", locked, c.lock)
			}
		})
	}
}
