package vdir

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ratelimit"
)

// TestStage38d_RefusedCounts (N35): the binds and searches the listener
// refuses for a critical control count towards the rates of the address; a
// locked address gets the answer of the lock, and no refusal is a failed
// sign-in.
func TestStage38d_RefusedCounts(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"bind", "search"} {
		f := newFixture(t, nil)
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		l := ratelimit.New(ratelimit.Options{Events: f.ev, Now: func() time.Time { return now }})
		cfg := config.Default().Ratelimit
		cfg.IP.BindRPS, cfg.IP.BindBurst, cfg.IP.SearchRPS, cfg.IP.SearchBurst = 1, 30, 1, 30
		cfg.IP.MaxFailures = 10
		p, err := l.Policy("app", cfg)
		if err != nil {
			t.Fatal(err)
		}
		f.d.o.Guard = p
		const ip = "192.0.2.77"
		c := boundConn(ip)
		for i := range 30 { // more than MaxFailures: no attempt stays open
			if res, ok := f.d.Refused(context.Background(), c, op); !ok {
				t.Fatalf("%s %d: %+v", op, i, res)
			}
		}
		if res, ok := f.d.Refused(context.Background(), c, op); ok || res.Code != ldap.LDAPResultBusy {
			t.Errorf("%s over the rate: %+v, %v", op, res, ok)
		}
		if ev := f.ev.last(events.RateLimited); ev == nil || ev.Data["op"] != op || ev.Data["key"] != ip || ev.Reason != ratelimit.ReasonRateLimited {
			t.Errorf("%s: event %+v", op, ev)
		}
		if n, _ := p.Failures(ip, ""); n != 0 {
			t.Errorf("%s: %d failed sign-ins", op, n)
		}
		now = now.Add(time.Minute)
		if _, ok := f.d.Refused(context.Background(), c, op); !ok {
			t.Errorf("%s: still over the rate a minute later", op)
		}
		l.LockIP(ip, now.Add(time.Hour), "api")
		if res, ok := f.d.Refused(context.Background(), c, op); ok || res.Code == ldap.LDAPResultBusy {
			t.Errorf("%s from a locked address: %+v, %v", op, res, ok)
		}
		f.ev.check(t)
	}
}
