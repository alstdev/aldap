package ratelimit

import (
	"testing"
	"time"

	"aldap/internal/config"
)

// TestRecord_UsualTime: the pause of a refusal is counted from the usual time
// of one, whatever this one took, is never shorter than the setting and ends
// no sooner than p95 of the successful binds (SPEC §3.4, N121, N126).
func TestRecord_UsualTime(t *testing.T) {
	t.Parallel()
	const pause, usual = 250 * time.Millisecond, 60 * time.Millisecond
	exempt := func(c *config.Ratelimit) { c.AllowCIDRs = []string{"192.0.2.0/24"} }
	for name, tc := range map[string]struct {
		set                func(c *config.Ratelimit)
		success            time.Duration // of the binds before
		elapsed, usual     time.Duration
		answered, answerIn time.Duration // from the start, and the pause
	}{
		"nothing was asked":         {nil, 0, 0, usual, usual + pause, usual + pause},
		"a part of the usual":       {nil, 0, 20 * time.Millisecond, usual, usual + pause, 290 * time.Millisecond},
		"all of it":                 {nil, 0, usual, usual, usual + pause, pause},
		"longer than usual":         {nil, 0, 100 * time.Millisecond, usual, 350 * time.Millisecond, pause},
		"no usual time":             {nil, 0, 20 * time.Millisecond, 0, 270 * time.Millisecond, pause},
		"sign-ins take longer":      {nil, time.Second, 20 * time.Millisecond, usual, time.Second, 980 * time.Millisecond},
		"no pause for this address": {exempt, 0, 20 * time.Millisecond, usual, usual, 40 * time.Millisecond},
		"no pause, slow sign-ins":   {exempt, 90 * time.Millisecond, 20 * time.Millisecond, usual, 90 * time.Millisecond, 70 * time.Millisecond},
		"turned off":                {func(c *config.Ratelimit) { c.ConstantTimeBindFail = false }, time.Second, 20 * time.Millisecond, usual, 270 * time.Millisecond, pause},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, p, _, _ := newTest(t, tc.set)
			if tc.success > 0 {
				p.Record(Outcome{IP: "192.0.2.1", Account: "a", OK: true, Elapsed: tc.success})
			}
			wait := p.Record(Outcome{IP: "192.0.2.2", Account: "b", PwHash: "h", Reason: "invalid_password", Elapsed: tc.elapsed, Usual: tc.usual})
			if wait != tc.answerIn || tc.elapsed+wait != tc.answered {
				t.Errorf("waits %s and answers after %s; want %s and %s", wait, tc.elapsed+wait, tc.answerIn, tc.answered)
			}
		})
	}
}
