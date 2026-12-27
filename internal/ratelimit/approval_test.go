package ratelimit

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"aldap/internal/config"
)

// TestPolicy_Approval covers SPEC §36.1 and §36.2 (TESTING 312, 318): a
// sign-in that waits for its person holds back no other one, its end
// counts for nobody, and only «This was not me» counts, for the address
// alone.
func TestPolicy_Approval(t *testing.T) {
	t.Parallel()
	const ip, account = "198.51.100.7", "kate"
	small := func(r *config.Ratelimit) { r.IP.MaxFailures, r.Account.MaxFailures = 2, 2 }
	hash := func(l *Limiter, i int) string { return l.HashPassword([]byte(fmt.Sprint("password", i))) }

	t.Run("waiting", func(t *testing.T) {
		t.Parallel()
		l, p, _, _ := newTest(t, small)
		for i := range 2 {
			if v := p.PreBind(ip, account, hash(l, i)); !v.Allowed {
				t.Fatalf("bind %d: %+v", i, v)
			}
		}
		if v := p.PreBind(ip, account, hash(l, 2)); v.Allowed {
			t.Fatal("the binds in flight take no place: the test shows nothing")
		}
		for i := range 2 {
			p.Release(ip, account, hash(l, i))
		}
		if v := p.PreBind(ip, account, hash(l, 2)); !v.Allowed {
			t.Errorf("two binds that wait for their person hold back a third: %+v", v)
		}
		// The end of a bind released before gives nothing back twice: the
		// third one is still in flight and the fourth fills the limit.
		p.Record(Outcome{IP: ip, Account: account, PwHash: hash(l, 2), Released: true, OK: true, Elapsed: time.Millisecond})
		if v := p.PreBind(ip, account, hash(l, 3)); !v.Allowed {
			t.Fatalf("%+v", v)
		}
		if v := p.PreBind(ip, account, hash(l, 4)); v.Allowed {
			t.Error("the reservation of another bind was given back")
		}
	})

	for _, tc := range []struct {
		reason string
		counts bool
	}{
		{"approve_timeout", false}, {"approve_denied", false}, {"approve_busy", false}, {"approve_paused", false}, {"approve_canceled", false}, {reasonWindowClosed, false},
		{reasonNeighbor, false}, {ReasonNotMe, true},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			t.Parallel()
			l, p, _, _ := newTest(t, small)
			for i := range 2 {
				h := hash(l, 0)
				acct := fmt.Sprint(account, i)
				if v := p.PreBind(ip, acct, h); !v.Allowed {
					t.Fatalf("bind %d: %+v", i, v)
				}
				p.Release(ip, acct, h)
				p.Record(Outcome{IP: ip, Account: acct, PwHash: h, Reason: tc.reason, Released: true, Elapsed: time.Millisecond})
				// The second one of the address locks it, which clears its
				// failures.
				if ipN, acctN := p.Failures(ip, acct); acctN != 0 || i == 0 && (ipN != 0) != tc.counts {
					t.Errorf("failures of the address %d, of the account %d", ipN, acctN)
				}
			}
			if v := p.PreBind(ip, "another", hash(l, 9)); v.Allowed == tc.counts {
				t.Errorf("the address after two: allowed %v", v.Allowed)
			}
			if v := p.PreBind("198.51.100.8", account+"0", hash(l, 0)); !v.Allowed {
				t.Errorf("the account from another address: %+v", v)
			}
		})
	}
}

// TestPolicy_WindowClosed covers SPEC §36.5, §43.2 and §47.5: a right password
// while the person has not opened sign-in, a right 2FA code of the 30 seconds
// before or after, and any bind in an application that gets no data of people
// lock nobody and are answered as late as a wrong password, so the time does
// not tell that they were right.
func TestPolicy_WindowClosed(t *testing.T) {
	t.Parallel()
	const ip = "198.51.100.7"
	waits := map[string][]time.Duration{}
	for _, reason := range []string{"invalid_password", reasonWindowClosed, reasonNeighbor, reasonRecipientClosed} {
		l, p, _, _ := newTest(t, func(r *config.Ratelimit) {
			r.IP.MaxFailures, r.Account.MaxFailures = 100, 100
			r.Delay.Base, r.Delay.Max = config.Duration(100*time.Millisecond), config.Duration(time.Second)
		})
		for i := range 4 {
			h := l.HashPassword([]byte(fmt.Sprint("password", i)))
			if v := p.PreBind(ip, "kate", h); !v.Allowed {
				t.Fatalf("%s: bind %d: %+v", reason, i, v)
			}
			waits[reason] = append(waits[reason], p.Record(Outcome{IP: ip, Account: "kate", PwHash: h, Reason: reason, Elapsed: time.Millisecond}))
		}
		if ipN, acctN := p.Failures(ip, "kate"); (ipN+acctN != 0) != (reason == "invalid_password") {
			t.Errorf("%s: failures of the address %d, of the account %d", reason, ipN, acctN)
		}
	}
	for _, reason := range []string{reasonWindowClosed, reasonNeighbor, reasonRecipientClosed} {
		if a, b := waits["invalid_password"], waits[reason]; !slices.Equal(a, b) || a[3] <= a[0] {
			t.Errorf("a wrong password waits %v, %s %v", a, reason, b)
		}
	}
}
