package vdir

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
)

// TestApprove_LockWhileWaiting: a lock of the account or the address, or
// the lockdown, set while a sign-in waits for its person refuses it, even
// when the person confirms (SPEC §36.1).
func TestApprove_LockWhileWaiting(t *testing.T) {
	for name, tt := range map[string]struct {
		lock   func(l *ratelimit.Limiter)
		reason string
	}{
		"account": {func(l *ratelimit.Limiter) {
			l.Lock(ratelimit.TargetAccount, "alice.adams", time.Now().Add(time.Hour), ratelimit.SourceAPI, "by hand", false)
		}, ratelimit.ReasonAccountLocked},
		"address":  {func(l *ratelimit.Limiter) { l.LockIP(approveIP, time.Now().Add(time.Hour), ratelimit.SourceAPI) }, ratelimit.ReasonIPLocked},
		"lockdown": {func(l *ratelimit.Limiter) { l.SetLockdown(true, ratelimit.SourceAPI) }, ratelimit.ReasonLockdown},
	} {
		t.Run(name, func(t *testing.T) {
			a := approveFixture(t, "upstream", config.SecondFactorApprove)
			c := a.signIn(approveIP, a.pw)
			a.request(t)
			l := a.d.o.Guard.(*ratelimit.Policy).Limiter()
			tt.lock(l)
			a.decide(t, approve.Approved)
			o := <-c
			if o.res.Code == ldap.LDAPResultSuccess {
				t.Fatalf("the sign-in passed after the lock: %s", o)
			}
			if o.blocked != tt.reason {
				t.Errorf("refused with %s, want %s", o, tt.reason)
			}
		})
	}
}

// TestDirectoryChecked: only a password the directory answered about, or
// may have taken without an answer, counts for the directory; a directory
// that is down or refuses every bind checked nothing (SPEC §38.1).
func TestDirectoryChecked(t *testing.T) {
	for name, tt := range map[string]struct {
		err  error
		want bool
	}{
		"right password": {nil, true},
		"wrong password": {&upstream.BindError{Reason: upstream.ReasonInvalidPassword}, true},
		"locked there":   {&upstream.BindError{Reason: upstream.ReasonLockedInAD}, true},
		"no answer":      {fmt.Errorf("bind: %w: %w", upstream.ErrConnect, upstream.ErrNoAnswer), true},
		"not reachable":  {fmt.Errorf("bind: %w", upstream.ErrConnect), false},
		"refuses all":    {&upstream.BindError{Reason: upstream.ReasonUpstreamError}, false},
		"cannot tell":    {errors.New("something else"), false},
	} {
		if got := directoryChecked(tt.err); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}
