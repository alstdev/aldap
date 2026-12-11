package dirstate

// Stage 25e audit: regression tests of the findings in the guard of the
// directory copy and the administrator selection (docs/AUDIT.md,
// «Stage 25e»).

import (
	"testing"
	"time"
)

// TestAudit25e_GuardCompare_RefusedAccounts: the guard counts every
// account of the copy in force that had access and that the new snapshot
// refuses at sign-in, with the reason as the change (finding E-18): an
// expired one like a disabled one, and one locked out in the directory
// when directory.respect_lockout makes the sign-in refuse it. An account
// refused already in the copy in force does not count again; one whose
// end lies ahead is refused by ALDAP's clock when it comes, not by this
// snapshot.
func TestAudit25e_GuardCompare_RefusedAccounts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	past, ahead := ToFileTime(now.Add(-time.Hour)), ToFileTime(now.Add(time.Hour))
	tests := []struct {
		name           string
		before, after  func(a *Account)
		respectLockout bool
		want           string // the change; "" = not counted
	}{
		{"expired", nil, func(a *Account) { a.Expires = past }, false, ChangeExpired},
		{"expired_at_now", nil, func(a *Account) { a.Expires = ToFileTime(now) }, false, ChangeExpired},
		{"end_ahead", nil, func(a *Account) { a.Expires = ahead }, false, ""},
		{"expired_before", func(a *Account) { a.Expires = past }, func(a *Account) { a.Expires = past }, false, ""},
		{"expired_before_then_disabled", func(a *Account) { a.Expires = past }, func(a *Account) { a.Expires, a.UAC = past, a.UAC|uacAccountDisable }, false, ""},
		{"disabled", nil, func(a *Account) { a.UAC |= uacAccountDisable }, false, ChangeDisabled},
		{"disabled_and_expired", nil, func(a *Account) { a.Expires, a.UAC = past, a.UAC|uacAccountDisable }, false, ChangeDisabled},
		{"locked_respected", nil, func(a *Account) { a.Lockout = past }, true, ChangeLockout},
		{"locked_ignored", nil, func(a *Account) { a.Lockout = past }, false, ""},
		{"locked_before", func(a *Account) { a.Lockout = past }, func(a *Account) { a.Lockout = past }, true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before, after := accounts(10, "a"), accounts(10, "a")
			for i := range 3 {
				if tt.before != nil {
					tt.before(&before[i])
				}
				tt.after(&after[i])
			}
			d := Compare(before, after, now, tt.respectLockout)
			lost := 0
			if tt.want != "" {
				lost = 3
			}
			if d.Lost != lost || d.Before != 10 || d.After != 10 || len(d.Changes) != lost {
				t.Fatalf("diff = before %d after %d lost %d changes %d, want lost %d", d.Before, d.After, d.Lost, len(d.Changes), lost)
			}
			for _, c := range d.Changes {
				if c.Change != tt.want || c.Account == "" || c.DN == "" {
					t.Errorf("change = %+v, want %q", c, tt.want)
				}
			}
			if g := (Guard{Percent: 20, MinUsers: 1}); g.Holds(d) != (lost > 0) {
				t.Errorf("Holds = %v with %d of 10 lost", g.Holds(d), lost)
			}
		})
	}
}
