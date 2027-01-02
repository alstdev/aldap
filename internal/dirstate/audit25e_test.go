package dirstate

// Stage 25e audit: regression tests of the findings in the guard of the
// directory copy and the administrator selection (docs/AUDIT.md,
// «Stage 25e»).

import (
	"context"
	"errors"
	"testing"
	"time"

	"aldap/internal/upstream"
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

// cutDir answers every search with the entries the size limit of the
// directory let through: upstream.searchOn returns them with
// Result.Truncated and no error.
type cutDir struct{ entries []upstream.Entry }

func (c cutDir) Search(context.Context, upstream.SearchRequest) (*upstream.Result, error) {
	return &upstream.Result{Entries: c.entries, Truncated: true}, nil
}

// TestAudit25e_AdminSelection_Truncated: a member search of a role group
// that the directory cut at its size limit fails the read, so the stored
// selection stays (finding E-20). Before the fix the cut result was taken
// as complete and SaveAdmins replaced the stored selection with it,
// although Members promises that a partial selection never replaces a
// complete one.
func TestAudit25e_AdminSelection_Truncated(t *testing.T) {
	alice := upstream.Entry{DN: "CN=Alice,OU=Staff,DC=example,DC=org", Attrs: map[string][]string{
		"objectguid": {"0123456789abcdef"}, "samaccountname": {"alice"}, "useraccountcontrol": {"512"}}}
	src := AdminSource{Up: cutDir{entries: []upstream.Entry{alice}}, Kind: "ad", BaseDN: "DC=example,DC=org"}
	got, err := src.Members(context.Background(), []RoleGroup{{Role: "admin", DN: "CN=Insigno Admins,OU=Groups,DC=example,DC=org"}})
	if err == nil {
		t.Fatalf("a member search cut at the size limit of the directory gave a selection of %d accounts and no error", len(got.Admins))
	}
	if !errors.Is(err, errTruncated) {
		t.Fatalf("err = %v, want the cut named", err)
	}
}
