package dirstate

// This file: the guard of directory syncs (SPEC §17.3). A sync that
// removes or disables too many accounts of the current copy is held until
// an administrator approves or rejects it. An account counts as disabled
// for every reason the access state refuses it by (SPEC §17.2).

import (
	"sort"
	"time"
)

// Guard holds the [directory] guard settings.
type Guard struct {
	// Percent is directory.guard_percent, MinUsers directory.guard_min_users.
	Percent  int
	MinUsers int
	// RespectLockout is directory.respect_lockout: with it a lockout in
	// the directory refuses the account, so the guard counts it (Compare).
	RespectLockout bool
}

// Kinds of a change in a held snapshot: removed from the copy, or refused
// by the access state with this reason (Account.Refusal).
const (
	ChangeRemoved  = "removed"
	ChangeDisabled = ReasonDisabled
	ChangeExpired  = ReasonExpired
	ChangeLockout  = ReasonLockout
)

// Change is one account the new snapshot removes or disables.
type Change struct {
	Account string `json:"account"`
	DN      string `json:"dn"`
	Change  string `json:"change"`
}

// Diff compares a new snapshot with the current copy.
type Diff struct {
	// Before and After count the accounts of the current copy and of the
	// new snapshot; Lost counts the accounts of the current copy with access
	// that the snapshot removes or disables, expires or locks out (Changes
	// lists them by name).
	Before  int      `json:"before"`
	After   int      `json:"after"`
	Lost    int      `json:"lost"`
	Percent float64  `json:"percent"`
	Changes []Change `json:"changes"`
}

// Compare lists what the new accounts remove from the current ones or
// take out of use at now: an account that is gone or that the access state
// refuses in the new snapshot (disabled, expired, or locked out with
// respectLockout, as Account.Refusal) counts only when it was not refused
// before, with the reason as the change. Accounts are told apart by their key alone (SPEC
// §50.2, rule 10): one that lost its key is removed, and one created again
// with the same DN is another one.
func Compare(before, after []Account, now time.Time, respectLockout bool) Diff {
	next := byKey(after)
	d := Diff{After: len(next), Changes: []Change{}}
	for i := range before {
		a := &before[i]
		key := a.Key()
		if key == "" {
			continue // it had no access: it does not lose it
		}
		d.Before++
		if a.Refusal(now, respectLockout) != "" {
			continue // it had no access either
		}
		n, ok := next[key]
		switch {
		case !ok:
			d.Changes = append(d.Changes, Change{Account: a.Name(), DN: a.DN, Change: ChangeRemoved})
		default:
			if r := n.Refusal(now, respectLockout); r != "" {
				d.Changes = append(d.Changes, Change{Account: n.Name(), DN: n.DN, Change: r})
			}
		}
	}
	sort.Slice(d.Changes, func(i, j int) bool {
		if d.Changes[i].Account != d.Changes[j].Account {
			return d.Changes[i].Account < d.Changes[j].Account
		}
		return d.Changes[i].DN < d.Changes[j].DN
	})
	d.Lost = len(d.Changes)
	if d.Before > 0 {
		d.Percent = float64(int64(d.Lost)*1000/int64(d.Before)) / 10 // one decimal, rounded down
	}
	return d
}

// byKey indexes the accounts that have a key.
func byKey(accts []Account) map[string]*Account {
	out := make(map[string]*Account, len(accts))
	for i := range accts {
		if key := accts[i].Key(); key != "" {
			out[key] = &accts[i]
		}
	}
	return out
}

// Holds reports whether the guard holds a snapshot with this diff: the
// current copy has at least MinUsers accounts and the snapshot removes or
// disables (Compare) more than Percent of them. A first sync (no current
// copy) is never held: the caller does not call Holds then.
func (g Guard) Holds(d Diff) bool {
	if d.Before == 0 || d.Before < g.MinUsers {
		return false
	}
	return int64(d.Lost)*100 > int64(g.Percent)*int64(d.Before)
}

// ExpiryDiff counts the end dates a new snapshot sets or moves earlier
// (SPEC §17.3): accounts of the current copy that have an end date in the
// snapshot and had none before, or a later one. Earliest is the earliest
// such date. Dates moved later and accounts new in the snapshot are not
// counted.
type ExpiryDiff struct {
	Before   int       `json:"before"`
	Changed  int       `json:"changed"`
	Percent  float64   `json:"percent"`
	Earliest time.Time `json:"earliest"`
}

// CompareExpiry compares the end dates of a new snapshot with the current
// copy.
func CompareExpiry(before, after []Account) ExpiryDiff {
	next := byKey(after)
	d := ExpiryDiff{}
	for i := range before {
		key := before[i].Key()
		if key == "" {
			continue
		}
		d.Before++
		n, ok := next[key]
		if !ok {
			continue
		}
		end, set := n.ExpiresAt()
		if !set {
			continue
		}
		if was, had := before[i].ExpiresAt(); had && !end.Before(was) {
			continue
		}
		d.Changed++
		if d.Earliest.IsZero() || end.Before(d.Earliest) {
			d.Earliest = end
		}
	}
	if d.Before > 0 {
		d.Percent = float64(int64(d.Changed)*1000/int64(d.Before)) / 10 // one decimal, rounded down
	}
	return d
}

// Warns reports whether a snapshot with this diff raises
// sync_expiry_warning: the current copy has at least MinUsers accounts and
// the snapshot sets or moves earlier the end date of more than Percent of
// them, the threshold of Holds. Nothing is held for it.
func (g Guard) Warns(d ExpiryDiff) bool {
	if d.Before == 0 || d.Before < g.MinUsers {
		return false
	}
	return int64(d.Changed)*100 > int64(g.Percent)*int64(d.Before)
}
