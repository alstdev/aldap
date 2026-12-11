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
	// new snapshot; Lost counts the accounts of the current copy that the
	// snapshot removes or disables, expires or locks out (Changes lists
	// them by name).
	Before  int      `json:"before"`
	After   int      `json:"after"`
	Lost    int      `json:"lost"`
	Percent float64  `json:"percent"`
	Changes []Change `json:"changes"`
}

// Compare lists what the new accounts remove from the current ones or
// take out of use at now: an account the access state refuses in the new
// snapshot (disabled, expired, or locked out with respectLockout, as
// Account.Refusal) counts only when it was not refused before, with the
// reason as the change.
func Compare(before, after []Account, now time.Time, respectLockout bool) Diff {
	next := make(map[string]*Account, len(after))
	for i := range after {
		next[after[i].Key()] = &after[i]
	}
	d := Diff{Before: len(before), After: len(after), Changes: []Change{}}
	for i := range before {
		a := &before[i]
		n, ok := next[a.Key()]
		switch {
		case !ok:
			d.Changes = append(d.Changes, Change{Account: a.Name(), DN: a.DN, Change: ChangeRemoved})
		case a.Refusal(now, respectLockout) == "":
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
