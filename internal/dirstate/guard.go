package dirstate

// This file: the guard of directory syncs (SPEC §17.3). A sync that
// removes or disables too many accounts of the current copy is held until
// an administrator approves or rejects it.

import (
	"sort"
)

// Guard holds the [directory] guard settings.
type Guard struct {
	// Percent is directory.guard_percent, MinUsers directory.guard_min_users.
	Percent  int
	MinUsers int
}

// Kinds of a change in a held snapshot.
const (
	ChangeRemoved  = "removed"
	ChangeDisabled = "disabled"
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
	// snapshot removes or disables (Changes lists them by name).
	Before  int      `json:"before"`
	After   int      `json:"after"`
	Lost    int      `json:"lost"`
	Percent float64  `json:"percent"`
	Changes []Change `json:"changes"`
}

// Compare lists what the new accounts remove or disable from the current
// ones. An account counts as disabled only when it was not disabled
// before.
func Compare(before, after []Account) Diff {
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
		case n.Disabled() && !a.Disabled():
			d.Changes = append(d.Changes, Change{Account: n.Name(), DN: n.DN, Change: ChangeDisabled})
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
// disables more than Percent of them. A first sync (no current copy) is
// never held: the caller does not call Holds then.
func (g Guard) Holds(d Diff) bool {
	if d.Before == 0 || d.Before < g.MinUsers {
		return false
	}
	return int64(d.Lost)*100 > int64(g.Percent)*int64(d.Before)
}
