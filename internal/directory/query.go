package directory

import (
	"slices"
	"strings"
)

// Limits of a page of a list.
const (
	DefaultLimit = 100
	MaxLimit     = 1000
)

// Query selects users or groups of a list.
type Query struct {
	// Text is a part of the login or name, the common or display name or
	// the mail address; case is ignored.
	Text string
	// Name is the exact login (users) or name (groups), case ignored.
	Name string
	// Parent, when set, keeps the entries directly in this unit ("" is
	// the root).
	Parent *string
	// Marked selects by the mark for deletion: by default the entries
	// that are not marked.
	Marked Marked
	// Limit (1..MaxLimit, 0 = DefaultLimit) and Offset page the list.
	Limit, Offset int
}

// Marked selects entries of a list by the mark for deletion.
type Marked int

// Selections by the mark for deletion.
const (
	// Unmarked keeps the entries that are not marked (the default).
	Unmarked Marked = iota
	// OnlyMarked keeps the entries marked for deletion.
	OnlyMarked
	// AnyMarked keeps both.
	AnyMarked
)

func (q Query) page(n int) (lo, hi int) {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	limit = min(limit, MaxLimit)
	lo = min(max(q.Offset, 0), n)
	return lo, min(lo+limit, n)
}

// matches applies the query to e and the texts it can be found by. The
// caller holds mu.
func (q Query) matches(e *entry, texts ...string) bool {
	if q.Parent != nil && e.Parent != *q.Parent {
		return false
	}
	if (q.Marked == Unmarked && e.marked()) || (q.Marked == OnlyMarked && !e.marked()) {
		return false
	}
	if q.Name != "" && fold(e.Name) != fold(strings.TrimSpace(q.Name)) {
		return false
	}
	t := fold(strings.TrimSpace(q.Text))
	if t == "" {
		return true
	}
	for _, s := range append(texts, e.Name) {
		if strings.Contains(fold(s), t) {
			return true
		}
	}
	return false
}

// Users lists the users the query selects, sorted by login, and the number
// of all of them.
func (d *Directory) Users(q Query) ([]User, int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil, 0, ErrUnavailable
	}
	var sel []*entry
	for _, e := range d.entries {
		if e.Kind == KindUser && q.matches(e, e.User.CN, e.User.DisplayName, e.User.Mail, e.User.GivenName, e.User.SN) {
			sel = append(sel, e)
		}
	}
	slices.SortFunc(sel, func(a, b *entry) int { return strings.Compare(a.Name, b.Name) })
	lo, hi := q.page(len(sel))
	out := make([]User, 0, hi-lo)
	for _, e := range sel[lo:hi] {
		out = append(out, d.userView(e))
	}
	return out, len(sel), nil
}

// Groups lists the groups the query selects, sorted by name, and the
// number of all of them.
func (d *Directory) Groups(q Query) ([]Group, int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil, 0, ErrUnavailable
	}
	var sel []*entry
	for _, e := range d.entries {
		if e.Kind == KindGroup && q.matches(e, e.Group.Description) {
			sel = append(sel, e)
		}
	}
	slices.SortFunc(sel, func(a, b *entry) int { return strings.Compare(fold(a.Name), fold(b.Name)) })
	lo, hi := q.page(len(sel))
	out := make([]Group, 0, hi-lo)
	for _, e := range sel[lo:hi] {
		out = append(out, d.groupView(e))
	}
	return out, len(sel), nil
}
