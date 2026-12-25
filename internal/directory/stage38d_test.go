package directory

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// groupChain creates n groups, each with the one before it as its only
// member, and returns their identifiers.
func groupChain(t *testing.T, f *fixture, prefix string, n int) []string {
	t.Helper()
	parent := f.ouID(t, "ou=groups,dc=example,dc=org")
	ids := make([]string, 0, n)
	for i := range n {
		var members []string
		if i > 0 {
			members = ids[i-1:]
		}
		ids = append(ids, f.group(t, fmt.Sprintf("%s%d", prefix, i), parent, members...).ID)
	}
	return ids
}

// TestStage38d_GroupCircles (N18): a group that would hold itself is
// refused from either end of a chain and in its middle, and a group added
// where no circle closes is taken.
func TestStage38d_GroupCircles(t *testing.T) {
	f := newFixture(t)
	a, b := groupChain(t, f, "a", 6), groupChain(t, f, "b", 6)
	add := func(group string, members ...string) error {
		_, err := f.d.UpdateGroup(group, GroupInput{AddMembers: members}, "admin")
		return err
	}
	for _, tc := range []struct {
		name  string
		group string
		add   []string
		cycle bool
	}{
		{"itself", a[0], []string{a[0]}, true},
		{"the group that holds it", a[0], []string{a[1]}, true},
		{"the top of its chain", a[0], []string{a[5]}, true},
		{"from the middle", a[2], []string{a[4]}, true},
		{"one of two", a[0], []string{b[5], a[3]}, true},
		{"another chain", a[0], []string{b[5]}, false},
		{"back from the other chain", b[0], []string{a[5]}, true},
		{"what is below it already", a[5], []string{a[2]}, false},
	} {
		if err := add(tc.group, tc.add...); errors.Is(err, ErrCycle) != tc.cycle || !tc.cycle && err != nil {
			t.Errorf("%s: %v, want a circle: %v", tc.name, err, tc.cycle)
		}
	}
	// A group that is there stays, whatever else changes.
	desc := "changed"
	if _, err := f.d.UpdateGroup(a[5], GroupInput{Description: &desc}, "admin"); err != nil {
		t.Error(err)
	}
}

// TestStage38d_LongChain (N18): a group on either end of a long chain is
// checked at the cost of that end, not of the chain.
func TestStage38d_LongChain(t *testing.T) {
	f := newFixture(t)
	const n = 20000
	d := f.d
	ids := make([]string, n)
	d.mu.Lock()
	for i := range ids {
		ids[i] = fmt.Sprintf("g%d", i)
		e := &entry{ID: ids[i], Kind: KindGroup, Name: ids[i], Group: &groupData{}}
		if i > 0 {
			e.Group.Members = []string{ids[i-1]}
		}
		d.entries[e.ID] = e
		d.index(e)
	}
	// Above the top and below the bottom nothing is there yet.
	top := &entry{ID: "top", Kind: KindGroup, Name: "top", Group: &groupData{}}
	d.entries[top.ID] = top
	d.index(top)
	start := time.Now()
	for range 2000 {
		if d.anyHolds([]string{ids[n-1]}, "top") {
			t.Fatal("nobody holds the new group")
		}
		if d.anyHolds([]string{"top"}, ids[0]) {
			t.Fatal("the new group holds nobody")
		}
	}
	took := time.Since(start)
	if !d.anyHolds([]string{ids[n-1]}, ids[0]) {
		t.Error("the top of the chain holds its bottom")
	}
	d.mu.Unlock()
	// Walking the whole chain 4000 times takes tens of seconds.
	if took > 5*time.Second {
		t.Errorf("the checks took %v", took)
	}
}
