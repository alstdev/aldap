package dirstate

import (
	"errors"
	"testing"
)

// TestStage38f_LastReplica: the last copy is read whatever configuration it
// was made for; LoadReplica takes only its own.
func TestStage38f_LastReplica(t *testing.T) {
	f := newFixture(t)
	if _, err := LastReplica(f.st, "app"); !errors.Is(err, ErrNoCopy) {
		t.Errorf("without a copy: %v", err)
	}
	if err := SaveReplica(f.st, "app", ReplicaRecord{Fingerprint: "former", Entries: 3, Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if r, err := LastReplica(f.st, "app"); err != nil || r.Entries != 3 {
		t.Errorf("the last copy: %+v, %v", r, err)
	}
	if _, err := LoadReplica(f.st, "app", "now"); !errors.Is(err, ErrNoCopy) {
		t.Errorf("the copy of another configuration: %v", err)
	}
}

// TestStage38f_AnotherList: a list is known by the MAC of a line, not by its
// number alone; of another list everything is new.
func TestStage38f_AnotherList(t *testing.T) {
	f := newFixture(t)
	list := func(what ...string) *EndList {
		l := openEnds(t, t.TempDir(), f.st.MAC)
		for _, w := range what {
			if err := l.Add(0, []EndLine{{At: endNow, What: w, Key: endKey("bob")}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		return l
	}
	first, other, short := list(EndBegun, EndBlocked, EndUnblocked), list(EndBegun, EndUnblocked, EndBlocked), list(EndBegun)
	seen := first.Mark()
	if seen.N != 3 || seen.MAC == "" {
		t.Fatalf("mark: %+v", seen)
	}
	for _, c := range []struct {
		name string
		l    *EndList
		m    EndMark
		has  bool
		news int
	}{
		{"the same", first, seen, true, 0},
		{"nothing seen", first, EndMark{}, true, 1},
		{"other lines", other, seen, false, 1},
		{"shorter", short, seen, false, 0},
		{"number alone", other, EndMark{N: 3}, true, 0},
		{"number alone, shorter", short, EndMark{N: 3}, false, 0},
	} {
		if has, news := c.l.Has(c.m), c.l.After(c.m); has != c.has || len(news) != c.news {
			t.Errorf("%s: has %v, new %d, want %v and %d", c.name, has, len(news), c.has, c.news)
		}
	}
	if e := other.After(seen)[endKey("bob")]; !e.BlockedAt(endNow) {
		t.Error("the block of the other list is not told")
	}
}
