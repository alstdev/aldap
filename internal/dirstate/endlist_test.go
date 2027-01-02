package dirstate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/identity"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

var endNow = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func endKey(name string) string { return identity.UUIDKey(testdir.UUID(name)) }

func openEnds(t *testing.T, dir string, mac MACFunc) *EndList {
	t.Helper()
	l, err := OpenEndList(dir, mac)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func whats(lines []EndLine) []string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, l.What+" "+l.Key[:4])
	}
	return out
}

// TestEndList_Lines: what is added is read again, numbered from the floor,
// and After names the accounts with a later line only.
func TestEndList_Lines(t *testing.T) {
	t.Parallel()
	f, dir := newFixture(t), t.TempDir()
	if _, err := ReadEndList(dir, f.st.MAC); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
	ann, bob, cid := endKey("ann"), endKey("bob"), endKey("cid")
	until := endNow.Add(time.Hour)
	l := openEnds(t, dir, f.st.MAC)
	first := []EndLine{
		{At: endNow, What: EndBegun, Key: f.st.ID()},
		{At: endNow, What: EndDeleted, Key: ann}, {At: endNow, What: EndDisabled, Key: bob}, {At: endNow, What: EndBlocked, Key: cid, Until: until},
	}
	if err := l.Add(7, first); err != nil {
		t.Fatal(err)
	}
	if err := l.Add(7, []EndLine{{At: endNow, What: EndRestored, Key: ann}, {At: endNow, What: EndErased, Key: bob}, {At: endNow, What: EndEnabled, Key: bob}}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := ReadEndList(dir, f.st.MAC)
	if err != nil {
		t.Fatal(err)
	}
	if got.Last != 14 || got.Bad != 0 || len(got.Ends) != 3 {
		t.Fatalf("last %d, bad %d, accounts %d", got.Last, got.Bad, len(got.Ends))
	}
	if e := got.Ends[ann]; !e.Deleted.IsZero() || e.N != 12 {
		t.Errorf("ann: %+v", e)
	}
	if e := got.Ends[bob]; e.Disabled || !e.Erased.Equal(endNow) {
		t.Errorf("bob: %+v", e)
	}
	e := got.Ends[cid]
	if !e.BlockedAt(endNow) || e.BlockedAt(until) || !e.Until.Equal(until) {
		t.Errorf("cid: %+v", e)
	}
	if a := got.After(EndMark{N: 11}); len(a) != 2 || a[cid].N != 0 {
		t.Errorf("after 11: %+v", a)
	}
	if a := got.After(got.Mark()); len(a) != 0 {
		t.Errorf("after the last: %+v", a)
	}
}

// TestEndList_Refused: a line of another store, a changed line, one out of
// its order and one that is no line do not count; while the store is
// locked the lines are taken as they are.
func TestEndList_Refused(t *testing.T) {
	t.Parallel()
	f, dir := newFixture(t), t.TempDir()
	ann, bob := endKey("ann"), endKey("bob")
	l := openEnds(t, dir, f.st.MAC)
	if err := l.Add(0, []EndLine{{At: endNow, What: EndBlocked, Key: ann}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, EndListFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	whole := strings.TrimSuffix(string(raw), "\n")
	mac := whole[strings.LastIndex(whole, " ")+1:]
	bad := []string{
		"",
		"no line",
		whole, // again: not a later one
		strings.Replace(whole, ann, bob, 1),
		"2 2026-12-24T10:00:00Z blocked " + bob + " - " + mac,
		"0 2026-12-24T10:00:00Z blocked " + bob + " - " + mac,
		"3 2026-12-24 blocked " + bob + " - " + mac,
		"3 2026-12-24T10:00:00Z promoted " + bob + " - " + mac,
		"3 2026-12-24T10:00:00Z blocked not-hex - " + mac,
		"3 2026-12-24T10:00:00Z blocked " + bob + " later " + mac,
		"+3 2026-12-24T10:00:00Z blocked " + bob + " - " + mac,
		"3 2026-12-24T10:00:00Z blocked " + bob + " - xyz",
	}
	if err := os.WriteFile(path, []byte(whole+"\n"+strings.Join(bad, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadEndList(dir, f.st.MAC)
	if err != nil {
		t.Fatal(err)
	}
	if got.Bad != len(bad) || len(got.Ends) != 1 || got.Last != 1 {
		t.Errorf("bad %d of %d, accounts %d, last %d", got.Bad, len(bad), len(got.Ends), got.Last)
	}
	locked, err := ReadEndList(dir, nil)
	if err != nil || len(locked.Ends) != 2 {
		t.Errorf("locked: %+v %v", locked, err)
	}
	if _, err := ReadEndList(dir, func(string, ...[]byte) ([]byte, error) { return nil, store.ErrLocked }); !errors.Is(err, store.ErrLocked) {
		t.Errorf("the store locked meanwhile: %v", err)
	}
	if _, err := ReadEndList(filepath.Join(dir, "gone"), nil); !errors.Is(err, ErrEndList) || errors.Is(err, os.ErrNotExist) {
		t.Errorf("no volume: %v", err)
	}
}

// TestEndList_Missing: the list gets the lines that make it say what the
// store says, and none when it does.
func TestEndList_Missing(t *testing.T) {
	t.Parallel()
	at := func(m int) time.Time { return endNow.Add(time.Duration(m) * time.Minute) }
	const id = "someone"
	known := Now{Known: true}
	for name, c := range map[string]struct {
		has  []EndLine
		now  Now
		want []string
	}{
		"nothing":                     {now: known},
		"deleted":                     {now: Now{Known: true, Deleted: at(-5)}, want: []string{EndDeleted}},
		"deleted, disabled":           {now: Now{Known: true, Deleted: at(-5), Disabled: true}, want: []string{EndDeleted, EndDisabled}},
		"deleted already":             {has: []EndLine{{At: at(-5), What: EndDeleted}}, now: Now{Known: true, Deleted: at(-5).Add(time.Millisecond)}},
		"deleted another time":        {has: []EndLine{{At: at(-9), What: EndDeleted}}, now: Now{Known: true, Deleted: at(-5)}, want: []string{EndDeleted}},
		"restored":                    {has: []EndLine{{At: at(-9), What: EndDeleted}}, now: known, want: []string{EndRestored}},
		"erased after the mark":       {has: []EndLine{{At: at(-9), What: EndDeleted}}, now: Now{Known: true, Gone: true}},
		"erased without a mark":       {has: []EndLine{{At: at(-9), What: EndDisabled}}, now: Now{Known: true, Gone: true}, want: []string{EndErased}},
		"erased already":              {has: []EndLine{{At: at(-9), What: EndErased}}, now: Now{Known: true, Gone: true}},
		"back after erased":           {has: []EndLine{{At: at(-9), What: EndErased}}, now: known, want: []string{EndRestored}},
		"enabled":                     {has: []EndLine{{At: at(-9), What: EndDisabled}}, now: known, want: []string{EndEnabled}},
		"unknown to the directory":    {has: []EndLine{{At: at(-9), What: EndDeleted}, {At: at(-9), What: EndDisabled}}},
		"blocked":                     {now: Now{Blocked: at(-5)}, want: []string{EndBlocked}},
		"blocked already":             {has: []EndLine{{At: at(-5), What: EndBlocked}}, now: Now{Blocked: at(-5)}},
		"blocked with another end":    {has: []EndLine{{At: at(-5), What: EndBlocked}}, now: Now{Blocked: at(-5), Until: at(5)}, want: []string{EndBlocked}},
		"blocked again after its end": {has: []EndLine{{At: at(-5), What: EndBlocked, Until: at(-1)}}, now: Now{Blocked: at(0)}, want: []string{EndBlocked}},
		"unblocked":                   {has: []EndLine{{At: at(-5), What: EndBlocked}}, want: []string{EndUnblocked}},
		"the block ended by itself":   {has: []EndLine{{At: at(-5), What: EndBlocked, Until: at(-1)}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			l := openEnds(t, t.TempDir(), f.st.MAC)
			for i := range c.has {
				c.has[i].Key = endKey(id)
			}
			if err := l.Add(0, c.has); err != nil {
				t.Fatal(err)
			}
			accounts := map[string]Now{}
			if c.now != (Now{}) {
				accounts[endKey(id)] = c.now
			}
			lines := l.Missing(endNow, accounts)
			got := make([]string, 0, len(lines))
			for _, x := range lines {
				got = append(got, x.What)
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("lines %q, want %q", got, c.want)
			}
			if err := l.Add(0, lines); err != nil {
				t.Fatal(err)
			}
			if again := l.Missing(endNow, accounts); len(again) != 0 {
				t.Errorf("again: %q", whats(again))
			}
		})
	}
}

// TestBlocks_LoadWithLonger: a block of the list that ends after the one of
// the store takes its place and is about the same account.
func TestBlocks_LoadWithLonger(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	b := New(f.st, Options{Now: func() time.Time { return endNow }})
	old := Block{Key: endKey("ann"), Account: "ann", DN: "uid=ann,dc=example,dc=org", Upstream: "corp", ID: testdir.UUID("ann"), Reason: "on leave", Until: endNow.Add(time.Hour)}
	if err := b.Set(old); err != nil {
		t.Fatal(err)
	}
	if added, err := b.LoadWith([]Block{{Key: old.Key, Source: SourceRestore, Created: endNow}}); err != nil || len(added) != 1 {
		t.Fatalf("added: %+v %v", added, err)
	}
	got, _ := b.Find(old.Key)
	if !got.Until.IsZero() || got.Source != SourceRestore || got.Account != old.Account || got.DN != old.DN || got.Upstream != old.Upstream || got.ID != old.ID {
		t.Errorf("the block: %+v", got)
	}
}

// TestBlocks_LoadWith: the blocks of the list hold from the load: by the
// key while the store is locked, as records once it is open. A block the
// store holds stays as it is, and one whose end passed is not written.
func TestBlocks_LoadWith(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	changes := 0
	b := New(f.st, Options{Changed: func() { changes++ }})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	ann, bob, cid := endKey("ann"), endKey("bob"), endKey("cid")
	if err := b.Set(Block{Key: ann, Account: "ann", Reason: "on leave"}); err != nil || changes != 1 {
		t.Fatalf("set: %v, changes %d", err, changes)
	}
	ended := []Block{
		{Key: ann, Source: SourceRestore, Created: endNow}, {Key: bob, Source: SourceRestore, Created: endNow},
		{Key: cid, Source: SourceRestore, Created: endNow, Until: time.Now().Add(-time.Hour)},
	}

	f.open(t, false)
	locked := New(f.st, Options{})
	added, err := locked.LoadWith(ended[:2])
	if err != nil || len(added) != 0 {
		t.Fatalf("locked: %+v %v", added, err)
	}
	for _, id := range []string{"ann", "bob"} {
		if blk, ok := locked.Of(&Account{ID: testdir.UUID(id)}); !ok || !blk.Pending {
			t.Errorf("%s while the store is locked: %+v %v", id, blk, ok)
		}
	}
	if len(locked.Nameless()) != 0 {
		t.Error("the names are looked for while the store is locked")
	}

	if err := f.st.Unlock(f.half1, f.half2); err != nil {
		t.Fatal(err)
	}
	if added, err = locked.LoadWith(ended); err != nil || len(added) != 1 || added[0].Key != bob {
		t.Fatalf("open: %+v %v", added, err)
	}
	if blk, _ := locked.Of(&Account{ID: testdir.UUID("ann")}); blk.Reason != "on leave" {
		t.Errorf("the block of the store: %+v", blk)
	}
	if _, ok := locked.Of(&Account{ID: testdir.UUID("cid")}); ok {
		t.Error("a block after its end")
	}
	if got := locked.Nameless(); !slices.Equal(got, []string{bob}) {
		t.Fatalf("nameless: %q", got)
	}
	for _, a := range []Account{{}, {SAM: "bob", DN: "uid=bob,dc=example,dc=org", ID: testdir.UUID("bob")}} {
		if err := locked.Describe(bob, "corp", &a); err != nil {
			t.Fatal(err)
		}
	}
	if err := locked.Describe(cid, "", &Account{SAM: "cid"}); err != nil {
		t.Errorf("no block: %v", err)
	}
	again := New(f.st, Options{})
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	if blk, ok := again.Find(bob); !ok || blk.Source != SourceRestore || blk.Upstream != "corp" || blk.ID != testdir.UUID("bob") || !blk.Created.Equal(endNow) {
		t.Errorf("the record: %+v %v", blk, ok)
	}
	if got := again.Having("uid=bob,dc=example,dc=org"); !slices.Equal(got, []string{bob}) {
		t.Errorf("the blocks that show its DN = %q", got)
	}
}

func ExampleEndList() {
	l := EndLine{N: 3, At: endNow, What: EndDeleted, Key: "ab12"}
	fmt.Println(l.text())
	// Output: 3 2026-12-24T10:00:00Z deleted ab12 -
}
