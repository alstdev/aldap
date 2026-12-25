package dirstate

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"
)

// TestStage38d_KeyScheme: the attributes of the schemes before are read
// with the entry, and the account knows its former keys.
func TestStage38d_KeyScheme(t *testing.T) {
	t.Parallel()
	values := map[string][]string{"new": {"n"}, "old": {"o"}, "two": {"a", "b"}, "from": {"f"}}
	get := func(attr string) []string { return values[attr] }
	for name, tt := range map[string]struct {
		scheme KeyScheme
		attrs  []string
		want   Account
	}{
		"settled":     {KeyScheme{Attr: "new"}, []string{"new"}, Account{ID: "n"}},
		"left behind": {KeyScheme{Attr: "new", Former: "old,two,NEW"}, []string{"new", "old", "two"}, Account{ID: "n", LeftKeys: []string{IDKey("o")}}},
		"moving again": {KeyScheme{Attr: "new", Moving: true, From: "from", Former: "old"}, []string{"new", "from", "old"},
			Account{ID: "n", PrevKey: IDKey("f"), LeftKeys: []string{IDKey("o")}}},
		"not known": {KeyScheme{Attr: "new", Moving: true, Unknown: true}, []string{"new"}, Account{ID: "n", PrevKey: AccountKey("", ""), Unsure: true}},
	} {
		if got := tt.scheme.Attrs(); !slices.Equal(got, tt.attrs) {
			t.Errorf("%s: attributes %q, want %q", name, got, tt.attrs)
		}
		var a Account
		tt.scheme.Apply(&a, get)
		if !reflect.DeepEqual(a, tt.want) {
			t.Errorf("%s: %+v, want %+v", name, a, tt.want)
		}
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var back Account
		if err := json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(back, a) {
			t.Errorf("%s: read back %+v %v", name, back, err)
		}
	}
}

// TestStage38d_BlockUnderAFormerKey: a block that stayed under the key of
// an earlier scheme holds by that key, whatever DN it names; one that is
// there for another reason holds while the store is locked only.
func TestStage38d_BlockUnderAFormerKey(t *testing.T) {
	f := newFixture(t)
	b := New(f.st, Options{})
	if err := b.Set(Block{Key: IDKey("old"), Account: "alice", DN: bobDN, Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	alice := Account{DN: "uid=alice,ou=people,dc=example,dc=org", ID: "new", LeftKeys: []string{IDKey("old")}}
	carol := Account{DN: "uid=carol,ou=people,dc=example,dc=org", ID: "carol"}
	unsure := carol
	unsure.Unsure = true
	if b.BlockedAccount(&alice) {
		t.Error("a block of the key today is taken for one left behind")
	}
	b.SetLeft([]string{IDKey("old")})
	if !b.BlockedAccount(&alice) || b.BlockedAccount(&carol) || b.BlockedAccount(&unsure) || b.Unread() {
		t.Error("the block left behind: it holds for its account alone")
	}
	f.open(t, false)
	locked := New(f.st, Options{})
	if err := locked.Load(); err != nil {
		t.Fatal(err)
	}
	if !locked.BlockedAccount(&alice) || locked.BlockedAccount(&carol) || !locked.BlockedAccount(&unsure) || !locked.Unread() {
		t.Error("with the store locked: the former key holds, and everybody while the scheme is not known")
	}
}

// TestStage38d_LaterBlockWins: of the block of the store and the one of the
// list the one that ends later holds and is in the store.
func TestStage38d_LaterBlockWins(t *testing.T) {
	now := t0
	at := func(h int) time.Time { return now.Add(time.Duration(h) * time.Hour) }
	for name, tt := range map[string]struct {
		store, list, want time.Time
		added             bool
	}{
		"no end in the list":    {store: at(1), added: true},
		"later in the list":     {store: at(1), list: at(2), want: at(2), added: true},
		"earlier in the list":   {store: at(2), list: at(1), want: at(2)},
		"the same":              {store: at(1), list: at(1), want: at(1)},
		"no end in the store":   {list: at(1)},
		"no end in either":      {},
		"over in the list":      {store: at(1), list: at(-1), want: at(1)},
		"over in the store too": {store: at(-1), list: at(1), want: at(1), added: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			clock := now.Add(-2 * time.Hour)
			b := New(f.st, Options{Now: func() time.Time { return clock }})
			if err := b.Set(Block{Key: "aa", Account: "alice", DN: bobDN, Reason: "first", Until: tt.store}); err != nil {
				t.Fatal(err)
			}
			clock = now
			added, err := b.LoadWith([]Block{{Key: "aa", Source: SourceRestore, Until: tt.list}})
			if err != nil || (len(added) == 1) != tt.added {
				t.Fatalf("added %+v %v", added, err)
			}
			for range 2 {
				blk, ok := b.Find("aa")
				if !ok || !blk.Until.Equal(tt.want) || blk.Account != "alice" || (blk.Source == SourceRestore) != tt.added || (blk.Reason == "") != tt.added {
					t.Errorf("block %+v %v, want until %v", blk, ok, tt.want)
				}
				if err := b.Load(); err != nil { // what the store holds
					t.Fatal(err)
				}
			}
		})
	}
}

// TestStage38d_EndDates: the end date of an access is a line of the list,
// written when it is set, changed and taken away, and the list knows when
// the access of an erased account ended.
func TestStage38d_EndDates(t *testing.T) {
	t.Parallel()
	f, dir := newFixture(t), t.TempDir()
	ann, bob, cid := endKey("ann"), endKey("bob"), endKey("cid")
	first, second := endNow.Add(24*time.Hour), endNow.Add(48*time.Hour)
	l := openEnds(t, dir, f.st.MAC)
	pass := func(now time.Time, accounts map[string]Now, want ...string) {
		t.Helper()
		lines := l.Missing(now, accounts)
		if got := whats(lines); !slices.Equal(got, want) {
			t.Fatalf("lines %q, want %q", got, want)
		}
		if err := l.Add(0, lines); err != nil {
			t.Fatal(err)
		}
		if again := l.Missing(now, accounts); len(again) != 0 {
			t.Fatalf("written again: %q", whats(again))
		}
	}
	pass(endNow, map[string]Now{ann: {Known: true, Expires: first.Add(time.Millisecond)}, bob: {Known: true}}, "ends "+ann[:4])
	pass(endNow, map[string]Now{ann: {Known: true, Expires: second}, bob: {Known: true}}, "ends "+ann[:4])
	if e := l.Ends[ann]; !e.Expires.Equal(second) {
		t.Errorf("ann ends at %v", e.Expires)
	}
	pass(endNow, map[string]Now{ann: {Known: true}, bob: {Known: true, Disabled: true}, cid: {Known: true, Expires: first}},
		"ends "+ann[:4], "ends "+cid[:4], "disabled "+bob[:4])
	if e := l.Ends[ann]; !e.Expires.IsZero() {
		t.Errorf("ann still ends at %v", e.Expires)
	}
	later := endNow.Add(100 * 24 * time.Hour)
	gone := Now{Known: true, Gone: true}
	pass(later, map[string]Now{ann: gone, bob: gone, cid: gone}, "erased "+ann[:4], "erased "+cid[:4], "erased "+bob[:4])
	for key, want := range map[string]time.Time{ann: later, bob: endNow, cid: first} {
		if e := l.Ends[key]; !e.Closed().Equal(want) {
			t.Errorf("%s: the access ended at %v, want %v", key[:4], e.Closed(), want)
		}
	}
}
