package dirstate

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/identity"
	"aldap/internal/store"
)

// bookMemory is a Memory of a NameBook and the accounts with records.
type bookMemory struct {
	*NameBook
	recorded map[string]bool
}

func (m bookMemory) Recorded(key string) bool { return m.recorded[key] }

func guidAcct(id byte, sam string) Account {
	return Account{GUID: strings.Repeat(string(rune(id)), 16), SAM: sam, UPN: sam + "@example.org", DN: "CN=" + sam + ",DC=example,DC=org", UAC: 0x200}
}

// TestFormers is the rule of SPEC §50.3 by itself: an account waits because of
// another one with records that has or had a name of it, when the core sees it
// for the first time, and later because of a name that is new for it, while it
// has no records of its own. Whoever was compared with it does not count.
func TestFormers(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	old, other := guidAcct('o', "carol"), guidAcct('x', "xavier")
	fresh := func(sam, upn, dn string) Account {
		a := guidAcct('n', sam)
		a.UPN, a.DN = upn, dn
		return a
	}
	const upn, dn = "new@example.org", "CN=new,DC=example,DC=org"
	for _, c := range []struct {
		name string
		acct Account
		prep func(b *NameBook, recorded map[string]bool)
		want []string
	}{
		{"nobody had the names", fresh("new", upn, dn), nil, nil},
		{"the login, in another case", fresh("CAROL", upn, dn), nil, []string{old.Key()}},
		{"the UPN", fresh("new", "Carol@Example.org", dn), nil, []string{old.Key()}},
		{"the DN", fresh("new", upn, "cn=Carol, dc=example, dc=org"), nil, []string{old.Key()}},
		{"the first part of the DN alone", fresh("new", upn, "CN=carol,OU=Else,DC=example,DC=org"), nil, nil},
		{"a login it had before", fresh("carol", upn, dn), func(b *NameBook, _ map[string]bool) {
			renamed := guidAcct('o', "c.clark")
			b.Note(&renamed, at.Add(time.Hour))
		}, []string{old.Key()}},
		{"without records", fresh("carol", upn, dn), func(_ *NameBook, r map[string]bool) { clear(r) }, nil},
		{"compared already", fresh("carol", upn, dn), func(b *NameBook, _ map[string]bool) {
			b.keep(fresh("", "", "").key(), &accountLogins{loginRecord: loginRecord{Decided: []string{old.Key()}}}, true)
		}, nil},
		{"two of them", fresh("carol", "xavier@example.org", dn), nil, []string{old.Key(), other.Key()}},
		{"known by its names", fresh("carol", upn, dn), func(b *NameBook, _ map[string]bool) {
			a := fresh("carol", upn, dn)
			b.Note(&a, at)
		}, nil},
		{"known, the name is new", fresh("carol", upn, dn), func(b *NameBook, _ map[string]bool) {
			a := fresh("new", upn, dn)
			b.Note(&a, at)
		}, []string{old.Key()}},
		{"known, with records of its own", fresh("carol", upn, dn), func(b *NameBook, r map[string]bool) {
			a := fresh("new", upn, dn)
			b.Note(&a, at)
			r[a.Key()] = true
		}, nil},
		{"known, a name it had before", fresh("carol", upn, dn), func(b *NameBook, _ map[string]bool) {
			for i, login := range []string{"carol", "new"} {
				a := fresh(login, upn, dn)
				b.Note(&a, at.Add(time.Duration(i)*time.Hour))
			}
		}, nil},
		{"unknown, with records of its own", fresh("carol", upn, dn), func(_ *NameBook, r map[string]bool) {
			r[fresh("", "", "").key()] = true
		}, []string{old.Key()}},
		{"without a key", Account{SAM: "carol", NoID: true}, nil, nil},
	} {
		b, recorded := NewNameBook(), map[string]bool{old.Key(): true, other.Key(): true}
		b.Note(&old, at)
		b.Note(&other, at)
		if c.prep != nil {
			c.prep(b, recorded)
		}
		got := Formers(&c.acct, bookMemory{b, recorded})
		slices.Sort(c.want)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// key is Key of a copy, for a value that is not addressable.
func (a Account) key() string { return a.Key() }

// TestMissing: an entry the directory has is another person; one it did not
// answer about counts as missing until it does.
func TestMissing(t *testing.T) {
	t.Parallel()
	down := errors.New("no answer")
	out, err := Missing([]string{"here", "gone", "silent", "silent2"}, func(key string) (bool, error) {
		switch key {
		case "here":
			return true, nil
		case "gone":
			return false, nil
		}
		return false, down
	})
	if want := []Former{{Key: "gone"}, {Key: "silent", Unasked: true}, {Key: "silent2", Unasked: true}}; !slices.Equal(out, want) || !errors.Is(err, down) {
		t.Errorf("missing: %+v %v, want %+v", out, err, want)
	}
}

// TestNamesakes: an entry without an identifier may be anybody who has or had
// one of its names.
func TestNamesakes(t *testing.T) {
	t.Parallel()
	b := NewNameBook()
	carol, dan, eve := guidAcct('c', "carol"), guidAcct('d', "dan"), guidAcct('e', "eve")
	for _, a := range []*Account{&carol, &dan, &eve} {
		b.Note(a, time.Now())
	}
	got := Namesakes(&Account{SAM: "Carol", UPN: "dan@example.org", DN: carol.DN, NoID: true}, b.Having)
	if want := []string{carol.Key(), dan.Key()}; !slices.Equal(got, want) {
		t.Errorf("namesakes: %q, want %q", got, want)
	}
}

func waits(a *Account, of ...Former) Waiting { return Waiting{Account: a, Of: of} }

// TestHolds: who waits is kept by the key, readable while the store is locked,
// and only a decision about every entry, or the erasing of the account, ends
// the wait.
func TestHolds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	clk := &clock{t: time.Date(2027, 1, 2, 9, 0, 0, 500, time.UTC)}
	h := NewHolds(f.st, clk.now)
	if err := h.Load(); err != nil || h.Any() {
		t.Fatalf("an empty store: %v", err)
	}
	ann, bea := guidAcct('a', "zoe"), guidAcct('b', "Bea")
	if fresh, err := h.Add("corp", waits(&ann, Former{Key: "k1", Unasked: true}, Former{Key: "k2"})); err != nil || len(fresh) != 1 {
		t.Fatalf("add: %v %v", fresh, err)
	}
	clk.t = clk.t.Add(time.Hour)
	if fresh, err := h.Add("corp", waits(&bea, Former{Key: "k1"})); err != nil || len(fresh) != 1 {
		t.Fatalf("add: %v %v", fresh, err)
	}
	// Seen again: the directory answered about k1 and named k3; the time stays.
	if fresh, err := h.Add("corp", waits(&ann, Former{Key: "k1"}, Former{Key: "k3"})); err != nil || len(fresh) != 0 {
		t.Errorf("added again: %v %v", fresh, err)
	}
	// What the directory said once is not taken back by a silent one.
	if _, err := h.Add("corp", waits(&ann, Former{Key: "k2", Unasked: true})); err != nil {
		t.Fatal(err)
	}
	check := func(when string, h *Holds) {
		t.Helper()
		list := h.List()
		if len(list) != 2 || list[0].Key != bea.Key() || list[1].Key != ann.Key() {
			t.Fatalf("%s: who waits: %+v", when, list)
		}
		r := list[1]
		if want := []Former{{Key: "k1"}, {Key: "k2"}, {Key: "k3"}}; !slices.Equal(r.Of, want) || r.Account.SAM != "zoe" || r.Upstream != "corp" ||
			!r.Since.Equal(time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)) || r.Pending || !r.Has("k2") || r.Has("k9") {
			t.Errorf("%s: the record: %+v", when, r)
		}
	}
	check("at first", h)
	h = NewHolds(f.st, clk.now)
	if err := h.Load(); err != nil {
		t.Fatal(err)
	}
	check("after a restart", h)

	// Locked: the keys wait, nothing is decided, and the unlock reads the rest.
	f.open(t, false)
	h = NewHolds(f.st, clk.now)
	if err := h.Load(); err != nil || !h.Held(ann.Key()) || !h.Held(bea.Key()) || h.Held("k1") {
		t.Errorf("locked: %v, held %v %v", err, h.Held(ann.Key()), h.Held(bea.Key()))
	}
	if err := h.Settle(ann.Key(), "k1"); !errors.Is(err, store.ErrLocked) {
		t.Errorf("decided while locked: %v", err)
	}
	if fresh, err := h.Add("corp", waits(&ann, Former{Key: "k9"})); len(fresh) != 0 || err != nil {
		t.Errorf("added while its record cannot be read: %v %v", fresh, err)
	}
	if err := f.st.Unlock(f.half1, f.half2); err != nil {
		t.Fatal(err)
	}
	if err := h.Load(); err != nil {
		t.Fatal(err)
	}
	check("unlocked", h)

	if err := h.Settle("nobody", "k1"); !errors.Is(err, ErrNotHeld) {
		t.Errorf("a decision about nobody: %v", err)
	}
	if err := h.Settle(ann.Key(), "k1", "k9"); err != nil || !h.Held(ann.Key()) {
		t.Errorf("one of three: %v", err)
	}
	if err := h.Settle(ann.Key(), "k2", "k3"); err != nil || h.Held(ann.Key()) {
		t.Errorf("the last ones: %v", err)
	}
	if err := h.Forget(bea.Key()); err != nil || h.Any() {
		t.Errorf("erased: %v", err)
	}
	if err := h.Forget(bea.Key()); err != nil {
		t.Errorf("erased twice: %v", err)
	}
	if left, err := f.st.Keys(store.BucketNameHeld); err != nil || len(left) != 0 {
		t.Errorf("left in the store: %q %v", left, err)
	}
}

// TestHolds_Damaged: who waits by a record that cannot be read still waits; one
// that cannot be written waits until a restart.
func TestHolds_Damaged(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ann, bea := guidAcct('a', "ann"), guidAcct('b', "bea")
	h := NewHolds(f.st, nil)
	if _, err := h.Add("corp", waits(&bea, Former{Key: "k2"})); err != nil {
		t.Fatal(err)
	}
	if err := f.st.Put(store.BucketNameHeld, "k1", []byte("{no JSON")); err != nil {
		t.Fatal(err)
	}
	h = NewHolds(f.st, nil)
	if err := h.Load(); !errors.Is(err, store.ErrCorrupted) || !strings.Contains(err.Error(), "k1") || !h.Held("k1") {
		t.Errorf("a damaged record: %v, held %v", err, h.Held("k1"))
	}
	if r, _ := h.Find("k1"); !r.Pending {
		t.Error("a damaged record shows its account")
	}
	// The others are read, and a decision about one of them ends its wait.
	if r, _ := h.Find(bea.Key()); r.Pending || r.Account.SAM != "bea" {
		t.Errorf("the record next to a damaged one: %+v", r)
	}
	if err := h.Settle(bea.Key(), "k2"); err != nil || h.Held(bea.Key()) || !h.Held("k1") {
		t.Errorf("decided next to a damaged record: %v", err)
	}
	f.open(t, false)
	h = NewHolds(f.st, nil)
	if fresh, err := h.Add("corp", waits(&ann, Former{Key: "k1"})); len(fresh) != 1 || !errors.Is(err, store.ErrLocked) || !h.Held(ann.Key()) {
		t.Errorf("not written: %v %v, held %v", fresh, err, h.Held(ann.Key()))
	}
	_ = f.st.Close()
	if err := NewHolds(f.st, nil).Load(); err == nil {
		t.Error("a closed store is read")
	}
}

// countingStore counts the writes.
type countingStore struct {
	*store.Store
	writes int
}

func (s *countingStore) Update(bucket string, puts map[string][]byte, deletes []string) error {
	s.writes++
	return s.Store.Update(bucket, puts, deletes)
}

// TestHolds_Many: a directory that was made again makes everybody wait with one
// write, and a directory that has the former entries after all ends it with one.
func TestHolds_Many(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	st := &countingStore{Store: f.st}
	h := NewHolds(st, nil)
	const n = 2000
	accts, who, back := make([]Account, n), make([]Waiting, n), map[string][]string{}
	for i := range accts {
		sam := "user" + strconv.Itoa(i)
		accts[i] = uuidAcct(sam, "uid="+sam+",ou=people,dc=example,dc=org")
		who[i] = waits(&accts[i], Former{Key: "k1"}, Former{Key: "k2"})
		back[accts[i].Key()] = []string{"k1"}
	}
	if fresh, err := h.Add("corp", who...); err != nil || len(fresh) != n || st.writes != 1 {
		t.Fatalf("added %d with %d writes: %v", len(fresh), st.writes, err)
	}
	// The same account twice at once is one that waits because of both.
	zoe := uuidAcct("zoe", "uid=zoe,ou=people,dc=example,dc=org")
	if fresh, err := h.Add("corp", waits(&zoe, Former{Key: "k1"}), waits(&zoe, Former{Key: "k2"})); err != nil || len(fresh) != 1 {
		t.Errorf("one account twice: %v %v", fresh, err)
	}
	if r, _ := h.Find(zoe.Key()); len(r.Of) != 2 {
		t.Errorf("one account twice waits because of %+v", r.Of)
	}
	if err := h.Forget(zoe.Key()); err != nil {
		t.Fatal(err)
	}
	st.writes = 1
	back["nobody"] = []string{"k1"}
	back[accts[0].Key()] = []string{"k1", "k2"}
	if err := h.SettleAll(back); err != nil || st.writes != 2 {
		t.Fatalf("settled with %d writes: %v", st.writes, err)
	}
	if err := h.SettleAll(map[string][]string{"nobody": {"k1"}}); err != nil || st.writes != 2 {
		t.Errorf("nobody settled with %d writes: %v", st.writes, err)
	}
	for _, h := range []*Holds{h, NewHolds(st, nil)} {
		if err := h.Load(); err != nil {
			t.Fatal(err)
		}
		if h.Held(accts[0].Key()) || len(h.List()) != n-1 {
			t.Errorf("%d wait", len(h.List()))
		}
		if r, _ := h.Find(accts[1].Key()); len(r.Of) != 1 || r.Of[0].Key != "k2" {
			t.Errorf("left to decide: %+v", r.Of)
		}
	}
}

// TestLinkOnly: who starts with a link alone is known while the store is
// locked, and the mark goes with the link or with the data.
func TestLinkOnly(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	clk := &clock{t: time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)}
	l := NewLinkOnly(f.st, clk.now)
	for _, k := range []string{"k1", "k2", "k1", ""} {
		if err := l.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := f.st.Get(store.BucketLinkOnly, "k1")
	var r linkOnlyRecord
	if err != nil || json.Unmarshal(raw, &r) != nil || !r.Since.Equal(clk.t) {
		t.Errorf("the record: %s %v", raw, err)
	}
	f.open(t, false)
	l = NewLinkOnly(f.st, nil)
	if err := l.Load(); err != nil || !l.Has("k1") || !l.Has("k2") || l.Has("") || len(l.Keys()) != 2 {
		t.Errorf("locked: %v %v", l.Keys(), err)
	}
	if err := l.Remove("k1"); !errors.Is(err, store.ErrLocked) || !l.Has("k1") {
		t.Errorf("removed while locked: %v", err)
	}
	if err := l.Add("k3"); !errors.Is(err, store.ErrLocked) || l.Has("k3") {
		t.Errorf("added while locked: %v", err)
	}
	if err := f.st.Unlock(f.half1, f.half2); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"k1", "k1", "nobody"} {
		if err := l.Remove(k); err != nil || l.Has(k) {
			t.Errorf("removed: %v", err)
		}
	}
	_ = f.st.Close()
	if err := NewLinkOnly(f.st, nil).Load(); err == nil {
		t.Error("a closed store is read")
	}
}

// TestLogins_Decided: a comparison an administrator made is kept with the
// names, and what an account is asked for by is kept too.
func TestLogins_Decided(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	at := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	l := loginsAt(t, f.st, &at)
	ann, uma := guidAcct('a', "ann"), uuidAcct("uma", "uid=uma,ou=people,dc=example,dc=org")
	note(t, l, ann, uma)
	if err := l.Decide(ann.Key(), "k1", "k2", "k1"); err != nil {
		t.Fatal(err)
	}
	l = loginsAt(t, f.st, &at)
	if !l.Decided(ann.Key(), "k1") || !l.Decided(ann.Key(), "k2") || l.Decided(ann.Key(), "k3") || l.Decided("nobody", "k1") {
		t.Error("the comparisons are not kept")
	}
	if names, ok := l.Names(ann.Key()); !ok || !slices.Equal(names, namesOf(&ann)) {
		t.Errorf("the names after a decision: %q", names)
	}
	// The names it has now are known from the first copy after the start.
	if l.Known(&ann) {
		t.Error("known before any copy")
	}
	note(t, l, ann)
	if !l.Known(&ann) {
		t.Error("the account is not known")
	}
	at = at.Add(seenStep)
	if l.Known(&ann) {
		t.Error("seen long ago, and nothing to note")
	}
	for _, c := range []struct {
		s         identity.Scheme
		key       string
		id        string
		ok, known bool
	}{
		{identity.GUID, ann.Key(), ann.GUID, true, true},
		{identity.UUID, ann.Key(), "", false, true},
		{identity.UUID, uma.Key(), uma.ID, true, true},
		{identity.GUID, uma.Key(), "", false, true},
		{identity.UUID, identity.UUIDKey("nobody"), "", true, false},
	} {
		if id, ok, known := l.Identifier(c.s, c.key); id != c.id || ok != c.ok || known != c.known {
			t.Errorf("what %s is asked for by: %q %v %v, want %+v", c.key, id, ok, known, c)
		}
	}
	// Somebody seen since is not in the list, whenever that was last written.
	if got := l.Unseen(at); len(got) != 0 {
		t.Errorf("unseen: %q", got)
	}
	note(t, l, ann)
	at = at.Add(time.Second)
	if got := l.Unseen(at); !slices.Equal(got, []string{uma.Key()}) {
		t.Errorf("unseen after a copy with one: %q", got)
	}
}

// TestLogins_Strip: of an account whose block stays only its identifier is
// left; without one nothing is.
func TestLogins_Strip(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	at := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	l := loginsAt(t, f.st, &at)
	ann, uma, vic := guidAcct('a', "ann"), uuidAcct("uma", "uid=uma,ou=people,dc=example,dc=org"), uuidAcct("vic", "uid=vic,ou=people,dc=example,dc=org")
	note(t, l, ann, uma, vic)
	never := func(string) bool { return false }
	for _, k := range []string{ann.Key(), uma.Key(), "nobody"} {
		if err := l.Strip(k, true, never); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range []*Logins{l, loginsAt(t, f.st, &at)} {
		if _, ok := l.Names(ann.Key()); ok || len(l.Having("ann")) != 0 {
			t.Error("the names of an account without an identifier are left")
		}
		if names, _ := l.Names(uma.Key()); len(names) != 0 || len(l.Having(loginName(uma.DN))) != 0 || len(l.Of(uma.Key())) != 0 {
			t.Errorf("the names are left: %q", names)
		}
		if id, ok, known := l.Identifier(identity.UUID, uma.Key()); id != uma.ID || !ok || !known {
			t.Errorf("the identifier: %q %v %v", id, ok, known)
		}
		if got := l.Having(loginName(vic.DN)); !slices.Equal(got, []string{vic.Key()}) {
			t.Errorf("the names of somebody else: %q", got)
		}
	}
	raw, err := f.st.Get(store.BucketLogins, uma.Key())
	if err != nil || strings.Contains(string(raw), "uma") || strings.Contains(string(raw), "people") {
		t.Errorf("the record: %s %v", raw, err)
	}
}

// TestLogins_StripDecided: that an administrator compared the account with an
// entry is left as long as that entry has records.
func TestLogins_StripDecided(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	at := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	l := loginsAt(t, f.st, &at)
	ann, uma := guidAcct('a', "ann"), uuidAcct("uma", "uid=uma,ou=people,dc=example,dc=org")
	note(t, l, ann, uma)
	for _, a := range []Account{ann, uma} {
		if err := l.Decide(a.Key(), "k1", "k2"); err != nil {
			t.Fatal(err)
		}
		if err := l.Strip(a.Key(), false, func(former string) bool { return former == "k2" }); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range []*Logins{l, loginsAt(t, f.st, &at)} {
		for _, a := range []Account{ann, uma} {
			if got := l.Compared(a.Key()); !slices.Equal(got, []string{"k2"}) {
				t.Errorf("%s was compared with %q", a.Name(), got)
			}
			if names, _ := l.Names(a.Key()); len(names) != 0 {
				t.Errorf("the names of %s are left: %q", a.Name(), names)
			}
		}
		if _, _, known := l.Identifier(identity.UUID, uma.Key()); known {
			t.Error("the identifier of an entry that is gone is left")
		}
	}
	if err := l.Strip(ann.Key(), true, func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Get(store.BucketLogins, ann.Key()); !errors.Is(err, store.ErrNotFound) || l.Compared(ann.Key()) != nil {
		t.Errorf("a record nobody needs: %v", err)
	}
}

// TestLogins_Damaged: a record that cannot be read takes its own names along
// and no others.
func TestLogins_Damaged(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	at := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	ann, uma := guidAcct('a', "ann"), uuidAcct("uma", "uid=uma,ou=people,dc=example,dc=org")
	note(t, loginsAt(t, f.st, &at), ann, uma)
	if err := f.st.Put(store.BucketLogins, uma.Key(), []byte("{no JSON")); err != nil {
		t.Fatal(err)
	}
	l := NewLogins(f.st, func() time.Time { return at })
	if err := l.Load(); !errors.Is(err, store.ErrCorrupted) || !strings.Contains(err.Error(), "1 records") || !l.Loaded() {
		t.Errorf("one damaged record: %v, loaded %v", err, l.Loaded())
	}
	if got := l.Having("ann"); !slices.Equal(got, []string{ann.Key()}) || len(l.Having(loginName(uma.DN))) != 0 {
		t.Errorf("the names left: %q", got)
	}
	// The next copy writes the damaged record again, without a Load before.
	l = NewLogins(f.st, func() time.Time { return at })
	note(t, l, uma)
	if err := loginsAt(t, f.st, &at).Load(); err != nil {
		t.Errorf("after a copy: %v", err)
	}
	_ = f.st.Close()
	if l := NewLogins(f.st, nil); l.Load() == nil || l.Loaded() {
		t.Error("a closed store is read")
	}
}
