package dirstate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"aldap/internal/ldapfilter"
	"aldap/internal/store"
)

// TestStage38f_FormerDNKey: the key a former version gave a DN is told
// exactly where it was another one, also without parsing the DN.
func TestStage38f_FormerDNKey(t *testing.T) {
	for _, tt := range []struct{ dn, former string }{
		{`uid=bob,ou=it,dc=example,dc=org`, ""},
		{`uid=bob+cn=Bob,ou=it,dc=example,dc=org`, ""},
		{`uid=bob\,ou\=it,dc=example,dc=org`, "uid=bob,ou=it,dc=example,dc=org"},
		{`cn=Hill\, Vera,dc=example,dc=org`, "cn=hill, vera,dc=example,dc=org"},
		{`cn=a=b,dc=example,dc=org`, "cn=a=b,dc=example,dc=org"},
		{`cn=a\2Bb,dc=example,dc=org`, "cn=a+b,dc=example,dc=org"},
		{`cn=\#a,dc=example,dc=org`, ""},
		{`no name`, ""}, {``, ""},
	} {
		want := ""
		if tt.former != "" {
			sum := sha256.Sum256([]byte(tt.former))
			want = hex.EncodeToString(sum[:])
		}
		if got := FormerDNKey(tt.dn); got != want {
			t.Errorf("%q: %q, want the key of %q", tt.dn, got, tt.former)
		}
		if p, err := ldapfilter.ParseDN(tt.dn); err == nil {
			if _, differs := p.FormerCanonical(); differs != (want != "") {
				t.Errorf("%q: the DN says %v", tt.dn, differs)
			}
		}
		if want != "" && want == AccountKey("", tt.dn) {
			t.Errorf("%q: the key of now is the former one", tt.dn)
		}
	}
}

// TestStage38f_KeysOfNamesakes: accounts whose names differ have different
// record keys.
func TestStage38f_KeysOfNamesakes(t *testing.T) {
	a, b := `uid=bob,ou=it,dc=example,dc=org`, `uid=bob\,ou\=it,dc=example,dc=org`
	if AccountKey("", a) == AccountKey("", b) {
		t.Error("two accounts have one record key")
	}
	if FormerDNKey(b) != AccountKey("", a) {
		t.Error("the former key of the one is not the key of the other")
	}
}

// TestStage38f_BlockUnderFormerKey: a block a former version kept under its
// text of the DN holds for the account, also where only the DN is known.
func TestStage38f_BlockUnderFormerKey(t *testing.T) {
	const dn = `cn=Hill\, Vera,ou=it,dc=example,dc=org`
	now := time.Now()
	b := New(nil, Options{Now: func() time.Time { return now }})
	b.byKey[FormerDNKey(dn)] = Block{Key: FormerDNKey(dn), Account: "vera.hill"}
	for name, a := range map[string]Account{
		"by dn":           {DN: dn},
		"by id_attribute": {DN: dn, ID: "E-1"},
		"moving":          {DN: dn, ID: "E-1", PrevKey: AccountKey("", dn)},
	} {
		if !b.BlockedAccount(&a) {
			t.Errorf("%s: the block does not hold", name)
		}
	}
	if !b.Blocked("", dn) {
		t.Error("by the DN alone: the block does not hold")
	}
	if other := (Account{DN: `cn=Hill,ou=it,dc=example,dc=org`}); b.BlockedAccount(&other) {
		t.Error("another account is blocked")
	}
}

// TestStage38f_EntryScheme: with Entries the scheme reads what names the
// entry for good, the first of the known attributes with one value; an entry
// without a single value of the former attribute says that its former key is
// unknown.
func TestStage38f_EntryScheme(t *testing.T) {
	const dn = "uid=bob,ou=people,dc=example,dc=org"
	s := KeyScheme{Attr: "uid", Moving: true, From: "employeeNumber", Entries: true}
	if got := s.Attrs(); !slices.Equal(got, []string{"uid", "employeeNumber", "entryUUID", "nsUniqueId", "ipaUniqueID"}) {
		t.Errorf("attributes %v", got)
	}
	for name, tt := range map[string]struct {
		scheme KeyScheme
		values map[string][]string
		want   Account
	}{
		"entryUUID first": {s, map[string][]string{"uid": {"bob"}, "employeeNumber": {"1"}, "entryUUID": {"u"}, "nsUniqueId": {"n"}},
			Account{ID: "bob", PrevKey: IDKey("1"), Entry: EntryID("u")}},
		"several values": {s, map[string][]string{"uid": {"bob"}, "employeeNumber": {"1", "2"}, "entryUUID": {"u", "v"}, "ipaUniqueID": {"i"}},
			Account{ID: "bob", FormerUnknown: true, Entry: EntryID("i")}},
		"no value": {s, map[string][]string{"uid": {"bob"}, "employeeNumber": {""}, "entryUUID": {""}},
			Account{ID: "bob", FormerUnknown: true}},
		"not asked": {KeyScheme{Attr: "uid"}, map[string][]string{"uid": {"bob"}, "entryUUID": {"u"}}, Account{ID: "bob"}},
		"from the DN": {KeyScheme{Attr: "uid", Moving: true, Entries: true}, map[string][]string{"uid": {"bob"}},
			Account{ID: "bob", PrevKey: AccountKey("", dn)}},
	} {
		a := Account{DN: dn}
		tt.scheme.Apply(&a, func(attr string) []string { return tt.values[attr] })
		tt.want.DN = dn
		if !reflect.DeepEqual(a, tt.want) {
			t.Errorf("%s: %+v, want %+v", name, a, tt.want)
		}
	}
	if EntryID("u") == IDKey("u") || len(EntryID("u")) != hashKeyLen {
		t.Error("what names an entry reads as a record key")
	}
}

// TestStage38f_AccountRoundTrip: the selection of administrators keeps the
// new keys of an account.
func TestStage38f_AccountRoundTrip(t *testing.T) {
	in := Admin{Role: "admin", Account: Account{DN: bobDN, SAM: "bob", ID: "b", FormerUnknown: true, LastKey: IDKey("1"), Entry: EntryID("u")}}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Admin
	if err := json.Unmarshal(raw, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Errorf("%+v, %v, want %+v", out, err, in)
	}
}

// TestStage38f_BlockOfUnknownFormerKey: while the records move, a block holds
// for an account whose entry does not tell the former key: by the key the
// last copy had, by the DN of the block, and with a locked store, where the
// block is known by its key alone, for everybody whose former key is
// unknown.
func TestStage38f_BlockOfUnknownFormerKey(t *testing.T) {
	f := newFixture(t)
	key := IDKey("1")
	b := New(f.st, Options{})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if err := b.Set(Block{Key: key, Account: "bob", DN: bobDN, Upstream: "corp", Reason: "left"}); err != nil {
		t.Fatal(err)
	}
	const moved = "uid=bob,ou=former,dc=example,dc=org"
	check := func(when string, want map[string]bool) {
		t.Helper()
		for name, a := range map[string]Account{
			"by the DN":       {DN: bobDN, ID: "bob", FormerUnknown: true},
			"by the last key": {DN: moved, ID: "bob", FormerUnknown: true, LastKey: key},
			"without a value": {DN: moved, NoID: true, LastKey: key},
			"moved":           {DN: moved, ID: "bob", FormerUnknown: true},
			"told apart":      {DN: moved, ID: "bob", PrevKey: IDKey("2")},
			"not moving":      {DN: bobDN, ID: "bob"},
		} {
			if got := b.BlockedAccount(&a); got != want[name] {
				t.Errorf("%s, %s: blocked %v", when, name, got)
			}
		}
	}
	check("store open", map[string]bool{"by the DN": true, "by the last key": true, "without a value": true})
	f.open(t, false)
	b = New(f.st, Options{})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	check("store locked", map[string]bool{"by the DN": true, "by the last key": true, "without a value": true, "moved": true})
}

// TestStage38f_BlockFollows: a block noted for the entry of an account holds
// under the key it was set with; Follow gives it the present one. Of two
// blocks the one that ends later stays.
func TestStage38f_BlockFollows(t *testing.T) {
	now := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	const moved = "uid=bob.reed,ou=people,dc=example,dc=org"
	from, to := AccountKey("", bobDN), AccountKey("", moved)
	acct := &Account{DN: moved, SAM: "bob.reed", Entry: EntryID("u")}
	for name, tt := range map[string]struct {
		until, present time.Time // of the block and of one under the present key
		blocked        bool      // there is one
		want           string
	}{
		"alone":              {want: "left"},
		"the other is over":  {blocked: true, present: now.Add(-time.Hour), want: "left"},
		"the other is later": {until: now.Add(time.Hour), blocked: true, want: "there"},
		"the other is first": {blocked: true, present: now.Add(time.Hour), want: "left"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			changed := 0
			notes := map[string][]string{acct.Entry: {from}}
			b := New(f.st, Options{Now: func() time.Time { return now }, Changed: func() { changed++ }, Noted: func(a *Account) []string { return notes[a.Entry] }})
			if err := b.Load(); err != nil {
				t.Fatal(err)
			}
			if err := b.Set(Block{Key: from, Account: "bob", DN: bobDN, Reason: "left", Until: tt.until}); err != nil {
				t.Fatal(err)
			}
			if tt.blocked {
				raw, err := json.Marshal(Block{Key: to, Account: "bob.reed", DN: moved, Reason: "there", Until: tt.present})
				if err != nil {
					t.Fatal(err)
				}
				if err := f.st.Put(store.BucketBlocks, to, raw); err != nil {
					t.Fatal(err)
				}
				if err := b.Load(); err != nil {
					t.Fatal(err)
				}
			}
			if !b.BlockedAccount(acct) || b.BlockedAccount(&Account{DN: moved + ",dc=x", Entry: EntryID("other")}) {
				t.Error("the note does not tell the blocked entry")
			}
			before := changed
			if err := b.Follow(from, acct); err != nil {
				t.Fatal(err)
			}
			list, err := b.List()
			if err != nil || len(list) != 1 || list[0].Key != to || list[0].DN != moved || list[0].Account != "bob.reed" || list[0].Reason != tt.want {
				t.Errorf("blocks: %+v, %v", list, err)
			}
			if changed != before+1 {
				t.Errorf("%d changes told, want 1", changed-before)
			}
			delete(notes, acct.Entry)
			if !b.BlockedAccount(&Account{DN: moved}) || b.BlockedAccount(&Account{DN: bobDN}) {
				t.Error("the block is not with the present DN alone")
			}
			if err := b.Load(); err != nil {
				t.Fatal(err)
			}
			if !b.BlockedAccount(&Account{DN: moved}) || b.BlockedAccount(&Account{DN: bobDN}) {
				t.Error("read again: the block is not with the present DN alone")
			}
			// Without a block, with the same key and without a key nothing happens.
			for _, a := range []*Account{acct, {DN: moved, NoID: true}} {
				if err := b.Follow(from, a); err != nil || changed != before+1 {
					t.Errorf("nothing to move: %v, %d", err, changed)
				}
			}
			if err := b.Follow(to, acct); err != nil || changed != before+1 {
				t.Errorf("the same key: %v, %d", err, changed)
			}
		})
	}
}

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

// TestStage38f_SharedAccount: an account that shares its key has none for
// records, but a block under the key holds, by id_attribute and by DN, and
// the mark is kept in the store.
func TestStage38f_SharedAccount(t *testing.T) {
	const dn = "uid=bob,ou=people,dc=example,dc=org"
	for name, a := range map[string]Account{"id": {DN: dn, ID: "b"}, "dn": {DN: dn}} {
		key := a.Key()
		a.Share(true)
		if a.Key() != "" || a.OwnKey() != key || !a.NoID {
			t.Errorf("%s: %q %q", name, a.Key(), a.OwnKey())
		}
		raw, err := json.Marshal(a)
		var back Account
		if err == nil {
			err = json.Unmarshal(raw, &back)
		}
		if err != nil || !reflect.DeepEqual(a, back) {
			t.Errorf("%s: %+v, %v", name, back, err)
		}
		f := newFixture(t)
		b := New(f.st, Options{})
		if b.BlockedAccount(&a) {
			t.Errorf("%s: blocked without a block", name)
		}
		// Its key is known: a block of somebody else that a locked store
		// tells by the key alone is not of this account.
		if err := b.Set(Block{Key: IDKey("else"), Account: "else", DN: "uid=else,dc=example,dc=net", Upstream: "two", Reason: "left"}); err != nil {
			t.Fatal(err)
		}
		f.open(t, false)
		b = New(f.st, Options{})
		if err := b.Load(); err != nil {
			t.Fatal(err)
		}
		if unknown := (Account{DN: dn, NoID: true}); b.BlockedAccount(&a) || !b.BlockedAccount(&unknown) {
			t.Errorf("%s: the block of another account while the store is locked", name)
		}
		f.open(t, true)
		b = New(f.st, Options{})
		if err := b.Set(Block{Key: key, Account: "other", DN: "uid=other,dc=example,dc=net", Upstream: "two", Reason: "left"}); err != nil {
			t.Fatal(err)
		}
		if !b.BlockedAccount(&a) {
			t.Errorf("%s: the block under the key does not hold", name)
		}
		a.Share(false)
		if a.Key() != key || a.NoID || !b.BlockedAccount(&a) {
			t.Errorf("%s: after the mark: %+v", name, a)
		}
	}
	none := Account{DN: dn, NoID: true}
	if none.OwnKey() != "" {
		t.Errorf("without a value: %q", none.OwnKey())
	}

	// The selection keeps every account, also those without a key.
	st := &bucketStore{}
	admins := make([]Admin, 0, 2)
	for _, id := range []string{"a", "b"} {
		a := Account{DN: "uid=" + id + ",dc=example,dc=org", ID: id}
		a.Share(true)
		admins = append(admins, Admin{Role: "admin", Account: a})
	}
	if err := SaveAdmins(st, admins); err != nil {
		t.Fatal(err)
	}
	if len(st.records) != 2 || st.records[IDKey("a")] == nil {
		t.Errorf("the selection in the store: %d records", len(st.records))
	}
}

type bucketStore struct{ records map[string][]byte }

func (b *bucketStore) ReplaceBucket(_ string, records map[string][]byte) error {
	b.records = records
	return nil
}
