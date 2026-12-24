package dirstate

import "testing"

// TestStage38b_PendingBlockKeyedByID: with the store locked, a block kept
// under the key of id_attribute holds for a caller that knows only the DN,
// and an account whose keys are known is not mistaken for another one.
func TestStage38b_PendingBlockKeyedByID(t *testing.T) {
	f := newFixture(t)
	const dn = "uid=alice,ou=people,dc=example,dc=org"
	a := Account{DN: dn, ID: "E-1"}
	b := New(f.st, Options{})
	if err := b.Set(Block{Key: a.Key(), Account: "alice", DN: dn, Upstream: "ldap", Reason: "left", By: "admin", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	if !b.Blocked("", dn) {
		t.Fatal("not blocked by DN while the store is open")
	}
	if b.Blocked("", bobDN) {
		t.Fatal("another DN blocked while the store is open")
	}
	f.open(t, false)
	b = New(f.st, Options{})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if !b.BlockedAccount(&a) {
		t.Error("not blocked by its key while the store is locked")
	}
	if !b.Blocked("", dn) {
		t.Error("with the store locked the block does not hold for a caller that knows the DN only")
	}
	if noID := (Account{DN: dn, NoID: true}); !b.BlockedAccount(&noID) {
		t.Error("with the store locked an account without a value of id_attribute is not refused")
	}
	for _, other := range []Account{{DN: bobDN, ID: "E-2"}, {DN: bobDN}, {GUID: aliceGUID, DN: aliceDN}} {
		if b.BlockedAccount(&other) {
			t.Errorf("%+v took the block of another account", other)
		}
	}
	if b.Blocked(aliceGUID, aliceDN) {
		t.Error("an account known by its objectGUID took the block of another one")
	}
}

// TestStage38b_BlockedByFormerKey: while the records move to new keys the
// block is found under the former key, whichever scheme it was of.
func TestStage38b_BlockedByFormerKey(t *testing.T) {
	const dn = "uid=alice,ou=people,dc=example,dc=org"
	values := map[string][]string{"entryUUID": {"u-1"}, "employeeNumber": {"E-1"}}
	for name, tt := range map[string]struct {
		scheme KeyScheme
		key    string
	}{
		"from_dn":        {KeyScheme{Attr: "entryUUID", Moving: true}, AccountKey("", dn)},
		"from_attribute": {KeyScheme{Attr: "entryUUID", Moving: true, From: "employeeNumber"}, IDKey("E-1")},
		"to_dn":          {KeyScheme{Moving: true, From: "entryUUID"}, IDKey("u-1")},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			b := New(f.st, Options{})
			// The record names another DN: the key alone decides.
			if err := b.Set(Block{Key: tt.key, Account: "alice", DN: bobDN, Reason: "left"}); err != nil {
				t.Fatal(err)
			}
			a := Account{DN: dn}
			tt.scheme.Apply(&a, func(attr string) []string { return values[attr] })
			if a.Key() == tt.key {
				t.Fatal("the key did not change: the test proves nothing")
			}
			if !b.BlockedAccount(&a) {
				t.Error("the block under the former key does not hold")
			}
		})
	}
}

// TestStage38b_LeftBlockHolds: a block that stayed under its former key when
// the records moved holds by the DN, under a DN key and under the key of
// another attribute; the block of the former holder of a DN does not.
func TestStage38b_LeftBlockHolds(t *testing.T) {
	const dn = "uid=alice,ou=people,dc=example,dc=org"
	a := Account{DN: dn, ID: "new"}
	for name, tt := range map[string]struct {
		key  string
		left bool
		want bool
	}{
		"own_key":              {IDKey("new"), false, true},
		"left_dn":              {AccountKey("", dn), true, true},
		"left_attribute":       {IDKey("old"), true, true},
		"former_holder_of_dn":  {IDKey("old"), false, false},
		"left_of_another_name": {IDKey("other"), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			b := New(f.st, Options{})
			blockedDN := dn
			if name == "left_of_another_name" {
				blockedDN = bobDN
			}
			if err := b.Set(Block{Key: tt.key, Account: "alice", DN: blockedDN, Reason: "left"}); err != nil {
				t.Fatal(err)
			}
			if tt.left {
				b.SetLeft([]string{tt.key})
			}
			blk, ok := b.Of(&a)
			if ok != tt.want || ok && blk.Key != tt.key || b.BlockedAccount(&a) != ok {
				t.Errorf("block %+v, %v; want %v", blk, ok, tt.want)
			}
		})
	}
}
