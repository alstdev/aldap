package dirstate

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"aldap/internal/identity"
	"aldap/internal/testdir"
)

// uuidAcct is an account of a generic directory with an entryUUID of its own.
func uuidAcct(name, dn string) Account { return Account{DN: dn, ID: testdir.UUID(name)} }

// TestIdentify: the entry tells the one identifier of its kind of directory;
// without it the account has no key, whatever else the entry says (SPEC
// §50.2, rules 1 and 2; scenario 671).
func TestIdentify(t *testing.T) {
	values := map[string][]string{"objectGUID": {aliceGUID}, "entryUUID": {strings.ToUpper(testdir.UUID("bob"))}, "uid": {"bob"}}
	get := func(attr string) []string { return values[attr] }
	for _, c := range []struct {
		name   string
		scheme identity.Scheme
		want   Account
		key    string
	}{
		{"ad", identity.GUID, Account{DN: bobDN, GUID: aliceGUID}, identity.GUIDKey(aliceGUID)},
		{"generic", identity.UUID, Account{DN: bobDN, ID: testdir.UUID("bob")}, identity.UUIDKey(testdir.UUID("bob"))},
		{"nothing kept", identity.None, Account{DN: bobDN}, ""},
	} {
		a := Account{DN: bobDN}
		a.Identify(c.scheme, get)
		if !reflect.DeepEqual(a, c.want) || a.Key() != c.key || a.OwnKey() != c.key {
			t.Errorf("%s: %+v, key %q", c.name, a, a.Key())
		}
	}
	none := Account{DN: bobDN}
	none.Identify(identity.UUID, func(attr string) []string { return map[string][]string{"uid": {"bob"}}[attr] })
	if !none.NoID || none.Key() != "" || none.OwnKey() != "" {
		t.Errorf("without an entryUUID: %+v, key %q", none, none.Key())
	}
}

// TestAccount_FormerID: what a version before 0.122.0 stored as the value of
// id_attribute is no key.
func TestAccount_FormerID(t *testing.T) {
	var a Account
	if err := json.Unmarshal([]byte(`{"guid":"","dn":"uid=bob,dc=example,dc=org","id":"E-1","prev_key":"x","left_keys":["y"],"entry":"z"}`), &a); err != nil {
		t.Fatal(err)
	}
	if a.Key() != "" || a.OwnKey() != "" {
		t.Errorf("key %q", a.OwnKey())
	}
}

// TestBlocks_ByKey: a block holds by the key whatever name the entry has now,
// with the store open and locked, and for nobody else. An account created
// again with the DN of a blocked one stays blocked while the records can be
// read.
func TestBlocks_ByKey(t *testing.T) {
	f := newFixture(t)
	bob := uuidAcct("bob", bobDN)
	b := New(f.st, Options{})
	if err := b.Set(Block{Key: bob.Key(), Account: "bob", DN: bobDN, Upstream: "ldap", Reason: "left", By: "admin", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	moved, again, other := uuidAcct("bob", "uid=robert,ou=former,dc=example,dc=org"), uuidAcct("bob 2", bobDN), uuidAcct("alice", aliceDN)
	shared, none := bob, Account{DN: bobDN, NoID: true}
	shared.Share(true)
	check := func(when string, byName bool) {
		t.Helper()
		for _, c := range []struct {
			name string
			a    *Account
			want bool
		}{
			{"the account", &bob, true}, {"renamed", &moved, true}, {"sharing its key", &shared, true},
			{"created again", &again, byName}, {"without a key", &none, byName}, {"another one", &other, false},
			{"another one of ad", &Account{GUID: aliceGUID, DN: aliceDN}, false},
		} {
			if got := b.BlockedAccount(c.a); got != c.want {
				t.Errorf("%s, %s: blocked %t, want %t", when, c.name, got, c.want)
			}
		}
	}
	check("store open", true)
	f.open(t, false)
	b = New(f.st, Options{})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	check("store locked", false)
}

// TestAccount_Shared: an account that shares its key has none for records,
// the mark is kept in the store, and the selection keeps the account.
func TestAccount_Shared(t *testing.T) {
	a := uuidAcct("bob", bobDN)
	key := a.Key()
	a.Share(true)
	if a.Key() != "" || a.OwnKey() != key || !a.NoID {
		t.Errorf("%q %q", a.Key(), a.OwnKey())
	}
	raw, err := json.Marshal(a)
	var back Account
	if err == nil {
		err = json.Unmarshal(raw, &back)
	}
	if err != nil || !reflect.DeepEqual(a, back) {
		t.Errorf("%+v, %v", back, err)
	}
	st := &bucketStore{}
	if err := SaveAdmins(st, []Admin{{Role: "admin", Account: a}}); err != nil || st.records[key] == nil {
		t.Errorf("the selection in the store: %d records, %v", len(st.records), err)
	}
	a.Share(false)
	if a.Key() != key || a.NoID {
		t.Errorf("after the mark: %+v", a)
	}
}

type bucketStore struct{ records map[string][]byte }

func (b *bucketStore) ReplaceBucket(_ string, records map[string][]byte) error {
	b.records = records
	return nil
}
