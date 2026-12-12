package dirstate

import (
	"strings"
	"testing"
)

// TestKeyScheme_Apply: the key of a generic account is the key of its one
// value of id_attribute; none or several values leave it without a key;
// while the records move, the former key is the DN key or the key of the
// former attribute (SPEC §16.1, scenario 156).
func TestKeyScheme_Apply(t *testing.T) {
	const dn = "CN=Alice,OU=People,DC=example,DC=org"
	vals := map[string][]string{"entryuuid": {"u-1"}, "employeenumber": {"E-1"}, "twice": {"a", "b"}, "empty": {""}}
	get := func(attr string) []string { return vals[strings.ToLower(attr)] }
	dnKey := AccountKey("", dn)
	tests := []struct {
		name   string
		scheme KeyScheme
		attrs  []string
		key    string
		noID   bool
		prev   string
	}{
		{"dn", KeyScheme{}, nil, dnKey, false, ""},
		{"attribute", KeyScheme{Attr: "entryUUID"}, []string{"entryUUID"}, IDKey("u-1"), false, ""},
		{"several", KeyScheme{Attr: "twice"}, []string{"twice"}, "", true, ""},
		{"missing", KeyScheme{Attr: "nsUniqueId"}, []string{"nsUniqueId"}, "", true, ""},
		{"empty_value", KeyScheme{Attr: "empty"}, []string{"empty"}, "", true, ""},
		{"from_dn", KeyScheme{Attr: "entryUUID", Moving: true}, []string{"entryUUID"}, IDKey("u-1"), false, dnKey},
		{"from_attr", KeyScheme{Attr: "entryUUID", Moving: true, From: "employeeNumber"}, []string{"entryUUID", "employeeNumber"}, IDKey("u-1"), false, IDKey("E-1")},
		{"back_to_dn", KeyScheme{Moving: true, From: "entryUUID"}, []string{"entryUUID"}, dnKey, false, IDKey("u-1")},
		{"from_missing", KeyScheme{Attr: "entryUUID", Moving: true, From: "nsUniqueId"}, []string{"entryUUID", "nsUniqueId"}, IDKey("u-1"), false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.scheme.Attrs(); len(got) != len(tt.attrs) || (len(got) > 0 && got[0] != tt.attrs[0]) {
				t.Errorf("Attrs = %v, want %v", got, tt.attrs)
			}
			a := Account{DN: dn}
			tt.scheme.Apply(&a, get)
			if a.Key() != tt.key || a.NoID != tt.noID || a.PrevKey != tt.prev {
				t.Errorf("key %q noID %v prev %q; want %q %v %q", a.Key(), a.NoID, a.PrevKey, tt.key, tt.noID, tt.prev)
			}
			if a.EntryKey() != dnKey {
				t.Errorf("EntryKey = %q", a.EntryKey())
			}
		})
	}
}

// TestBlockedAccount_ByKey: an account keyed by id_attribute takes the
// block of its key only; the block of the former holder of its DN does
// not pass to it. An account keyed by DN is matched as before.
func TestBlockedAccount_ByKey(t *testing.T) {
	f := newFixture(t)
	b := New(f.st, Options{})
	const dn = "CN=Alice,OU=People,DC=example,DC=org"
	former := Account{DN: dn, ID: "E-1"}
	if err := b.Set(Block{Key: former.Key(), Account: "alice", DN: dn, Upstream: "ldap", Reason: "left", By: "admin", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	if !b.BlockedAccount(&former) {
		t.Fatal("the account is not blocked by its key")
	}
	next := Account{DN: dn, ID: "E-2"}
	if b.BlockedAccount(&next) {
		t.Fatal("the next holder of the DN took the block")
	}
	byDN := Account{DN: dn}
	if !b.BlockedAccount(&byDN) || !b.Blocked("", dn) {
		t.Fatal("an account keyed by DN is not matched by the DN of the block")
	}
}
