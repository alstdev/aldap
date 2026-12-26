package dirstate

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"aldap/internal/ldapfilter"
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
