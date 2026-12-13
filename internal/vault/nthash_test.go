package vault

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// TestNTHash_Vectors: MD4 over UTF-16LE (MS-NLMP §3.3.1).
func TestNTHash_Vectors(t *testing.T) {
	t.Parallel()
	for pw, want := range map[string]string{
		"":         "31d6cfe0d16ae931b73c59d7e0c089c0",
		"password": "8846f7eaee8fb117ad06bdd830b7586c",
	} {
		if got := ntHash([]byte(pw)); got != want {
			t.Errorf("ntHash(%q) = %s, want %s", pw, got, want)
		}
	}
}

// ntOfRecord returns the NT hash kept for key ("" for none).
func (f *fixture) ntOfRecord(t *testing.T, key string) string {
	t.Helper()
	r, err := f.v.password(key)
	if err != nil {
		t.Fatal(err)
	}
	return r.NT
}

// TestNTHash_Members covers TESTING 129 on the vault side: an NT hash is
// kept only for a member of the group, when a password is set, changed,
// kept from the server moved from or replaces an imported hash; never
// while the members are not known or the setting is off. An account
// that left the group loses it at the next prune, every account when the
// setting is off; the password stays.
func TestNTHash_Members(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	carol := Account{Key: "0000000000000000000000000000000c", Name: "carol"}
	dave := Account{Key: "0000000000000000000000000000000d", Name: "dave"}
	const group = "cn=radius,ou=groups,dc=example,dc=org"
	const alicePW = "Changed-over-LDAP-3"
	members := map[string]struct{}{alice.Key: {}, carol.Key: {}, dave.Key: {}}

	// Off, and the members not known yet: nothing is computed.
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	f.v.SetNT(group, nil)
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW2), ViaChange); err != nil {
		t.Fatal(err)
	}
	if nt := f.ntOfRecord(t, alice.Key); nt != "" {
		t.Fatal("an NT hash before the members are known")
	}
	if n, err := f.v.PruneNT(); n != 0 || err != nil {
		t.Fatalf("prune with the members not known: %d %v", n, err)
	}

	f.v.SetNT(group, members)
	if err := f.v.SetPassword(ctx, alice, []byte(alicePW), ViaLDAP); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPassword(ctx, bob, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.CapturePassword(ctx, carol, []byte(goodPW2)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.ImportHash(dave, sshaValue); err != nil {
		t.Fatal(err)
	}
	if nt := f.ntOfRecord(t, dave.Key); nt != "" {
		t.Fatal("an imported hash has no password to compute an NT hash from")
	}
	if out, err := f.v.Check(ctx, dave.Key, []byte(importPW)); out != OK || err != nil {
		t.Fatalf("sign-in over the imported hash: %v %v", out, err)
	}
	want := map[string]string{alice.Key: ntHash([]byte(alicePW)), bob.Key: "", carol.Key: ntHash([]byte(goodPW2)), dave.Key: ntHash([]byte(importPW))}
	for key, nt := range want {
		if got := f.ntOfRecord(t, key); got != nt {
			t.Errorf("%s: NT hash %q, want %q", key, got, nt)
		}
	}
	if n, err := f.v.NTCount(); n != 3 || err != nil {
		t.Fatalf("NTCount = %d %v", n, err)
	}

	// carol leaves the group.
	f.v.SetNT(group, map[string]struct{}{alice.Key: {}, dave.Key: {}})
	if n, err := f.v.PruneNT(); n != 1 || err != nil {
		t.Fatalf("prune: %d %v", n, err)
	}
	if f.ntOfRecord(t, carol.Key) != "" || f.ntOfRecord(t, alice.Key) == "" {
		t.Fatal("the NT hash of the account that left stays, or another one went")
	}
	if out, _ := f.v.Check(ctx, carol.Key, []byte(goodPW2)); out != OK {
		t.Fatal("the password went with the NT hash")
	}
	// Off: every NT hash goes.
	f.v.SetNT("", nil)
	if n, err := f.v.PruneNT(); n != 2 || err != nil {
		t.Fatalf("prune when off: %d %v", n, err)
	}
	if n, _ := f.v.NTCount(); n != 0 {
		t.Fatalf("NTCount after off = %d", n)
	}
	if err := f.v.SetPassword(ctx, alice, []byte("Third-horse-battery-3"), ViaChange); err != nil {
		t.Fatal(err)
	}
	if f.ntOfRecord(t, alice.Key) != "" {
		t.Fatal("an NT hash while off")
	}

	// No event holds an NT hash.
	for _, e := range f.ev.take() {
		s := fmt.Sprintf("%+v", e)
		for _, nt := range want {
			if nt != "" && strings.Contains(s, nt) {
				t.Errorf("an event holds an NT hash: %s", s)
			}
		}
	}
}
