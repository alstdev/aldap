package vdir

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"aldap/internal/dirstate"
	"aldap/internal/listener"
)

// Stage 25e audit: regression tests of the findings in the directory copy
// (docs/AUDIT.md, «Stage 25e»).

// bigCopy is a copy of n users with the names u<i> and the UPNs
// u<i>@example.org.
func bigCopy(n int) *replicaData {
	rd := &replicaData{users: make([]replicaUser, n)}
	for i := range rd.users {
		dn := fmt.Sprintf("cn=u%d,ou=people,dc=example,dc=org", i)
		rd.users[i] = replicaUser{rdn: fmt.Sprintf("u%d", i), full: &entry{dn: dn}, up: dn,
			acct: dirstate.Account{GUID: fmt.Sprintf("guid-%06d", i), DN: dn, SAM: fmt.Sprintf("u%d", i), UPN: fmt.Sprintf("u%d@example.org", i)}}
	}
	rd.index()
	return rd
}

// TestAudit25e_ReplicaLookup_CostIndependentOfSize: the user page finds an
// account by a typed name or by its key in the indexes of the copy
// (finding E-39). Before the fix every request of the page copied every
// account of every copy and computed the key of each, so one request of
// an unknown name cost as much as the whole directory: megabytes of
// allocations per request for a large copy.
func TestAudit25e_ReplicaLookup_CostIndependentOfSize(t *testing.T) {
	rd := bigCopy(20000)
	key := rd.users[12345].acct.Key()
	bytes := func(run func()) uint64 {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		for range 10 {
			run()
		}
		runtime.ReadMemStats(&b)
		return (b.TotalAlloc - a.TotalAlloc) / 10
	}
	if got := bytes(func() { ReplicaAccountsNamed(rd, "nobody", "nobody@example.org") }); got > 4096 {
		t.Errorf("a lookup of an unknown name allocates %d bytes in a copy of 20000 users", got)
	}
	if got := bytes(func() { ReplicaAccount(rd, key) }); got > 4096 {
		t.Errorf("a lookup by key allocates %d bytes in a copy of 20000 users", got)
	}
}

// TestReplicaLookup_Names checks the answers of the lookups: the account
// name and the UPN without case, each user once, a name several users
// share, a key.
func TestReplicaLookup_Names(t *testing.T) {
	rd := bigCopy(3)
	rd.users[2].acct.UPN = "u1@example.org" // u2 has the UPN u1 shares
	rd.index()
	names := func(got []dirstate.Account) []string {
		out := make([]string, 0, len(got))
		for _, a := range got {
			out = append(out, a.SAM)
		}
		return out
	}
	tests := []struct {
		name, upn string
		want      []string
	}{
		{"U0", "", []string{"u0"}},
		{"", "U0@EXAMPLE.ORG", []string{"u0"}},
		{"u0", "u0@example.org", []string{"u0"}},
		{"", "u1@example.org", []string{"u1", "u2"}},
		{"nobody", "nobody@example.org", []string{}},
		{"", "", []string{}},
	}
	for _, tc := range tests {
		if got := names(ReplicaAccountsNamed(rd, tc.name, tc.upn)); fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("ReplicaAccountsNamed(%q, %q) = %v, want %v", tc.name, tc.upn, got, tc.want)
		}
	}
	if a, ok := ReplicaAccount(rd, rd.users[1].acct.Key()); !ok || a.SAM != "u1" {
		t.Errorf("ReplicaAccount: %+v %v", a, ok)
	}
	if _, ok := ReplicaAccount(rd, "no-such-key"); ok {
		t.Error("ReplicaAccount found an unknown key")
	}
	if a, ok := ReplicaAccountByDN(rd, strings.ToUpper(rd.users[1].full.dn)); !ok || a.SAM != "u1" {
		t.Errorf("ReplicaAccountByDN: %+v %v", a, ok)
	}
	if _, ok := ReplicaAccountByDN(rd, "cn=nobody,ou=users,dc=example,dc=org"); ok {
		t.Error("ReplicaAccountByDN found an unknown DN")
	}
	if _, ok := ReplicaAccountByDN(rd, "not a DN"); ok {
		t.Error("ReplicaAccountByDN found a value that is not a DN")
	}
	if got := ReplicaAccountsNamed("not a copy", "u0", ""); got != nil {
		t.Errorf("a value that is not a copy: %v", got)
	}
	rd.users[1].full = &entry{dn: "cn=u1", attrs: []listener.Attribute{{Name: "mail", Values: []string{"u1@example.org"}}}}
	attrs, ok := ReplicaUserAttrs(rd, rd.users[1].acct.Key())
	if !ok || len(attrs) != 1 || attrs[0].Name != "mail" {
		t.Fatalf("ReplicaUserAttrs: %v %v", attrs, ok)
	}
	attrs[0].Values[0] = "changed"
	if rd.users[1].full.attrs[0].Values[0] == "changed" {
		t.Error("ReplicaUserAttrs returned the values of the copy")
	}
	for _, data := range []any{"not a copy", rd} {
		if _, ok := ReplicaUserAttrs(data, "no-such-key"); ok {
			t.Errorf("ReplicaUserAttrs(%T) found an unknown key", data)
		}
	}
}
