package dirstate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/ldapfilter"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// fakeDir answers base searches from entries and AD in-chain searches
// from inChain (group DN → member entries).
type fakeDir struct {
	mu      sync.Mutex
	entries map[string]upstream.Entry // lower-case DN → entry
	inChain map[string][]upstream.Entry
	fail    string // a group DN whose search fails
	reqs    []upstream.SearchRequest
}

func (f *fakeDir) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if req.Scope == upstream.ScopeBase {
		e, ok := f.entries[strings.ToLower(req.Base)]
		if !ok {
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
		}
		return &upstream.Result{Entries: []upstream.Entry{e}}, nil
	}
	for _, c := range req.Filter.Children {
		if c.Kind == ldapfilter.Extensible && c.MatchingRule == ruleInChain {
			if c.Value == f.fail {
				return nil, upstream.ErrUnavailable
			}
			return &upstream.Result{Entries: f.inChain[c.Value]}, nil
		}
	}
	return nil, errors.New("unexpected search")
}

func adEntry(dn, sam, guid, uac string) upstream.Entry {
	return upstream.Entry{DN: dn, Attrs: map[string][]string{"objectguid": {guid}, "samaccountname": {sam}, "useraccountcontrol": {uac}, "accountexpires": {"0"}, "lockouttime": {"133000000000000000"}}}
}

// TestAdmins_AD covers SPEC §17.1, §19.2: members of the role groups
// (nested, resolved by AD), the highest role wins; a failed group keeps
// the stored selection.
func TestAdmins_AD(t *testing.T) {
	t.Parallel()
	const ga, gop, gv = "CN=Insigno Admins,OU=Groups,DC=example,DC=org", "CN=Insigno Operators,OU=Groups,DC=example,DC=org", "CN=Insigno Viewers,OU=Groups,DC=example,DC=org"
	alice := adEntry("CN=Alice,OU=Users,DC=example,DC=org", "alice", aliceGUID, "512")
	bob := adEntry("CN=Bob,OU=Users,DC=example,DC=org", "bob", "guid-bob-0000000", "514")
	dir := &fakeDir{inChain: map[string][]upstream.Entry{ga: {alice}, gop: {alice, bob}, gv: {bob}}}
	// include_disabled keeps the disabled bob (SPEC §32.3).
	src := AdminSource{Up: dir, Kind: "ad", BaseDN: "DC=example,DC=org", IncludeDisabled: true}
	groups := []RoleGroup{{"admin", ga}, {"operator", gop}, {"viewer", gv}}
	admins, err := src.Members(context.Background(), groups)
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]string{}
	for _, a := range admins {
		roles[a.Account.SAM] = a.Role
	}
	if len(admins) != 2 || roles["alice"] != "admin" || roles["bob"] != "operator" {
		t.Fatalf("roles = %v", roles)
	}
	for _, a := range admins {
		if a.Account.SAM == "bob" && !a.Account.Disabled() {
			t.Error("service fields not kept")
		}
		if a.Account.Lockout != 0 {
			t.Error("lockoutTime kept without respect_lockout")
		}
	}
	r := dir.reqs[0]
	if r.Base != "DC=example,DC=org" || r.Scope != upstream.ScopeSub || r.Filter.String() != "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:="+ga+"))" {
		t.Fatalf("request = %+v %s", r, r.Filter.String())
	}

	f := newFixture(t)
	if err := SaveAdmins(f.st, admins); err != nil {
		t.Fatal(err)
	}
	got, err := LoadAdmins(f.st)
	if err != nil || len(got) != 2 {
		t.Fatalf("LoadAdmins = %v, %v", got, err)
	}
	for _, a := range got {
		if a.Account.SAM == "alice" && a.Account.GUID != aliceGUID {
			t.Fatal("objectGUID changed in the store")
		}
	}
	dir.fail = gv
	if _, err := src.Members(context.Background(), groups); !errors.Is(err, upstream.ErrUnavailable) {
		t.Fatalf("failed group = %v", err)
	}
	if err := SaveAdmins(f.st, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadAdmins(f.st); err != nil || len(got) != 0 {
		t.Fatalf("cleared selection = %v, %v", got, err)
	}
	f.open(t, false)
	if err := SaveAdmins(f.st, admins); err == nil {
		t.Fatal("SaveAdmins on a locked store")
	}
}

// TestAdmins_Generic: nested groups of a generic directory are walked by
// member/uniqueMember, cycles and missing members are skipped, the depth
// is bounded.
func TestAdmins_Generic(t *testing.T) {
	t.Parallel()
	e := func(dn string, attrs map[string][]string) upstream.Entry { return upstream.Entry{DN: dn, Attrs: attrs} }
	dir := &fakeDir{entries: map[string]upstream.Entry{}}
	add := func(x upstream.Entry) { dir.entries[strings.ToLower(x.DN)] = x }
	add(e("cn=admins,ou=groups,dc=example,dc=org", map[string][]string{"objectclass": {"groupOfNames"}, "member": {"uid=ann,ou=people,dc=example,dc=org", "cn=nested,ou=groups,dc=example,dc=org", "uid=gone,ou=people,dc=example,dc=org"}}))
	add(e("cn=nested,ou=groups,dc=example,dc=org", map[string][]string{"objectclass": {"groupOfUniqueNames"}, "uniquemember": {"uid=ben,ou=people,dc=example,dc=org", "uid=eve,ou=people,dc=example,dc=org", "cn=admins,ou=groups,dc=example,dc=org"}}))
	add(e("uid=ann,ou=people,dc=example,dc=org", map[string][]string{"objectclass": {"inetOrgPerson"}, "entryuuid": {testdir.UUID("ann")}}))
	add(e("uid=ben,ou=people,dc=example,dc=org", map[string][]string{"objectclass": {"inetOrgPerson"}, "entryuuid": {testdir.UUID("ben")}}))
	add(e("uid=eve,ou=people,dc=example,dc=org", map[string][]string{"objectclass": {"inetOrgPerson"}})) // no identifier: nobody
	src := AdminSource{Up: dir, Kind: "generic"}
	admins, err := src.Members(context.Background(), []RoleGroup{{"viewer", "cn=admins,ou=groups,dc=example,dc=org"}})
	if err != nil {
		t.Fatal(err)
	}
	dns := make([]string, 0, len(admins))
	for _, a := range admins {
		dns = append(dns, a.Account.DN)
		if a.Account.GUID != "" || a.Role != "viewer" {
			t.Errorf("generic admin %+v", a)
		}
	}
	if len(admins) != 2 || !strings.Contains(strings.Join(dns, ";"), "uid=ann") || !strings.Contains(strings.Join(dns, ";"), "uid=ben") {
		t.Fatalf("members = %v", dns)
	}
	// A chain deeper than maxGroupDepth stops.
	deep := &fakeDir{entries: map[string]upstream.Entry{}}
	for i := range maxGroupDepth + 3 {
		dn := groupDN(i)
		deep.entries[strings.ToLower(dn)] = e(dn, map[string][]string{"objectclass": {"groupOfNames"}, "member": {groupDN(i + 1), userDN(i)}})
		deep.entries[strings.ToLower(userDN(i))] = e(userDN(i), map[string][]string{"objectclass": {"person"}, "entryuuid": {testdir.UUID(userDN(i))}})
	}
	got, err := AdminSource{Up: deep, Kind: "generic"}.Members(context.Background(), []RoleGroup{{"admin", groupDN(0)}})
	if err != nil || len(got) != maxGroupDepth {
		t.Fatalf("deep chain = %d members, %v; want %d", len(got), err, maxGroupDepth)
	}
	// An unknown group selects nobody.
	if got, err := src.Members(context.Background(), []RoleGroup{{"admin", "cn=none,dc=example,dc=org"}}); err != nil || len(got) != 0 {
		t.Fatalf("unknown group = %v, %v", got, err)
	}
}

func groupDN(i int) string { return "cn=g" + string(rune('a'+i)) + ",ou=groups,dc=example,dc=org" }
func userDN(i int) string  { return "uid=u" + string(rune('a'+i)) + ",ou=people,dc=example,dc=org" }
