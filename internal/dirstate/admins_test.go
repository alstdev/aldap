package dirstate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
	read, err := src.Members(context.Background(), groups)
	admins := read.Admins
	if err != nil || len(read.Unclear)+len(read.Empty) > 0 {
		t.Fatalf("read = %+v, %v", read, err)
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
	read, err := src.Members(context.Background(), []RoleGroup{{"viewer", "cn=admins,ou=groups,dc=example,dc=org"}})
	admins := read.Admins
	if err != nil || len(read.Unclear) != 1 { // eve has no identifier
		t.Fatalf("read = %+v, %v", read, err)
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
	if err != nil || len(got.Admins) != maxGroupDepth {
		t.Fatalf("deep chain = %d members, %v; want %d", len(got.Admins), err, maxGroupDepth)
	}
	// An unknown group selects nobody.
	if got, err := src.Members(context.Background(), []RoleGroup{{"admin", "cn=none,dc=example,dc=org"}}); err != nil || len(got.Admins) != 0 || len(got.Unclear) != 1 {
		t.Fatalf("unknown group = %v, %v", got, err)
	}
}

func groupDN(i int) string { return "cn=g" + string(rune('a'+i)) + ",ou=groups,dc=example,dc=org" }
func userDN(i int) string  { return "uid=u" + string(rune('a'+i)) + ",ou=people,dc=example,dc=org" }

// TestAdmins_Unclear is TESTING 683 at the source: a reading names the groups
// that were not found or have a member without a record key, and those without
// a member. A group whose members are all disabled is none of them.
func TestAdmins_Unclear(t *testing.T) {
	t.Parallel()
	const ga, gop = "cn=admins,ou=groups,dc=example,dc=org", "cn=ops,ou=groups,dc=example,dc=org"
	groups := []RoleGroup{{"admin", ga}, {"operator", gop}}
	e := func(dn string, attrs map[string][]string) upstream.Entry { return upstream.Entry{DN: dn, Attrs: attrs} }
	group := func(dn string, members ...string) upstream.Entry {
		return e(dn, map[string][]string{"objectclass": {"groupOfNames"}, "member": members})
	}
	ann := e("uid=ann,dc=example,dc=org", map[string][]string{"objectclass": {"person"}, "entryuuid": {testdir.UUID("ann")}})
	eve := e("uid=eve,dc=example,dc=org", map[string][]string{"objectclass": {"person"}})
	generic := func(entries ...upstream.Entry) *fakeDir {
		d := &fakeDir{entries: map[string]upstream.Entry{}}
		for _, x := range entries {
			d.entries[strings.ToLower(x.DN)] = x
		}
		return d
	}
	alice, bob := adEntry("CN=Alice,DC=example,DC=org", "alice", aliceGUID, "512"), adEntry("CN=Bob,DC=example,DC=org", "bob", "guid-bob-0000000", "514")
	blank := adEntry("CN=Blank,DC=example,DC=org", "blank", "", "512")
	ad := func(chain map[string][]upstream.Entry, found ...string) *fakeDir {
		d := generic()
		for _, dn := range found {
			d.entries[strings.ToLower(dn)] = e(dn, nil)
		}
		d.inChain = chain
		return d
	}
	for _, tc := range []struct {
		name           string
		kind           string
		dir            *fakeDir
		admins         int
		unclear, empty []string
	}{
		{"both read", "generic", generic(group(ga, ann.DN), group(gop, ann.DN), ann), 1, nil, nil},
		{"a member without a key", "generic", generic(group(ga, ann.DN, eve.DN), group(gop, ann.DN), ann, eve), 1, []string{ga}, nil},
		{"a group is missing", "generic", generic(group(ga, ann.DN), ann), 1, []string{gop}, nil},
		{"a group is empty", "generic", generic(group(ga, ann.DN), group(gop), ann), 1, nil, []string{gop}},
		{"a member is gone", "generic", generic(group(ga, ann.DN), group(gop, "uid=gone,dc=example,dc=org"), ann), 1, nil, []string{gop}},
		{"both read", "ad", ad(map[string][]upstream.Entry{ga: {alice}, gop: {alice}}), 1, nil, nil},
		{"a member without a key", "ad", ad(map[string][]upstream.Entry{ga: {alice, blank}, gop: {alice}}), 1, []string{ga}, nil},
		{"a group is missing", "ad", ad(map[string][]upstream.Entry{ga: {alice}}), 1, []string{gop}, nil},
		{"a group is empty", "ad", ad(map[string][]upstream.Entry{ga: {alice}}, gop), 1, nil, []string{gop}},
		{"all members are disabled", "ad", ad(map[string][]upstream.Entry{ga: {alice}, gop: {bob}}, gop), 1, nil, nil},
	} {
		t.Run(tc.kind+", "+tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := AdminSource{Up: tc.dir, Kind: tc.kind, BaseDN: "dc=example,dc=org"}.Members(context.Background(), groups)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Admins) != tc.admins || !slices.Equal(namesOfGroups(r.Unclear), tc.unclear) || !slices.Equal(namesOfGroups(r.Empty), tc.empty) {
				t.Fatalf("%d administrators, unclear %v, empty %v; want %d, %v, %v", len(r.Admins), namesOfGroups(r.Unclear), namesOfGroups(r.Empty), tc.admins, tc.unclear, tc.empty)
			}
		})
	}
}

func namesOfGroups(groups []RoleGroup) []string {
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.DN)
	}
	return out
}

// TestReading_After is TESTING 683: a reading that is not complete takes the
// roles it does not show and keeps who had them; a complete one settles it.
func TestReading_After(t *testing.T) {
	t.Parallel()
	groups := []RoleGroup{{"admin", "cn=admins"}, {"operator", "cn=ops"}}
	now, past := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	acct := func(name string) Account { return Account{DN: "uid=" + name, SAM: name, ID: testdir.UUID(name)} }
	is := func(name, role string) Admin { return Admin{Role: role, Account: acct(name)} }
	waits := func(name, role, was string, since time.Time) Admin {
		return Admin{Role: role, Was: was, Since: since, Account: acct(name)}
	}
	unclear, empty := []RoleGroup{groups[0]}, []RoleGroup{groups[1]}
	for _, tc := range []struct {
		name   string
		before []Admin
		read   Reading
		want   []Admin
		groups int
	}{
		{"complete", []Admin{is("ann", "admin")}, Reading{}, nil, 0},
		{"complete, settles", []Admin{waits("ann", "", "admin", past), waits("ben", "operator", "admin", past)}, Reading{Admins: []Admin{is("ben", "operator")}}, []Admin{is("ben", "operator")}, 0},
		{"nobody had a role", nil, Reading{Unclear: unclear}, nil, 1},
		{"lost", []Admin{is("ann", "admin")}, Reading{Unclear: unclear}, []Admin{waits("ann", "", "admin", now)}, 1},
		{"still lost", []Admin{waits("ann", "", "admin", past)}, Reading{Unclear: unclear}, []Admin{waits("ann", "", "admin", past)}, 1},
		{"back", []Admin{waits("ann", "", "admin", past)}, Reading{Admins: []Admin{is("ann", "admin")}, Unclear: unclear}, []Admin{is("ann", "admin")}, 1},
		{"a lower role", []Admin{is("ann", "admin")}, Reading{Admins: []Admin{is("ann", "operator")}, Unclear: unclear}, []Admin{waits("ann", "operator", "admin", now)}, 1},
		{"a higher role", []Admin{is("ann", "operator")}, Reading{Admins: []Admin{is("ann", "admin")}, Unclear: unclear}, []Admin{is("ann", "admin")}, 1},
		{"empty, and somebody had the role", []Admin{is("ann", "operator")}, Reading{Empty: empty}, []Admin{waits("ann", "", "operator", now)}, 1},
		{"empty, and somebody still waits", []Admin{waits("ann", "", "operator", past)}, Reading{Empty: empty}, []Admin{waits("ann", "", "operator", past)}, 1},
		{"empty as ever", []Admin{is("ann", "admin")}, Reading{Empty: empty}, nil, 0},
		{"the group is not configured any more", []Admin{is("ann", "viewer")}, Reading{Unclear: unclear}, nil, 1},
		{"without a key", []Admin{{Role: "admin", Account: Account{NoID: true}}}, Reading{Unclear: unclear}, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, doubt := tc.read.After(tc.before, groups, now)
			if len(got) != len(tc.want) || len(doubt) != tc.groups {
				t.Fatalf("selection %+v, groups %v; want %+v and %d groups", got, doubt, tc.want, tc.groups)
			}
			for i := range got {
				if g, w := got[i], tc.want[i]; g.Role != w.Role || g.Was != w.Was || !g.Since.Equal(w.Since) || g.Account.OwnKey() != w.Account.OwnKey() {
					t.Errorf("got %+v, want %+v", g, w)
				}
			}
			if len(tc.read.Admins) > 0 && tc.read.Admins[0].Was != "" {
				t.Error("the reading itself was changed")
			}
		})
	}
}
