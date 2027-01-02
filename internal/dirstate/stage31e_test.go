package dirstate

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	ldap "github.com/go-ldap/ldap/v3"

	"aldap/internal/identity"
	"aldap/internal/ldapfilter"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// fileTimeAt returns accountExpires for t.
func fileTimeAt(t time.Time) string {
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	return strconv.FormatInt(t.UnixNano()/100+epochDiff, 10)
}

// TestAdmins_LeavesOutDisabled covers TESTING.md 225 for the selection of
// administrators: the member search of Active Directory leaves out the
// disabled accounts, and an account the directory still returns
// disabled or past its end is not kept; include_disabled keeps both.
func TestAdmins_LeavesOutDisabled(t *testing.T) {
	t.Parallel()
	const ga = "CN=Insigno Admins,OU=Groups,DC=example,DC=org"
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	alice := adEntry("CN=Alice,OU=Users,DC=example,DC=org", "alice", aliceGUID, "512")
	bob := adEntry("CN=Bob,OU=Users,DC=example,DC=org", "bob", "guid-bob-0000000", "514")
	carl := adEntry("CN=Carl,OU=Users,DC=example,DC=org", "carl", "guid-carl-000000", "512")
	carl.Attrs["accountexpires"] = []string{fileTimeAt(now.Add(-time.Hour))}
	dir := &fakeDir{inChain: map[string][]upstream.Entry{ga: {alice, bob, carl}}}
	for _, tt := range []struct {
		include bool
		want    string
	}{{false, "alice"}, {true, "alice,bob,carl"}} {
		src := AdminSource{Up: dir, Kind: "ad", BaseDN: "DC=example,DC=org", IncludeDisabled: tt.include, Now: func() time.Time { return now }}
		got, err := src.Members(context.Background(), []RoleGroup{{"admin", ga}})
		if err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(got.Admins))
		for _, a := range got.Admins {
			names = append(names, a.Account.SAM)
		}
		if strings.Join(names, ",") != tt.want {
			t.Errorf("include_disabled=%v: %v, want %s", tt.include, names, tt.want)
		}
		last := dir.reqs[len(dir.reqs)-1].Filter.String()
		if has := strings.Contains(last, "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"); has == tt.include {
			t.Errorf("include_disabled=%v: member search %s", tt.include, last)
		}
	}
}

// stateDir answers the point lookups of State.
type stateDir struct {
	byGUID map[string]upstream.Entry
	byDN   map[string]upstream.Entry
	off    map[string]bool
	reqs   []upstream.SearchRequest
}

func (d *stateDir) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	d.reqs = append(d.reqs, req)
	for guid, e := range d.byGUID {
		if req.Base == "<GUID="+identity.GUIDString(guid)+">" {
			return &upstream.Result{Entries: []upstream.Entry{e}}, nil
		}
	}
	if strings.HasPrefix(req.Base, "<GUID=") {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, nil)
	}
	if req.Scope == upstream.ScopeBase {
		e, ok := d.byDN[strings.ToLower(req.Base)]
		if !ok {
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, nil)
		}
		if req.Filter != nil && req.Filter.Kind == ldapfilter.Equality && req.Filter.Attr == "nsAccountLock" {
			if !d.off[strings.ToLower(req.Base)] {
				return &upstream.Result{}, nil
			}
		}
		return &upstream.Result{Entries: []upstream.Entry{e}}, nil
	}
	if req.Filter.Attr == identity.AttrUUID {
		for _, e := range d.byDN {
			if e.First(identity.AttrUUID) == req.Filter.Value {
				return &upstream.Result{Entries: []upstream.Entry{e}}, nil
			}
		}
	}
	if req.Filter.Attr == "objectGUID" {
		if e, ok := d.byGUID[req.Filter.Value]; ok {
			return &upstream.Result{Entries: []upstream.Entry{e}}, nil
		}
	}
	return &upstream.Result{}, nil
}

// TestState_PointLookup covers SPEC §32.3: a known account is looked up
// by its key and its state told: active, disabled, past its end, gone.
func TestState_PointLookup(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	expired := adEntry("CN=Carl,DC=example,DC=org", "carl", "guid-carl-000000", "512")
	expired.Attrs["accountexpires"] = []string{fileTimeAt(now.Add(-time.Minute))}
	ad := &stateDir{byGUID: map[string]upstream.Entry{
		aliceGUID:          adEntry("CN=Alice,DC=example,DC=org", "alice", aliceGUID, "512"),
		"guid-bob-0000000": adEntry("CN=Bob,DC=example,DC=org", "bob", "guid-bob-0000000", "514"),
		"guid-carl-000000": expired,
	}}
	src := AdminSource{Up: ad, Kind: "ad", BaseDN: "DC=example,DC=org", Now: func() time.Time { return now }}
	for guid, want := range map[string]string{aliceGUID: StateActive, "guid-bob-0000000": StateDisabled, "guid-carl-000000": StateExpired, "guid-gone-000000": StateGone} {
		acct, got, err := src.State(context.Background(), Account{GUID: guid, DN: "CN=x,DC=example,DC=org"})
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", guid, got, err, want)
		}
		// The account as the directory has it now names a found one.
		if (got == StateGone) != (acct.DN == "") || (got != StateGone && acct.GUID != guid) {
			t.Errorf("%s: account %+v", guid, acct)
		}
	}
	// No byte of objectGUID goes into a filter.
	for _, r := range ad.reqs {
		if !strings.HasPrefix(r.Base, "<GUID=") || r.Scope != upstream.ScopeBase || r.SizeLimit != 2 || strings.Contains(r.Filter.String(), "objectGUID") {
			t.Errorf("lookup %+v", r)
		}
	}
	// An entry outside base_dn is not the account.
	ad.byGUID["guid-out-0000000"] = adEntry("CN=Out,DC=other,DC=org", "out", "guid-out-0000000", "512")
	if _, got, err := src.State(context.Background(), Account{GUID: "guid-out-0000000"}); err != nil || got != StateGone {
		t.Errorf("outside base_dn: %q %v", got, err)
	}
	off, err := ldapfilter.Parse("(nsAccountLock=TRUE)")
	if err != nil {
		t.Fatal(err)
	}
	const ann, ben = "uid=ann,ou=people,dc=example,dc=org", "uid=ben,ou=people,dc=example,dc=org"
	entry := func(dn, name string) upstream.Entry {
		return upstream.Entry{DN: dn, Attrs: map[string][]string{"entryuuid": {testdir.UUID(name)}}}
	}
	gen := &stateDir{byDN: map[string]upstream.Entry{ann: entry(ann, "ann"), ben: entry(ben, "ben")}, off: map[string]bool{ben: true}}
	gsrc := AdminSource{Up: gen, Kind: "generic", BaseDN: "dc=example,dc=org", Disabled: off}
	// The entry with the DN an account had is another one without its key.
	for name, want := range map[string]string{"ann": StateActive, "ben": StateDisabled, "cat": StateGone, "": StateGone} {
		a := Account{DN: ann}
		if name != "" {
			a.ID = testdir.UUID(name)
		}
		if _, got, err := gsrc.State(context.Background(), a); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", name, got, err, want)
		}
	}
}

// TestLost_Records: the records of lost accounts are written, read and
// listed the latest first, and deleted once.
func TestLost_Records(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := SaveLost(f.st, "k1", LostAccount{Account: Account{SAM: "m.bondar"}, Upstream: "ad", Role: "operator", Since: t0}); err != nil {
		t.Fatal(err)
	}
	if err := SaveLost(f.st, "k2", LostAccount{Account: Account{SAM: "o.koval"}, Upstream: "ad", Since: t0.Add(time.Hour), State: StateDisabled, Checked: t0}); err != nil {
		t.Fatal(err)
	}
	l, ok, err := LoadLost(f.st, "k1")
	if err != nil || !ok || l.Role != "operator" || l.Account.SAM != "m.bondar" {
		t.Fatalf("load: %+v %v %v", l, ok, err)
	}
	all, err := ListLost(f.st)
	if err != nil || len(all) != 2 || all[0].Key != "k2" || all[1].Key != "k1" {
		t.Fatalf("list: %+v %v", all, err)
	}
	for range 2 {
		if err := DeleteLost(f.st, "k1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := LoadLost(f.st, "k1"); ok || err != nil {
		t.Fatalf("after delete: %v %v", ok, err)
	}
}
