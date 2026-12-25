package vdir

import (
	"context"
	"slices"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// TestSelection_MatchesSync covers TESTING.md 231: the searches the
// description of a profile shows are the searches a sync of its copy
// sends, base and filter; the description sorts the terms of the filter.
func TestSelection_MatchesSync(t *testing.T) {
	const (
		branch = "OU=Branch,DC=test,DC=aldap"
		office = "OU=Office,DC=test,DC=aldap"
		other  = "CN=Other,CN=Users,DC=test,DC=aldap"
	)
	cases := []struct {
		name   string
		mut    func(p *config.Profile)
		access *AccessOptions
		want   Selection
	}{
		{"group_vault", func(p *config.Profile) {
			p.Filter = "(&(objectCategory=person)(objectClass=user)(memberOf=" + staffGroup + "))"
		}, &AccessOptions{}, Selection{Groups: []string{staffGroup}, DisabledExcluded: true}},
		{"include_disabled", func(p *config.Profile) {
			p.Filter = allUsers
		}, &AccessOptions{IncludeDisabled: true}, Selection{}},
		{"default_filter_proxy", func(p *config.Profile) {
			p.Filter = config.DefaultADFilter
		}, nil, Selection{DisabledExcluded: true}},
		{"any_groups_condition", func(p *config.Profile) {
			p.Filter = "(&(objectCategory=person)(|(memberOf=" + staffGroup + ")(memberOf:1.2.840.113556.1.4.1941:=" + other + "))(department=Sales))"
			p.ExcludeFilter = "(sAMAccountName=svc-*)"
		}, &AccessOptions{}, Selection{AnyGroups: []string{staffGroup, other}, Nested: true, Conditions: []string{"(department=Sales)"},
			Exclude: "(sAMAccountName=svc-*)", DisabledExcluded: true}},
		{"source_filter", func(p *config.Profile) {
			p.Filter = allUsers
			p.Bases = []string{office}
			p.Sources = []config.ProfileSource{{Base: branch, Filter: "(department=Sales)"}}
		}, &AccessOptions{}, Selection{DisabledExcluded: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, rec := recordingFixture(t, tc.mut)
			f.d.o.Access = tc.access
			sel, err := f.d.Selection()
			if err != nil {
				t.Fatal(err)
			}
			rec.take()
			if _, _, err := f.d.SyncReplica(context.Background()); err != nil {
				t.Fatal(err)
			}
			sent := rec.take()
			if len(sel.Searches) == 0 || len(sent) < len(sel.Searches) {
				t.Fatalf("searches %v, sent %d", sel.Searches, len(sent))
			}
			// Each shown search was sent, in the order shown; the sync
			// sends lookups of the filtered source bases and of the groups
			// besides them.
			j := 0
			for i, s := range sel.Searches {
				for j < len(sent) && (s.Base != sent[j].Base || s.Filter != sent[j].Filter.String() || sent[j].Scope != upstream.ScopeSub) {
					j++
				}
				if j == len(sent) {
					t.Fatalf("search %d %+v was not sent", i, s)
				}
				j++
			}
			if !slices.Equal(sel.Groups, tc.want.Groups) || !slices.Equal(sel.AnyGroups, tc.want.AnyGroups) || sel.Nested != tc.want.Nested ||
				!slices.Equal(sel.Conditions, tc.want.Conditions) || sel.Exclude != tc.want.Exclude || sel.DisabledExcluded != tc.want.DisabledExcluded {
				t.Errorf("selection %+v, want %+v", sel, tc.want)
			}
			if tc.name == "source_filter" && (len(sel.Sources) != 2 || sel.Sources[0].Filter != "" || sel.Sources[1].Filter != "(department=Sales)") {
				t.Errorf("sources %+v", sel.Sources)
			}
		})
	}
}

// TestSelection_Via covers how one account is included (SPEC §32.9).
func TestSelection_Via(t *testing.T) {
	const (
		branch = "OU=Branch,DC=test,DC=aldap"
		office = "OU=Office,DC=test,DC=aldap"
		inOff  = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"
		inBr   = "CN=Bob Brown,OU=Branch,DC=test,DC=aldap"
	)
	cases := []struct {
		name       string
		mut        func(p *config.Profile)
		dn         string
		via, extra string
	}{
		{"subtree", func(p *config.Profile) { p.Filter = allUsers }, inOff, ViaSubtree, office},
		{"group", func(p *config.Profile) {
			p.Filter = "(&(objectClass=user)(memberOf=" + staffGroup + "))"
		}, inOff, ViaGroup, staffGroup},
		{"two_groups", func(p *config.Profile) {
			p.Filter = "(&(memberOf=" + staffGroup + ")(memberOf=CN=Other,DC=test,DC=aldap))"
		}, inOff, ViaFilter, ""},
		{"condition", func(p *config.Profile) { p.Filter = "(&(objectClass=user)(department=Sales))" }, inBr, ViaFilter, ""},
		{"source", func(p *config.Profile) {
			p.Filter = "(&(objectClass=user)(memberOf=" + staffGroup + "))"
			p.Bases = []string{office}
			p.Sources = []config.ProfileSource{{Base: branch, Filter: "(department=Sales)"}}
		}, inBr, ViaSource, branch},
		{"group_beside_source", func(p *config.Profile) {
			p.Filter = "(&(objectClass=user)(memberOf=" + staffGroup + "))"
			p.Bases = []string{office}
			p.Sources = []config.ProfileSource{{Base: branch, Filter: "(department=Sales)"}}
		}, inOff, ViaGroup, staffGroup},
		{"outside", func(p *config.Profile) { p.Filter = allUsers }, "CN=X,OU=Elsewhere,DC=test,DC=aldap", ViaFilter, ""},
		{"bad_dn", func(p *config.Profile) { p.Filter = allUsers }, "not a dn", ViaFilter, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.mut)
			sel, err := f.d.Selection()
			if err != nil {
				t.Fatal(err)
			}
			if via, extra := sel.Via(tc.dn); via != tc.via || extra != tc.extra {
				t.Errorf("via %q %q, want %q %q", via, extra, tc.via, tc.extra)
			}
		})
	}
}

// TestReplicaUserFields covers the fields of a person read from the copy
// (SPEC §32.10): in the order asked, names without case, absent ones
// left out, the values copied.
func TestReplicaUserFields(t *testing.T) {
	f := accessFixture(t, false)
	data := f.d.o.Replica.(staticReplica).data
	key := f.key(t, "alice.adams")
	got := ReplicaUserFields(data, key, []string{"MAIL", "telephoneNumber", "displayName"})
	if len(got) != 2 || got[0].Name != "mail" || got[1].Name != "displayName" || len(got[0].Values) != 1 {
		t.Fatalf("fields %+v", got)
	}
	got[0].Values[0] = "changed"
	if again := ReplicaUserFields(data, key, []string{"mail"}); again[0].Values[0] == "changed" {
		t.Fatal("the values must be copies")
	}
	if ReplicaUserFields(data, "no-such-key", []string{"mail"}) != nil || ReplicaUserFields(nil, key, []string{"mail"}) != nil {
		t.Fatal("an unknown account has no fields")
	}
}

// clientBindRec records the binds of the technical login.
type clientBindRec struct{ ok, fail int }

func (r *clientBindRec) ClientBind(profile, _ string, ok bool, _ int, _ time.Time) {
	if profile != "app" {
		return
	}
	if ok {
		r.ok++
	} else {
		r.fail++
	}
}

// TestClientBinds_Recorded covers the record of the technical login
// (SPEC §32.9): its successful and failed binds are recorded, a person's
// bind and an anonymous one are not.
func TestClientBinds_Recorded(t *testing.T) {
	f := newFixture(t, nil)
	rec := &clientBindRec{}
	f.d.o.ClientBinds = rec
	for _, b := range []struct{ name, pw string }{
		{clientDN, clientPW}, {"CN=App, OU=Services, DC=Aldap", clientPW}, {clientDN, "wrong"},
		{"alice.adams@test.aldap", "alice.adams-pass"}, {"alice.adams@test.aldap", "wrong"}, {"", ""},
	} {
		f.d.Bind(context.Background(), &listener.Conn{}, b.name, []byte(b.pw))
	}
	if rec.ok != 2 || rec.fail != 1 {
		t.Fatalf("recorded ok=%d fail=%d, want 2 and 1", rec.ok, rec.fail)
	}
}
