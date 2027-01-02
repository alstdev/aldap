package dirstate

import (
	"context"
	"strings"
	"testing"
	"time"

	"aldap/internal/ldapfilter"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// offDir answers a base search with the disabled filter by the set off,
// the way the directory evaluates it; every other search goes to fakeDir.
type offDir struct {
	*fakeDir
	filter *ldapfilter.Filter
	off    map[string]bool
}

func (d *offDir) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	if req.Filter == d.filter {
		if !d.off[strings.ToLower(req.Base)] {
			return &upstream.Result{}, nil
		}
		return &upstream.Result{Entries: []upstream.Entry{{DN: req.Base}}}, nil
	}
	return d.fakeDir.Search(ctx, req)
}

// TestAdmins_GenericDisabledFilter covers TESTING.md 210 for the
// administrators of a generic directory: with include_disabled an account
// the directory matches with disabled_filter is in the selection as
// disabled, so it cannot sign in to the console.
func TestAdmins_GenericDisabledFilter(t *testing.T) {
	t.Parallel()
	const (
		admins = "cn=admins,ou=groups,dc=example,dc=org"
		ann    = "uid=ann,ou=people,dc=example,dc=org"
		ben    = "uid=ben,ou=people,dc=example,dc=org"
	)
	f, err := ldapfilter.Parse("(nsAccountLock=TRUE)")
	if err != nil {
		t.Fatal(err)
	}
	dir := &offDir{fakeDir: &fakeDir{entries: map[string]upstream.Entry{}}, filter: f, off: map[string]bool{ben: true}}
	for _, e := range []upstream.Entry{
		{DN: admins, Attrs: map[string][]string{"objectclass": {"groupOfNames"}, "member": {ann, ben}}},
		{DN: ann, Attrs: map[string][]string{"objectclass": {"inetOrgPerson"}, "entryuuid": {testdir.UUID("ann")}}},
		{DN: ben, Attrs: map[string][]string{"objectclass": {"inetOrgPerson"}, "entryuuid": {testdir.UUID("ben")}}},
	} {
		dir.entries[strings.ToLower(e.DN)] = e
	}
	got, err := AdminSource{Up: dir, Kind: "generic", Disabled: f, IncludeDisabled: true}.Members(context.Background(), []RoleGroup{{"admin", admins}})
	if err != nil || len(got.Admins) != 2 {
		t.Fatalf("members = %+v, %v", got, err)
	}
	now := time.Now()
	for _, a := range got.Admins {
		want := ""
		if a.Account.DN == ben {
			want = ReasonDisabled
		}
		if r := a.Account.Refusal(now, false); r != want {
			t.Errorf("%s: refusal %q, want %q", a.Account.DN, r, want)
		}
	}
	// Without the filter nobody is disabled.
	got, err = AdminSource{Up: dir, Kind: "generic"}.Members(context.Background(), []RoleGroup{{"admin", admins}})
	if err != nil || len(got.Admins) != 2 || got.Admins[0].Account.Refusal(now, false) != "" || got.Admins[1].Account.Refusal(now, false) != "" {
		t.Fatalf("without disabled_filter: %+v, %v", got, err)
	}
}
