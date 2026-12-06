package profile

import (
	"errors"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
)

const (
	hdFilter = "(memberOf:1.2.840.113556.1.4.1941:=CN=Helpdesk,CN=Users,DC=test,DC=aldap)"
	adFilter = "(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
)

func sourcesProfile() *config.Profile {
	p := testProfile()
	p.Bases = []string{"OU=Office,DC=test,DC=aldap"}
	p.Sources = []config.ProfileSource{
		{Base: "OU=Branch,DC=test,DC=aldap"},
		{Base: "CN=Users,DC=test,DC=aldap", Filter: hdFilter},
	}
	return p
}

// TestRestrict_Sources: bases come first, then sources in order; every
// source gets f AND profile filter AND its own filter AND NOT exclude.
func TestRestrict_Sources(t *testing.T) {
	t.Parallel()
	r := compile(t, sourcesProfile(), "pw")
	if got := strings.Join(r.Bases(), ";"); got != "OU=Office,DC=test,DC=aldap;OU=Branch,DC=test,DC=aldap;CN=Users,DC=test,DC=aldap" {
		t.Fatalf("Bases = %s", got)
	}
	if n := len(r.Sources()); n != 3 || r.Sources()[0].Filter != nil || r.Sources()[1].Filter != nil || r.Sources()[2].Filter == nil {
		t.Fatalf("Sources = %+v", r.Sources())
	}
	client, err := ldapfilter.Parse("(|(sn=a*)(sn=b*))")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		i    int
		f    *ldapfilter.Filter
		want string
	}{
		{0, nil, "(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(sAMAccountName=svc-*)))"},
		{1, client, "(&(|(sn=a*)(sn=b*))(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(sAMAccountName=svc-*)))"},
		{2, nil, "(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))" + hdFilter + "(!(sAMAccountName=svc-*)))"},
		{2, client, "(&(|(sn=a*)(sn=b*))(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))" + hdFilter + "(!(sAMAccountName=svc-*)))"},
		{2, ldapfilter.True(), "(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))" + hdFilter + "(!(sAMAccountName=svc-*)))"},
	}
	for _, c := range cases {
		got, err := r.Restrict(c.i, c.f)
		if err != nil {
			t.Fatalf("Restrict(%d): %v", c.i, err)
		}
		if got.String() != c.want {
			t.Errorf("Restrict(%d, %v)\n got %s\nwant %s", c.i, c.f, got, c.want)
		}
	}
	// Neither the client filter nor the compiled filters are modified.
	if client.String() != "(|(sn=a*)(sn=b*))" || r.Sources()[2].Filter.String() != hdFilter {
		t.Errorf("inputs modified: %s %s", client, r.Sources()[2].Filter)
	}
	// A client filter cannot widen the result: an absolute-false or an OR
	// stays a child of the AND.
	got, _ := r.Restrict(2, ldapfilter.False())
	if got.Kind != ldapfilter.And || got.Children[0].String() != "(|)" {
		t.Errorf("false client filter: %s", got)
	}
}

// TestRestrict_NoSource: an index outside the sources is an error and no
// filter (closed failure, ТЗ 2.5.3).
func TestRestrict_NoSource(t *testing.T) {
	t.Parallel()
	r := compile(t, sourcesProfile(), "pw")
	for _, i := range []int{-1, 3, 100} {
		f, err := r.Restrict(i, nil)
		if !errors.Is(err, ErrNoSource) || f != nil {
			t.Errorf("Restrict(%d) = %v, %v", i, f, err)
		}
	}
}

// TestRestrict_WithoutSources: a profile with bases only yields exactly
// the filter of the state before sources (f AND filter AND NOT exclude).
func TestRestrict_WithoutSources(t *testing.T) {
	t.Parallel()
	p := testProfile()
	p.ExcludeFilter = ""
	r := compile(t, p, "pw")
	for i := range r.Sources() {
		got, err := r.Restrict(i, nil)
		if err != nil || got.String() != adFilter {
			t.Errorf("Restrict(%d) = %v, %v", i, got, err)
		}
	}
}

// TestCompile_Sources: what the validator refuses is refused by Compile as
// well, so a profile compiled without validation never searches a source
// without its filter.
func TestCompile_Sources(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		mut  func(p *config.Profile)
		want string
	}{
		{"filtered source under a base", func(p *config.Profile) {
			p.Bases = []string{"DC=test,DC=aldap"}
		}, "overlap"},
		{"base under a filtered source", func(p *config.Profile) {
			p.Bases = []string{"OU=Helpdesk,CN=Users,DC=test,DC=aldap"}
		}, "overlap"},
		{"same subtree filtered and not", func(p *config.Profile) {
			p.Sources = append(p.Sources, config.ProfileSource{Base: "cn=users,dc=test,dc=aldap"})
		}, "overlap"},
		{"bad base", func(p *config.Profile) {
			p.Sources[1].Base = "not a dn"
		}, "sources[1].base"},
		{"root base", func(p *config.Profile) {
			p.Sources[0].Base = ""
		}, "sources[0].base"},
		{"bad filter", func(p *config.Profile) {
			p.Sources[1].Filter = "(sn=a"
		}, "sources[1].filter"},
		{"base over a filtered source, OID types", func(p *config.Profile) {
			p.Bases = []string{"0.9.2342.19200300.100.1.25=test,0.9.2342.19200300.100.1.25=aldap"}
		}, "overlap"},
		{"filtered source spelled with long names", func(p *config.Profile) {
			p.Bases = []string{"OU=Helpdesk,commonName=USERS,domainComponent=test,DC=aldap"}
		}, "overlap"},
		{"hex value in a base", func(p *config.Profile) {
			p.Bases = []string{"OU=#04064f6666696365,DC=test,DC=aldap"}
		}, "#hex"},
		{"hex value in a filtered source", func(p *config.Profile) {
			p.Sources[1].Base = "CN=#04055573657273,DC=test,DC=aldap"
		}, "#hex"},
		{"hex value in a group base", func(p *config.Profile) {
			p.Groups = map[string]config.Group{"wide": {Members: config.GroupMembers{Bases: []string{"DC=#040474657374,DC=aldap"}}}}
		}, "groups.wide.members.bases[0]"},
		{"filter over the limits", func(p *config.Profile) {
			p.Limits.MaxFilterDepth = 2
			p.Sources[1].Filter = "(&(!(!(sn=a)))(cn=b))"
		}, "sources[1].filter"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := sourcesProfile()
			c.mut(p)
			_, err := Compile("virola", p, &config.Upstream{Kind: "ad"}, Options{ClientPassword: "pw", Argon2: fastArgon})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	// Nested subtrees without filters stay allowed (as bases always were).
	p := sourcesProfile()
	p.Sources = []config.ProfileSource{{Base: "DC=test,DC=aldap"}}
	if _, err := Compile("virola", p, &config.Upstream{Kind: "ad"}, Options{ClientPassword: "pw", Argon2: fastArgon}); err != nil {
		t.Fatalf("nested unfiltered: %v", err)
	}
}

// TestOutside: the mandatory filter outside every filtered source is the
// filter of a source without one (profile filter AND NOT exclude).
func TestOutside(t *testing.T) {
	t.Parallel()
	r := compile(t, sourcesProfile(), "pw")
	plain, err := r.Restrict(0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Outside(nil).String(); got != plain.String() {
		t.Errorf("Outside(nil) = %s, want %s", got, plain)
	}
	f, err := ldapfilter.Parse("(sn=*)")
	if err != nil {
		t.Fatal(err)
	}
	want := "(&(sn=*)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(sAMAccountName=svc-*)))"
	if got := r.Outside(f).String(); got != want || strings.Contains(got, "Helpdesk") || f.String() != "(sn=*)" {
		t.Errorf("Outside(sn=*) = %s", got)
	}
}
