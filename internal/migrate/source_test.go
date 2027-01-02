package migrate

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/ldapfilter"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

const (
	srcBase = "DC=test,DC=aldap"
	srcSvc  = "CN=svc-aldap,CN=Users,DC=test,DC=aldap"
	srcPW   = "svc-aldap-pass"
)

// sourceServer starts the in-memory AD of testdata/ad.ldif and the
// upstream of a [migration] that reads it over StartTLS.
func sourceServer(t *testing.T) (*testdir.Server, *upstream.Upstream, config.Migration) {
	t.Helper()
	dc := testdir.StartFixture(t, testdir.WithoutEntryUUID())
	m := config.DefaultMigration()
	m.URL, m.Kind, m.BindDN, m.BaseDN, m.TLSCAFile = dc.URL(), "ad", srcSvc, srcBase, dc.CAFile(t)
	ucfg := m.Upstream()
	ucfg.Timeouts = config.Timeouts{Connect: config.Duration(time.Second), Bind: config.Duration(2 * time.Second), Search: config.Duration(5 * time.Second)}
	up, err := upstream.New("migration", ucfg, srcPW, upstream.Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(up.Close)
	return dc, up, m
}

// sourceOf builds the Source of a [migration].
func sourceOf(t *testing.T, s Searcher, m config.Migration) *Source {
	t.Helper()
	users, groups := m.Filters()
	uf, err := ldapfilter.Parse(users)
	if err != nil {
		t.Fatal(err)
	}
	gf, err := ldapfilter.Parse(groups)
	if err != nil {
		t.Fatal(err)
	}
	return &Source{Server: s, URL: m.URL, Kind: m.Kind, BaseDN: m.BaseDN, Users: uf, Groups: gf, KeepTree: m.KeepTree, Map: m.Map}
}

// use makes src the server of the imports of f.
func (f *fixture) use(src *Source) *Source {
	f.im.Source = func() *Source { return src }
	return src
}

// applyLDAP checks the server and applies the check.
func (f *fixture) applyLDAP(t *testing.T) *Report {
	t.Helper()
	ctx := context.Background()
	res, err := f.im.Check(ctx, nil, Options{Format: FormatLDAP}, "admin")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	out, err := f.im.Apply(ctx, nil, Options{Format: FormatLDAP}, "admin", res.Confirm)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return out.Report
}

// TestSource_AD covers TESTING 120 and 121 against the in-memory AD: the
// tree, the users without computers, the groups with nested membership
// and the disabled state are moved; a second import changes the same
// entries; the server only gets binds of the reader and searches.
func TestSource_AD(t *testing.T) {
	dc, up, m := sourceServer(t)
	m.Map = map[string]string{"userPrincipalName": "description"}
	f := newFixture(t)
	f.use(sourceOf(t, up, m))
	dc.ResetCalls()

	rep := f.applyLDAP(t)
	if rep.Format != FormatLDAP || rep.Users.Create != 25 || rep.Users.Skip != 0 || rep.Groups.Create < 4 {
		t.Fatalf("counts: users %+v groups %+v units %+v skipped %+v", rep.Users, rep.Groups, rep.Units, rep.Skipped)
	}
	us := f.users(t)
	alice, carol := us["alice.adams"], us["carol.clark"]
	if alice.DN != "uid=alice.adams,ou=Office,dc=example,dc=org" || alice.Disabled || !carol.Disabled || alice.DepartmentNumber != "IT" {
		t.Errorf("users: %+v %+v", alice, carol)
	}
	if alice.Description != "alice.adams@test.aldap" {
		t.Errorf("[migration.map] userPrincipalName → description: %q", alice.Description)
	}
	if src := f.d.SourceOf(alice.ID); !guidForm(src) {
		t.Errorf("source identifier %q is not the objectGUID", src)
	}
	managers := f.group(t, "Managers")
	nested := slices.ContainsFunc(managers.Members, func(m directory.Ref) bool { return m.Kind == directory.KindGroup })
	if !nested {
		t.Errorf("nested membership: %+v", managers.Members)
	}
	evs := f.ev.take()
	schematest.CheckEvents(t, evs...)
	var imp *events.Event
	for i := range evs {
		if evs[i].Event == events.DirImport {
			imp = &evs[i]
		}
	}
	if imp == nil || imp.Data["format"] != FormatLDAP {
		t.Fatalf("dir_import: %+v", imp)
	}

	again := f.applyLDAP(t)
	if again.Users.Unchanged != 25 || again.Users.Create != 0 || again.Groups.Create != 0 || again.Units.Create != 0 {
		t.Errorf("repeat: users %+v groups %+v units %+v", again.Users, again.Groups, again.Units)
	}
	calls := dc.Calls()
	if calls.Others != 0 || calls.UserBinds() != 0 || calls.Searches == 0 {
		t.Errorf("requests to the server: %+v (only the reader's binds and searches)", calls)
	}
}

// TestSource_Refusals: no server, a file or options with the server, a
// server that does not answer, a confirmation of another server, and the
// unit of keep_tree = false.
func TestSource_Refusals(t *testing.T) {
	dc, up, m := sourceServer(t)
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.im.Check(ctx, nil, Options{Format: FormatLDAP}, "admin"); !errors.Is(err, ErrNoSource) {
		t.Fatalf("no source: %v", err)
	}
	f.use(sourceOf(t, up, m))
	for _, tt := range []struct {
		data []byte
		o    Options
	}{
		{[]byte("dn: ou=x,dc=example,dc=org\n"), Options{Format: FormatLDAP}},
		{nil, Options{Format: FormatLDAP, Unit: "x"}},
		{nil, Options{Format: FormatLDAP, BaseDN: "dc=example,dc=org"}},
	} {
		if _, err := f.im.Check(ctx, tt.data, tt.o, "admin"); !errors.Is(err, ErrSourceOptions) {
			t.Errorf("%+v: %v", tt.o, err)
		}
	}
	res, err := f.im.Check(ctx, nil, Options{Format: FormatLDAP}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// A confirmation binds the server and what is read from it.
	other := *f.im.Source()
	other.BaseDN = "OU=Office," + srcBase
	f.use(&other)
	if _, err := f.im.Apply(ctx, nil, Options{Format: FormatLDAP}, "admin", res.Confirm); !errors.Is(err, ErrConfirm) {
		t.Errorf("a confirmation of another base: %v", err)
	}
	if n := len(f.users(t)); n != 0 {
		t.Fatalf("users after a refused apply: %d", n)
	}

	// keep_tree = false: every user and group into one unit.
	target, err := f.d.CreateOU(directory.OUInput{Name: sp("moved"), Parent: sp("")}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	m.KeepTree = false
	src := f.use(sourceOf(t, up, m))
	src.TargetUnit = func() (string, error) { return "", directory.ErrNotFound }
	if _, err := f.im.Check(ctx, nil, Options{Format: FormatLDAP}, "admin"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("no target unit: %v", err)
	}
	src.TargetUnit = func() (string, error) { return target.ID, nil }
	rep := f.applyLDAP(t)
	if rep.Units.Create != 0 || rep.Users.Create != 25 {
		t.Errorf("into one unit: units %+v users %+v", rep.Units, rep.Users)
	}
	if u := f.users(t)["alice.adams"]; u.Parent != target.ID {
		t.Errorf("alice.adams is in %s, want the target unit", u.DN)
	}

	dc.Kill()
	if _, err := f.im.Check(ctx, nil, Options{Format: FormatLDAP}, "admin"); !errors.Is(err, ErrSource) {
		t.Errorf("server down: %v", err)
	}
}

// rangedServer answers the first search with the values of member in
// parts, as AD does above its MaxValRange.
type rangedServer struct {
	parts [][]string
	gap   bool // the server forgets a part
	calls int
}

func (s *rangedServer) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	s.calls++
	part := func(i int) (string, []string) {
		lo := 2 * i
		hi := strconv.Itoa(lo + len(s.parts[i]) - 1)
		if i == len(s.parts)-1 {
			hi = "*"
		}
		return "member;range=" + strconv.Itoa(lo) + "-" + hi, s.parts[i]
	}
	if req.Scope == upstream.ScopeBase {
		i := 1
		for ; i < len(s.parts); i++ {
			if strings.HasSuffix(req.Attrs[0], "="+strconv.Itoa(2*i)+"-*") {
				break
			}
		}
		if s.gap || i == len(s.parts) {
			return &upstream.Result{Entries: []upstream.Entry{{DN: req.Base, Attrs: map[string][]string{}}}}, nil
		}
		n, v := part(i)
		return &upstream.Result{Entries: []upstream.Entry{{DN: req.Base, Attrs: map[string][]string{n: v}}}}, nil
	}
	if req.Filter.Attr == "objectClass" && req.Filter.Value == "organizationalUnit" || req.Filter.Kind != ldapfilter.Equality {
		return &upstream.Result{}, nil
	}
	n, v := part(0)
	return &upstream.Result{Entries: []upstream.Entry{{DN: "cn=big,dc=example,dc=org", Attrs: map[string][]string{
		"objectclass": {"top", "group"}, "cn": {"big"}, n: v}}}}, nil
}

// TestSource_Ranges: the values of a large attribute of AD come in parts
// and are read whole; a part that does not come is a failure of the
// server, not a shorter group.
func TestSource_Ranges(t *testing.T) {
	ctx := context.Background()
	s := &rangedServer{parts: [][]string{{"cn=a", "cn=b"}, {"cn=c", "cn=d"}, {"cn=e"}}}
	src := &Source{Server: s, BaseDN: "dc=example,dc=org", Users: &ldapfilter.Filter{Kind: ldapfilter.Present, Attr: "uid"},
		Groups: &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: "objectClass", Value: "group"}, KeepTree: true,
		Map: map[string]string{"cn": "cn"}}
	recs, err := src.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || !slices.Equal(recs[0].Values("member"), []string{"cn=a", "cn=b", "cn=c", "cn=d", "cn=e"}) || s.calls != 5 {
		t.Fatalf("records %d, member %v, calls %d", len(recs), recs[0].Values("member"), s.calls)
	}
	s.gap = true
	if _, err := src.Read(ctx); !errors.Is(err, ErrSource) {
		t.Errorf("a missing part: %v", err)
	}
	for _, n := range []string{"member;range=", "member;range=1", "member;range=x-2", "member;range=3-1", "member;range=-1-*", "member;range=0-y"} {
		if _, _, _, ok := ranged(n); ok {
			t.Errorf("%q parses", n)
		}
	}
}

// TestRecord_Rename: [migration.map] moves the values of an attribute in
// place of the values of the field.
func TestRecord_Rename(t *testing.T) {
	r := newRecord(0, "uid=a,dc=example,dc=org")
	for _, kv := range [][2]string{{"departmentNumber", "7"}, {"title", "old"}, {"employeeType", "staff"}} {
		if err := r.add(kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	r.rename("departmentNumber", "title")
	r.rename("employeeType", "businessCategory")
	r.rename("missing", "description")
	if r.Has("departmentNumber") || r.First("title") != "7" || r.First("businessCategory") != "staff" || r.Has("description") {
		t.Errorf("after rename: %v", r.names())
	}
}
