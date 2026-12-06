package vdir

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// recorder wraps an upstream and records every search request it is sent.
type recorder struct {
	Searcher
	mu   sync.Mutex
	reqs []string
}

func (r *recorder) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	f := "<nil>"
	if req.Filter != nil {
		f = req.Filter.String()
	}
	line := fmt.Sprintf("%s|%d|%s|%s|%d", req.Base, req.Scope, f, strings.Join(req.Attrs, ","), req.SizeLimit)
	r.mu.Lock()
	r.reqs = append(r.reqs, line)
	r.mu.Unlock()
	return r.Searcher.Search(ctx, req)
}

// take returns the recorded requests sorted (searches over several bases
// run in parallel) and resets the record.
func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.reqs
	r.reqs = nil
	sort.Strings(out)
	return out
}

type recFixture struct {
	*fixture
	rec  *recorder
	ucfg *config.Upstream
}

// newRecFixture is newFixture with the upstream behind a recorder; entries
// are added to the test directory (default: noMailUser).
func newRecFixture(t *testing.T, kind string, mut func(p *config.Profile), entries ...*testdir.Entry) *recFixture {
	t.Helper()
	if len(entries) == 0 {
		entries = []*testdir.Entry{noMailUser()}
	}
	dc := testdir.StartFixture(t, testdir.WithEntries(entries...))
	ucfg := config.DefaultUpstream()
	ucfg.Kind = kind
	ucfg.Servers = []string{dc.URL()}
	ucfg.BindDN = svcDN
	ucfg.BaseDN = "DC=test,DC=aldap"
	ucfg.AuditServiceAccount = false
	ucfg.Timeouts = config.Timeouts{Connect: config.Duration(time.Second), Bind: config.Duration(2 * time.Second), Search: config.Duration(5 * time.Second)}
	up, err := upstream.New("ad-test", ucfg, svcPW, upstream.Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(up.Close)
	p := baseProfile()
	if mut != nil {
		mut(p)
	}
	rules, err := profile.Compile("virola", p, ucfg, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{Searcher: up}
	ev := &sink{}
	d := New(rules, rec, Options{Logger: slog.New(slog.DiscardHandler), Events: ev, Version: "test", StartTLS: true, MaxPagingStates: 2,
		Guard: testGuard(t, ev, nil), Sleep: func(context.Context, time.Duration) {}})
	t.Cleanup(func() { ev.check(t) })
	return &recFixture{fixture: &fixture{dc: dc, up: up, d: d, ev: ev, cfg: p}, rec: rec, ucfg: ucfg}
}

// goldenScenarios drive every path that sends a user, group, bind or
// replica search to the upstream, over profiles without sources.
func goldenScenarios(t *testing.T) []string {
	t.Helper()
	groups := func(p *config.Profile) {
		p.Groups = map[string]config.Group{
			"virola-users": {Description: "All", ObjectClass: "groupOfNames"},
			"staff":        {ObjectClass: "groupOfNames", Members: config.GroupMembers{ADGroups: []string{staffGroup}}},
			"named": {ObjectClass: "groupOfNames", Members: config.GroupMembers{Include: []string{"alice.adams@test.aldap", "bob.brown",
				"CN=Carol Clark,OU=Office,DC=test,DC=aldap"}}},
			"branch": {ObjectClass: "groupOfNames", Members: config.GroupMembers{Bases: []string{"OU=Branch,DC=test,DC=aldap"}, Filter: "(sn=*)"}},
		}
		p.UserBind.RequireMembership = true
	}
	configs := []struct {
		name string
		kind string
		mut  func(p *config.Profile)
	}{
		{"ad-two-bases", "ad", groups},
		{"ad-exclude-nested", "ad", func(p *config.Profile) {
			groups(p)
			p.Bases = []string{"DC=test,DC=aldap", "OU=Office,DC=test,DC=aldap"}
			p.ExcludeFilter = "(department=Sales)"
			p.NestedGroups = true
		}},
		{"generic", "generic", func(p *config.Profile) {
			groups(p)
			p.NestedGroups = true
		}},
		// Group bases wider than the profile bases and outside them: they
		// select as before, wherever they lie.
		{"ad-group-bases", "ad", func(p *config.Profile) {
			groups(p)
			p.Groups["wide"] = config.Group{ObjectClass: "groupOfNames", Members: config.GroupMembers{Bases: []string{"DC=test,DC=aldap"}, Filter: "(sn=*)"}}
			p.Groups["outside"] = config.Group{ObjectClass: "groupOfNames", Members: config.GroupMembers{Bases: []string{"CN=Users,DC=test,DC=aldap"}}}
		}},
	}
	var out []string
	for _, cfg := range configs {
		f := newRecFixture(t, cfg.kind, cfg.mut)
		step := func(name string, run func()) {
			run()
			for _, l := range f.rec.take() {
				out = append(out, cfg.name+" "+name+" "+l)
			}
		}
		c := boundConn("192.0.2.10")
		step("search-sub-all", func() { f.searchFrom(t, c, usersDN, listener.ScopeSub, "(objectClass=*)") })
		step("search-one-attrs", func() { f.searchFrom(t, c, usersDN, listener.ScopeOne, "(sn=A*)", "cn", "mail") })
		step("search-vb-sub", func() { f.searchFrom(t, c, vb, listener.ScopeSub, "(|(uid=alice.adams)(mail=b*))", "uid") })
		step("read-user", func() { f.searchFrom(t, c, "cn=alice.adams,"+usersDN, listener.ScopeBase, "(objectClass=*)", "mail") })
		step("search-memberof", func() { f.searchFrom(t, c, usersDN, listener.ScopeSub, "(objectClass=*)", "memberOf") })
		step("search-groups", func() { f.searchFrom(t, c, groupsDN, listener.ScopeSub, "(objectClass=*)") })
		step("bind-virtual-dn", func() { f.bind(t, testConn("192.0.2.11"), "cn=alice.adams,"+usersDN, "alice.adams-pass") })
		step("bind-upn", func() { f.bind(t, testConn("192.0.2.12"), "bob.brown@test.aldap", "bob.brown-pass") })
		step("replica", func() {
			if _, _, err := f.d.SyncReplica(context.Background()); err != nil {
				t.Fatalf("%s: replica: %v", cfg.name, err)
			}
		})
		step("test-endpoint", func() {
			r := f.d.Test(context.Background(), TestRequest{Base: usersDN, Scope: listener.ScopeSub, Filter: "(cn=A*)"})
			out = append(out, cfg.name+" test-endpoint upstream_filter "+r.UpstreamFilter)
		})
	}
	return out
}

// TestUpstreamRequestsGolden: for profiles without sources the requests
// sent to the upstream are byte for byte those of the state before
// profile.<name>.sources existed (ТЗ 2.5.2). ALDAP_UPDATE_GOLDEN=1
// rewrites the file; it was recorded on that state and must not change.
func TestUpstreamRequestsGolden(t *testing.T) {
	got := strings.Join(goldenScenarios(t), "\n") + "\n"
	path := filepath.Join("testdata", "upstream_requests.golden")
	if os.Getenv("ALDAP_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := 0; i < max(len(gl), len(wl)); i++ {
			var g, w string
			if i < len(gl) {
				g = gl[i]
			}
			if i < len(wl) {
				w = wl[i]
			}
			if g != w {
				t.Fatalf("line %d differs:\n got: %s\nwant: %s", i+1, g, w)
			}
		}
	}
}
