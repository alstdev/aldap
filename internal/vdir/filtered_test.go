package vdir

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// ignorableUpstream reads a search base as a directory that gives no
// weight to the soft hyphen, the zero-width space and the BOM does (RFC
// 4518 section 2.2 maps them to nothing); the entries it returns keep the stored
// spelling of their DNs.
type ignorableUpstream struct{ Searcher }

var ignorableChars = strings.NewReplacer("\u00ad", "", "\u200b", "", "\ufeff", "")

func (s ignorableUpstream) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	req.Base = ignorableChars.Replace(req.Base)
	return s.Searcher.Search(ctx, req)
}

// failingReads fails the base reads of filtered sources (no attribute)
// while fail is set.
type failingReads struct {
	Searcher
	mu   sync.Mutex
	fail bool
}

func (s *failingReads) set(fail bool) {
	s.mu.Lock()
	s.fail = fail
	s.mu.Unlock()
}

func (s *failingReads) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	s.mu.Lock()
	fail := s.fail
	s.mu.Unlock()
	if fail && req.Scope == upstream.ScopeBase && slices.Equal(req.Attrs, []string{"1.1"}) {
		return nil, errors.New("connection reset")
	}
	return s.Searcher.Search(ctx, req)
}

// directoryOver builds a directory of profile p over up (wrapping the
// fixture's upstream) with the clock now.
func (f *recFixture) directoryOver(t *testing.T, p *config.Profile, up Searcher, now func() time.Time) *fixture {
	t.Helper()
	rules, err := profile.Compile("virola", p, f.ucfg, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	ev := &sink{}
	d := New(rules, up, Options{Logger: slog.New(slog.DiscardHandler), Events: ev, Version: "test", StartTLS: true, MaxPagingStates: 2,
		Guard: testGuard(t, ev, nil), Sleep: func(context.Context, time.Duration) {}, Now: now})
	return &fixture{dc: f.dc, up: f.up, d: d, ev: ev, cfg: p}
}

// TestSources_IgnorableSpelling: a filtered source whose base carries a
// character the directory ignores selects what the usual spelling does,
// users and groups alike: entries are placed by the directory's own
// spelling of the base as well (Stage 16 re-audit V3; group bases showed
// users the source filter rejects).
func TestSources_IgnorableSpelling(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	ref := baseProfile()
	withSources(ref)
	want := f.directoryOver(t, ref, ignorableUpstream{f.up}, nil)
	wantUsers, wantGroups := uidsOf(t, want), groupMembers(t, want)
	if !slices.Contains(wantUsers, "hd.direct") || slices.Contains(wantUsers, "out.side") || !slices.Contains(wantGroups["wide"], "hd.direct") {
		t.Fatalf("reference: users %v, groups %v", wantUsers, wantGroups)
	}
	for _, spelled := range []string{
		"CN=Us\u00adERS,DC=test,DC=aldap",
		"CN=\ufeffUsers,DC=test,DC=aldap",
		"CN=Users\u200b,DC=test,DC=aldap",
	} {
		t.Run(fmt.Sprintf("%q", spelled), func(t *testing.T) {
			p := baseProfile()
			withSources(p)
			p.Sources[1].Base = spelled
			d := f.directoryOver(t, p, ignorableUpstream{f.up}, nil)
			if got := uidsOf(t, d); strings.Join(got, ",") != strings.Join(wantUsers, ",") {
				t.Errorf("users %v, want %v", got, wantUsers)
			}
			if got := groupMembers(t, d); fmt.Sprint(got) != fmt.Sprint(wantGroups) {
				t.Errorf("groups %v, want %v", got, wantGroups)
			}
			_, es := d.search(t, groupsDN, listener.ScopeSub, "(objectClass=*)", "member")
			if l := leaks(es, hiddenNames...); l != "" {
				t.Error(l)
			}
		})
	}
}

// TestSources_IgnorableSuffix: a filtered source whose parent is spelled
// with an ignored character, next to an unfiltered source that holds it
// for the directory: the unfiltered search returns the filtered subtree,
// and its entries there are dropped by the directory's spelling, so the
// users the source filter rejects never show (Stage 16 re-audit V3).
func TestSources_IgnorableSuffix(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	p := baseProfile()
	withSources(p)
	p.Groups = nil
	p.Sources = []config.ProfileSource{{Base: "DC=test,DC=aldap"}, {Base: "CN=Users,DC=te\u00adst,DC=aldap", Filter: hdFilter}}
	d := f.directoryOver(t, p, ignorableUpstream{f.up}, nil)
	_, es := d.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid", "mail")
	got := uids(es)
	for _, w := range []string{"hd.direct", "hd.nested", "alice.adams", "bob.brown"} {
		if !slices.Contains(got, w) {
			t.Errorf("users lack %s: %v", w, got)
		}
	}
	if l := leaks(es, hiddenNames...); l != "" {
		t.Errorf("users: %s (%v)", l, got)
	}
	for _, n := range []string{`TEST\out.side`, "out.side@test.aldap"} {
		if res := d.d.Bind(context.Background(), testConn("192.0.2.50"), n, []byte("out.side-pass")); res.Code == 0 {
			t.Errorf("%s passed require_membership", n)
		}
	}
	if res := d.d.Bind(context.Background(), testConn("192.0.2.51"), `TEST\hd.direct`, []byte("hd.direct-pass")); res.Code != 0 {
		t.Errorf("hd.direct: %+v %+v", res, d.ev.last("bind_fail"))
	}
}

// TestSources_FilteredReadFails: a search is refused while the directory's
// spelling of a filtered source base has never been read; once read, a
// failed re-read keeps it (a cache serving stale results keeps working).
func TestSources_FilteredReadFails(t *testing.T) {
	f := newRecFixture(t, "ad", withSources, sourcesEntries()...)
	p := baseProfile()
	withSources(p)
	up := &failingReads{Searcher: f.up}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	d := f.directoryOver(t, p, up, clock)

	up.set(true)
	res, es := d.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid")
	if res.Code == 0 || len(es) != 0 {
		t.Fatalf("search without the base read = %+v, %d entries", res, len(es))
	}
	up.set(false)
	if _, es := d.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid"); !slices.Contains(uids(es), "hd.direct") {
		t.Fatalf("search after the base read: %v", uids(es))
	}
	up.set(true)
	mu.Lock()
	now = now.Add(filteredTTL + time.Minute)
	mu.Unlock()
	res, es = d.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid")
	if res.Code != 0 || !slices.Contains(uids(es), "hd.direct") || slices.Contains(uids(es), "out.side") {
		t.Fatalf("search with a failed re-read = %+v, %v", res, uids(es))
	}
}

// TestSources_NoFilteredNoRead: without a filtered source no base read is
// made (profiles without sources send what they sent before).
func TestSources_NoFilteredNoRead(t *testing.T) {
	f := newRecFixture(t, "ad", func(p *config.Profile) {
		withSources(p)
		p.Sources[1].Filter = ""
		p.Groups = nil
	}, sourcesEntries()...)
	f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid")
	for _, l := range f.rec.take() {
		if strings.Contains(l, "|1.1|") {
			t.Errorf("base read without a filtered source: %s", l)
		}
	}
}
