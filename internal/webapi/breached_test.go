package webapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/web/core"
)

// sampleBreached is a state of two lists by link; the second one failed.
func sampleBreached() api.BreachedStatus {
	at := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	return api.BreachedStatus{Entries: 141033, Refresh: "168h0m0s", MaxEntries: 100000, File: &api.BreachedFile{Entries: 12, Size: 240},
		Sources: []api.BreachedSource{
			{Index: 1, Host: "lists.example.org", LastSuccess: &at, LastAttempt: &at, Entries: 141021, Size: 46 << 20},
			{Index: 2, Host: "mirror.example.org", LastAttempt: &at, Error: "tls"},
		}, Stale: true}
}

// TestBreached_Calls: only the role admin reads the state of the lists
// (SPEC §42.1) and downloads them now, without a fresh code, audited with
// admin_action breached_update; console_read_only refuses the download;
// without a link the answer is not_found (SPEC §31.8).
func TestBreached_Calls(t *testing.T) {
	p := &fakePanel{breached: sampleBreached()}
	e, dir := dirEnv(t, withPanel(p), withMode("vault"))
	alice := e.sessionOf(dir.admins["k-alice"])
	carol := &fakeAdmin{key: "k-viewer", name: "the-viewer", role: viewer, secret: aliceSecret, enrolled: true}
	dir.add(carol)
	viewerSession := e.sessionOf(carol)

	if r := e.as(viewerSession, "GET", "breached", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Errorf("the lists to the role viewer: %d %s", r.status, r.body)
	}
	r := e.as(alice, "GET", "breached", nil)
	var got api.BreachedStatus
	if r.status != http.StatusOK || json.Unmarshal(r.body, &got) != nil || len(got.Sources) != 2 || got.Sources[1].Error != "tls" || !got.Stale {
		t.Fatalf("GET breached: %d %s", r.status, r.body)
	}
	if r := e.as(viewerSession, "POST", "breached/update", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Errorf("update as viewer: %d %s", r.status, r.body)
	}

	// An old 2FA check does not matter: the download is not sensitive.
	e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
	p.reset()
	r = e.as(alice, "POST", "breached/update", nil)
	if r.status != http.StatusAccepted || !strings.Contains(string(r.body), `"host":"mirror.example.org"`) {
		t.Fatalf("update: %d %s", r.status, r.body)
	}
	if !slices.Contains(p.noted(), "breached_update") {
		t.Errorf("the core was not asked: %v", p.noted())
	}
	var audited []events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionBreachedUpdate {
			audited = append(audited, ev)
		}
	}
	if len(audited) != 1 || audited[0].Data["target"] != "" || audited[0].Data["by"] != "alice" {
		t.Fatalf("admin_action: %+v", audited)
	}

	// Without a link the core has nothing to download.
	p.err = fmt.Errorf("%w: no link in breached_urls", api.ErrNotFound)
	if r := e.as(alice, "POST", "breached/update", nil); r.status != http.StatusNotFound || r.code() != "not_found" {
		t.Errorf("update without a link: %d %s", r.status, r.body)
	}
	p.err = nil

	// The console only shows: the download is refused before the core is
	// asked, and nothing is audited.
	p.mu.Lock()
	p.readOnly = true
	p.mu.Unlock()
	p.reset()
	before := e.ev.count(events.AdminAction, "")
	r = e.as(alice, "POST", "breached/update", nil)
	if r.status != http.StatusForbidden || r.code() != "not_allowed" || !strings.Contains(string(r.body), "console_read_only") {
		t.Errorf("update with console_read_only: %d %s", r.status, r.body)
	}
	if slices.Contains(p.noted(), "breached_update") || e.ev.count(events.AdminAction, "") != before {
		t.Errorf("a refused download ran or was audited: %v", p.noted())
	}
	if r := e.as(alice, "GET", "breached", nil); r.status != http.StatusOK {
		t.Errorf("reading with console_read_only: %d %s", r.status, r.body)
	}
}

// TestBreached_Proxy: without own passwords there are no lists: the calls
// answer not_vault and the core is not asked; the overview has no state
// of the lists.
func TestBreached_Proxy(t *testing.T) {
	p := &fakePanel{breached: sampleBreached()}
	e, dir := dirEnv(t, withPanel(p))
	alice := e.sessionOf(dir.admins["k-alice"])
	for _, rt := range [][2]string{{"GET", "breached"}, {"POST", "breached/update"}} {
		p.reset()
		if r := e.as(alice, rt[0], rt[1], nil); r.status != http.StatusConflict || r.code() != "not_vault" {
			t.Errorf("%s %s: %d %s", rt[0], rt[1], r.status, r.body)
		}
		if len(p.noted()) != 0 {
			t.Errorf("%s %s asked the core: %v", rt[0], rt[1], p.noted())
		}
	}
	if r := e.as(alice, "GET", "overview", nil); r.status != http.StatusOK || strings.Contains(string(r.body), `"breached"`) {
		t.Errorf("overview in proxy: %d %s", r.status, r.body)
	}
}

// TestBreached_Overview: with own passwords the overview carries the state
// of the lists, so that it warns about a stale one.
func TestBreached_Overview(t *testing.T) {
	p := &fakePanel{breached: sampleBreached()}
	e, dir := dirEnv(t, withPanel(p), withMode("standalone"))
	r := e.as(e.sessionOf(dir.admins["k-alice"]), "GET", "overview", nil)
	var ov Overview
	if r.status != http.StatusOK || json.Unmarshal(r.body, &ov) != nil {
		t.Fatalf("overview: %d %s", r.status, r.body)
	}
	if ov.Breached == nil || !ov.Breached.Stale || len(ov.Breached.Sources) != 2 {
		t.Errorf("overview: %+v", ov.Breached)
	}
}

// TestWebClient_BreachedContract runs the client of the console against
// the calls of the lists: every field of the state arrives, and «Download
// now» reaches the core.
func TestWebClient_BreachedContract(t *testing.T) {
	t.Parallel()
	p := &fakePanel{}
	n := 0
	fill(reflect.ValueOf(&p.breached).Elem(), &n)
	if p.breached.File == nil || len(p.breached.Sources) != 1 || p.breached.Sources[0].LastSuccess == nil || p.breached.Sources[0].Error == "" {
		t.Fatalf("the sample state has empty fields: %+v", p.breached)
	}
	e, dir := dirEnv(t, withPanel(p), withMode("vault"), fromLoopback)
	c := liveClient(t, e, adminToken)
	l := e.sessionOf(dir.admins["k-alice"])
	who := core.Caller{Addr: netip.MustParseAddr(browserIP), Agent: "test", Session: l.Session, CSRF: l.CSRF}
	ctx := context.Background()
	got, err := c.AdminBreached(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	if g, w := generic(t, got), generic(t, p.breached); !reflect.DeepEqual(g, w) {
		t.Fatalf("state differs:\n got %v\nwant %v", g, w)
	}
	ov, err := c.AdminOverview(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	if g, w := generic(t, ov.Breached), generic(t, p.breached); !reflect.DeepEqual(g, w) {
		t.Fatalf("state in the overview differs:\n got %v\nwant %v", g, w)
	}
	p.reset()
	if err := c.AdminBreachedUpdate(ctx, who); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.noted(), "breached_update") {
		t.Fatalf("the core was not asked: %v", p.noted())
	}
}
