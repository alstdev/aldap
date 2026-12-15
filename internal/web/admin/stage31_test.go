package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// TestCompliance_ScheduledBackups: with scheduled copies of the storage
// the item of the backup explains itself (the last copy, none yet, failing
// copies) and the mark of the administrator is not offered.
func TestCompliance_ScheduledBackups(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.now = mockupToday
	last := mockupToday.Add(-26 * time.Hour)
	for _, c := range []struct {
		item core.ComplianceItem
		want string
	}{
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateDone, Scheduled: true, LastBackup: &last}, "Copies are made on a schedule; the last one on 13 Dec 2026."},
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateDone, Scheduled: true}, "Copies are made on a schedule; there is none yet."},
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateAction, Scheduled: true, LastBackup: &last}, "Scheduled copies have been failing; the last successful one was on 13 Dec 2026. Check the directory of copies."},
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateAction, Scheduled: true}, "Scheduled copies are on, but none has succeeded yet. Check the directory of copies."},
	} {
		e.core.set(func(f *fakeCore) {
			f.privacy.breaches.compliance = core.Compliance{Items: []core.ComplianceItem{c.item}}
		})
		r := e.get(pathCompliance)
		if r.Code != http.StatusOK {
			t.Fatalf("page: %d", r.Code)
		}
		if !strings.Contains(r.body, c.want) {
			t.Errorf("the page lacks %q", c.want)
		}
		if strings.Contains(r.body, `action="/privacy/compliance/backup"`) {
			t.Errorf("the mark is offered beside scheduled copies (%q)", c.want)
		}
	}
}

// TestEventText_ServiceRefusal: a server that refuses the service account
// reads apart from a server that does not answer (SPEC §32.4), in both
// languages.
func TestEventText_ServiceRefusal(t *testing.T) {
	t.Parallel()
	b, err := ui.LoadBundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range ui.Langs {
		cat := b.Catalog(lang)
		srv := "ldaps://dc1.example.org:636"
		for _, c := range []struct {
			ev   core.Event
			want string
		}{
			{core.Event{Event: "upstream_down", UpstreamServer: srv, Data: map[string]any{"state": "refused"}}, cat.T("event.upstream_refused_server", "server", "dc1.example.org")},
			{core.Event{Event: "upstream_down", Data: map[string]any{"state": "refused"}}, cat.T("event.upstream_refused")},
			{core.Event{Event: "upstream_down", UpstreamServer: srv, Data: map[string]any{"state": "down"}}, cat.T("event.upstream_down_server", "server", "dc1.example.org")},
			{core.Event{Event: "upstream_down", UpstreamServer: srv}, cat.T("event.upstream_down_server", "server", "dc1.example.org")},
			{core.Event{Event: "upstream_service_bind_suspended", UpstreamServer: srv}, cat.T("event.upstream_service_bind_suspended")},
		} {
			if got := eventText(cat, c.ev); got != c.want || strings.HasPrefix(got, "event.") {
				t.Errorf("%s %v: %q, want %q", lang, c.ev.Data, got, c.want)
			}
		}
		if cat.T("event.upstream_refused_server", "server", "x") == cat.T("event.upstream_down_server", "server", "x") {
			t.Errorf("%s: a refusal reads as a server that does not answer", lang)
		}
	}
}

// TestServerChip_Refused: a server that refuses the service account is
// not shown as one that was not checked yet (SPEC §32.4).
func TestServerChip_Refused(t *testing.T) {
	t.Parallel()
	b, err := ui.LoadBundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range ui.Langs {
		cat := b.Catalog(lang)
		c := serverChip(cat, core.UpstreamServer{State: "refused"}, mockupToday)
		if c.Kind != "bad" || c.Text != cat.T("overview.servers.refused") || c.Text == cat.T("overview.servers.unknown") {
			t.Errorf("%s: %+v", lang, c)
		}
	}
}
