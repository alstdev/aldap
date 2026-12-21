package webapi

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/totp"
)

// TestRouteTable_SignIns pins the routes of the sign-in history: every
// role selects, the role admin exports with a code in the call.
func TestRouteTable_SignIns(t *testing.T) {
	want := map[string]Route{
		"GET " + adminPrefix + "sign-ins":         {MinRole: viewer, Session: true},
		"POST " + adminPrefix + "sign-ins/export": {MinRole: admin, Session: true},
	}
	for _, rt := range Routes() {
		w, ok := want[rt.Method+" "+rt.Path]
		if !ok {
			continue
		}
		delete(want, rt.Method+" "+rt.Path)
		if rt.App != AppAdmin || rt.MinRole != w.MinRole || rt.Session != w.Session || rt.Sensitive || rt.Privacy || rt.Permit {
			t.Errorf("%s %s: %+v", rt.Method, rt.Path, rt)
		}
	}
	if len(want) != 0 {
		t.Errorf("no routes: %v", want)
	}
}

// TestSignins_Selection passes the selection of the page of events on to
// the core and answers where the records come from (SPEC §38.5).
func TestSignins_Selection(t *testing.T) {
	p := &fakePanel{signIns: SigninList{Source: api.EventsFromHistory, Records: []events.Record{{Event: events.BindOK, Account: "dan"}}}}
	e := newEnv(t, withPanel(p))
	l := e.login()
	r := e.as(l, "GET", "sign-ins?account=+dan+&address=198.51.100.0/24&app=mail&result=fail&since=2026-12-01T00:00:00Z&until=24h&limit=5", nil)
	var out SigninList
	if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil || out.Source != api.EventsFromHistory || len(out.Records) != 1 {
		t.Fatalf("selection: %d %s", r.status, r.body)
	}
	q := p.lastSignins
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if !slices.Equal(q.Accounts, []string{"dan"}) || q.Address != netip.MustParsePrefix("198.51.100.0/24") || q.App != "mail" || q.Result != "fail" ||
		!q.Since.Equal(since) || !q.Until.Equal(e.clk.now().Add(-24*time.Hour)) || q.Limit != 5 || p.lastExport {
		t.Errorf("query: %+v export %v", q, p.lastExport)
	}
	if r := e.as(l, "GET", "sign-ins", nil); r.status != http.StatusOK || p.lastSignins.Person() || p.lastSignins.Limit != DefaultEventLimit {
		t.Errorf("no selection: %d %+v", r.status, p.lastSignins)
	}
	if n := e.ev.count(events.AdminAction, ""); n != 0 {
		t.Errorf("a selection was audited as an action: %d", n)
	}
}

// TestSigninExport_Code is the export of sign-ins: the role admin only,
// a fresh 2FA code for every file, counted like a sign-in when wrong;
// an admin_action names the person of the selection (SPEC §38.5).
func TestSigninExport_Code(t *testing.T) {
	p := &fakePanel{signIns: SigninList{Source: api.EventsFromBuffer, Records: []events.Record{{Event: events.BindFail, Account: "dan"}}}}
	e, dir := dirEnv(t, withPanel(p))
	for _, role := range []string{viewer, operator} {
		a := &fakeAdmin{key: "k-" + role, name: "the-" + role, role: role, secret: []byte("2fa-secret-of-" + role + "-0123")[:20], enrolled: true}
		dir.add(a)
		code := totp.Code(a.secret, totp.Step(e.clk.now()))
		if r := e.as(e.sessionOf(a), "POST", "sign-ins/export", SigninExportRequest{Account: "dan", Code: code}); r.status != http.StatusForbidden || r.code() != "forbidden" {
			t.Errorf("%s: %d %s", role, r.status, r.body)
		}
	}
	l := e.login()
	p.reset()
	if r := e.as(l, "POST", "sign-ins/export", SigninExportRequest{Address: "x", Code: e.code()}); r.status != http.StatusBadRequest {
		t.Errorf("bad selection: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "sign-ins/export", map[string]string{"code": e.code(), "lang": "uk"}); r.status != http.StatusBadRequest {
		t.Errorf("unknown field: %d %s", r.status, r.body)
	}
	failed := e.ev.count(events.WebLoginFail, "")
	if r := e.as(l, "POST", "sign-ins/export", SigninExportRequest{Account: "dan", Code: "000000"}); r.status != http.StatusForbidden || r.code() != "invalid_code" {
		t.Fatalf("a wrong code: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, "") != failed+1 || len(p.noted()) != 0 {
		t.Errorf("a wrong code: failures %d, calls %v", e.ev.count(events.WebLoginFail, "")-failed, p.noted())
	}
	e.clk.add(totp.Period)
	r := e.as(l, "POST", "sign-ins/export", SigninExportRequest{Account: "dan", Result: "fail", Since: "7d", Code: e.code()})
	var out SigninList
	if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil || out.Source != api.EventsFromBuffer || len(out.Records) != 1 ||
		r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("export: %d %v %s", r.status, r.header, r.body)
	}
	if q := p.lastSignins; !p.lastExport || q.Limit != SigninExportLimit || !slices.Equal(q.Accounts, []string{"dan"}) || q.Result != "fail" ||
		!q.Since.Equal(e.clk.now().Add(-7*24*time.Hour)) {
		t.Errorf("export query: %+v export %v", q, p.lastExport)
	}
	var got []events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionSigninExport {
			got = append(got, ev)
		}
	}
	if len(got) != 1 || got[0].Data["target"] != "dan" || got[0].Data["by"] != rescueUser {
		t.Errorf("admin_action: %+v", got)
	}
	if r := e.as(l, "POST", "sign-ins/export", SigninExportRequest{Account: "dan", Code: e.code()}); r.code() != "invalid_code" {
		t.Errorf("the same code again: %d %s", r.status, r.body)
	}
}
