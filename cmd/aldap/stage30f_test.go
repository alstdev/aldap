package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// countEvents counts the events of a type in the output whose line holds
// the text.
func countEvents(logs, event, text string) int {
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, `"event":"`+event+`"`) && strings.Contains(line, text) {
			n++
		}
	}
	return n
}

// TestStage30f_Standalone is TESTING 150, 171 and 240 on a real core: an
// administrator records a data breach in the console; the reminder comes
// once when less than 24 hours of the countdown are left; the breach is
// changed, closed with a summary once and still corrected; the register
// is exported only with a 2FA code and holds the log and the
// administrators; the compliance page shows every gap and blocks nothing;
// no event carries the content of a breach.
func TestStage30f_Standalone(t *testing.T) {
	p := startOwnPanelWith(t, `
[privacy]
controller_name = "Example Org"
controller_address = "1 Example Street, Kyiv"
contact = "privacy@example.org"
`)
	v := p.r.d.state.vault
	signIn := func() {
		p.do(http.MethodGet, "/sign-in?account=emergency", nil)
		p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
			"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)
	}
	signIn()

	// The compliance page before: the gaps are shown, nothing is blocked.
	page := p.must("compliance", p.do(http.MethodGet, "/privacy/compliance", nil), http.StatusOK)
	for _, want := range []string{"No version is published.", "The check is off in the configuration of the server.",
		"The register has not been exported yet.", "The application cannot see this", `action="/privacy/compliance/backup"`} {
		if !strings.Contains(page.body, want) {
			t.Fatalf("the compliance page lacks %q:\n%s", want, page.body)
		}
	}

	// TESTING 171: a breach learned of 40 hours ago.
	const what = "A laptop with a list was lost. It held names."
	found := p.clk.now().Add(-40 * time.Hour).In(time.Local).Format("2006-01-02T15:04")
	facts := url.Values{"what": {what}, "found": {found}, "data": {"Names and phones"}, "whose": {"Sales staff"}, "people": {"12"},
		"effects": {""}, "measures": {""}, "authority": {"undecided"}, "subjects": {"undecided"}, "why": {""}}
	rec := p.must("record", p.post("/privacy/breaches/new", facts), http.StatusSeeOther)
	loc, err := url.Parse(rec.location)
	if err != nil || loc.Path != "/privacy/breaches/breach" || loc.Query().Get("notice") != "breach-recorded" {
		t.Fatalf("record: %q %v", rec.location, err)
	}
	id := loc.Query().Get("id")
	one := p.must("breach", p.do(http.MethodGet, rec.location, nil), http.StatusOK)
	if !strings.Contains(one.body, "The breach is recorded.") || !strings.Contains(one.body, "<h1>A laptop with a list was lost</h1>") {
		t.Fatalf("the page of the breach:\n%s", one.body)
	}
	list := p.must("breaches", p.do(http.MethodGet, "/privacy/breaches", nil), http.StatusOK)
	if !strings.Contains(list.body, "Open · 32 h left") && !strings.Contains(list.body, "Open · 31 h left") {
		t.Fatalf("the countdown in the list:\n%s", list.body)
	}

	// The reminder: none with 32 hours left, one with less than 24, never
	// a second one.
	v.remindRequests()
	p.clk.add(9 * time.Hour)
	v.remindRequests()
	v.remindRequests()
	signIn()

	// The breach is changed, closed once and still corrected.
	facts.Set("id", id)
	facts.Set("people", "15")
	p.must("save", p.post("/privacy/breaches/save", facts), http.StatusSeeOther)
	p.must("no summary", p.post("/privacy/breaches/close", url.Values{"id": {id}, "summary": {" "}}), http.StatusUnprocessableEntity)
	const summary = "The laptop was found locked."
	if c := p.must("close", p.post("/privacy/breaches/close", url.Values{"id": {id}, "summary": {summary}}), http.StatusSeeOther); !strings.Contains(c.location, "notice=breach-closed") {
		t.Fatalf("close: %q", c.location)
	}
	if c := p.post("/privacy/breaches/close", url.Values{"id": {id}, "summary": {"Again"}}); !strings.Contains(c.location, "notice=changed") {
		t.Errorf("second close: %d %q", c.status, c.location)
	}
	facts.Set("people", "16")
	p.must("correct", p.post("/privacy/breaches/save", facts), http.StatusSeeOther)
	b, err := v.priv.Breach(id)
	if err != nil || b.People != 16 || b.Summary != summary || b.Closed == nil || b.What != what {
		t.Fatalf("stored: %+v %v", b, err)
	}

	// TESTING 240: the register only with a 2FA code; it holds the log
	// and the administrators with their roles.
	p.must("no code", p.post("/privacy/compliance/register", url.Values{"code": {""}}), http.StatusForbidden)
	p.must("wrong code", p.post("/privacy/compliance/register", url.Values{"code": {"000000"}}), http.StatusForbidden)
	reg := p.must("register", p.post("/privacy/compliance/register", url.Values{"code": {p.code()}}), http.StatusOK)
	for _, want := range []string{"Example Org", "privacy@example.org", "## Log of actions with personal data", "- " + tRescueUser + ": Emergency administrator"} {
		if !strings.Contains(reg.body, want) {
			t.Errorf("the register lacks %q:\n%s", want, reg.body)
		}
	}

	// A second breach whose countdown has ended, and the backup marked.
	facts = url.Values{"what": {"A letter went to the wrong person."}, "found": {p.clk.now().Add(-80 * time.Hour).In(time.Local).Format("2006-01-02T15:04")},
		"data": {""}, "whose": {""}, "people": {"1"}, "effects": {""}, "measures": {""}, "authority": {"undecided"}, "subjects": {"undecided"}, "why": {""}}
	p.must("record late", p.post("/privacy/breaches/new", facts), http.StatusSeeOther)
	p.must("mark", p.post("/privacy/compliance/backup", url.Values{}), http.StatusSeeOther)
	page = p.must("compliance after", p.do(http.MethodGet, "/privacy/compliance", nil), http.StatusOK)
	for _, want := range []string{"Last exported on", "Marked on", "1 open breach whose 72-hour countdown has ended.", `href="/privacy/breaches"`} {
		if !strings.Contains(page.body, want) {
			t.Errorf("the compliance page lacks %q:\n%s", want, page.body)
		}
	}
	if strings.Contains(page.body, `action="/privacy/compliance/backup"`) {
		t.Error("the backup is offered again")
	}

	p.r.d.state.bus.Flush()
	logs := p.r.logs.String()
	if n := countEvents(logs, "breach_reminder", id); n != 1 {
		t.Errorf("%d reminders of the breach", n)
	}
	for _, want := range []string{`"event":"breach_created"`, `"event":"breach_updated"`, `"event":"breach_closed"`,
		`"action":"breach_create"`, `"action":"breach_update"`, `"action":"breach_close"`, `"action":"register_export"`, `"action":"backup_mark"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if validateEvents(t, logs) == 0 {
		t.Error("no events in the output")
	}
	for _, s := range []string{"A laptop", "Sales staff", "Names and phones", summary, "A letter went", tRescuePass} {
		if strings.Contains(logs, s) {
			t.Errorf("the logs hold %q", s)
		}
	}
}

// TestStage30f_Proxy: proxy mode has no breaches, register or compliance
// page.
func TestStage30f_Proxy(t *testing.T) {
	p := startPanel(t, "proxy", "")
	sess := p.rescue(t)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "privacy/breaches", nil},
		{http.MethodPost, "privacy/breaches", map[string]any{"what": "x"}},
		{http.MethodPost, "privacy/register", map[string]any{"lang": "en", "code": "000000"}},
		{http.MethodGet, "privacy/compliance", nil},
		{http.MethodPost, "privacy/compliance/backup", nil},
	} {
		if status, raw := p.do(t, c.method, c.path, sess, c.body, nil); status != http.StatusNotFound {
			t.Errorf("proxy: %s %s: %d %s", c.method, c.path, status, raw)
		}
	}
}
