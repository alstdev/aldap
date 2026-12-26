package admin

import (
	"encoding/csv"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// localDay is the start of a day of the form as the console sends it.
func localDay(t *testing.T, s string) string {
	t.Helper()
	d, err := time.ParseInLocation(dateLayout, s, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	return d.UTC().Format(time.RFC3339)
}

// sampleSignins is a selection of sign-ins: joined successful ones, a
// refusal and a lock.
func sampleSignins() core.SigninList {
	return core.SigninList{Source: core.SourceHistory, Records: []core.Event{
		{TS: day(12, 10, 9, 5).Format(time.RFC3339Nano), Event: "bind_ok", Account: "o.koval", ClientIP: "192.0.2.15", Profile: "chat",
			Data: map[string]any{"count": 3.0, "last": day(12, 10, 9, 40).Format(time.RFC3339Nano)}},
		{TS: day(12, 10, 10, 30).Format(time.RFC3339Nano), Event: "bind_fail", Account: "o.koval", ClientIP: "198.51.100.7", Profile: "chat", Reason: "invalid_password"},
	}}
}

// TestEvents_SignIns is the selection of the sign-in history on the page
// of events (SPEC §38.5): the core gets the selection, the page keeps it,
// joined sign-ins say how many, the rows lead to the sign-ins of their
// person and address, and the page says when only memory answers.
func TestEvents_SignIns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.set(func(f *fakeCore) { f.signIns = sampleSignins() })
	r := e.get(pathEvents + "?show=sign-ins&account=+o.koval+&address=198.51.100.0/24&app=chat&result=fail&from=2026-12-01&to=2026-12-10")
	if r.Code != http.StatusOK {
		t.Fatalf("selection: %d", r.Code)
	}
	want := core.SigninQuery{Account: "o.koval", Address: "198.51.100.0/24", App: "chat", Result: "fail",
		Since: localDay(t, "2026-12-01"), Until: localDay(t, "2026-12-11"), Limit: eventsShown}
	if q := e.core.signinQuery; q != want {
		t.Errorf("query %+v, want %+v", q, want)
	}
	for _, s := range []string{
		`<a class="pill-link" href="/events?show=sign-ins" aria-current="true">Sign-ins</a>`,
		`id="sf-account" name="account"`, `value="o.koval"`, `value="198.51.100.0/24"`, `<option value="chat" selected>`, `<option value="fail" selected>`,
		`value="2026-12-01"`, `value="2026-12-10"`, `<a class="btn-plain" href="/events?show=sign-ins">Clear the selection</a>`,
		`<span class="cell-sub">3 sign-ins, the last at 09:40</span>`,
		`<a class="cell-sub" href="/events?account=o.koval&amp;show=sign-ins" aria-label="All sign-ins of o.koval">`,
		`<a class="cell-sub" href="/events?address=192.0.2.15&amp;show=sign-ins" aria-label="All sign-ins from 192.0.2.15">`,
		`<input type="hidden" name="account" value="o.koval">`, `<input type="hidden" name="from" value="2026-12-01">`,
	} {
		if !strings.Contains(r.body, s) {
			t.Errorf("the page lacks %s", s)
		}
	}
	if i, j := strings.Index(r.body, "2026-12-10T10:30"), strings.Index(r.body, "2026-12-10T09:05"); i < 0 || j < i {
		t.Error("the sign-ins are not newest first")
	}
	e.has(r, "events.signins.lead", "events.export.title")
	e.hasNot(r, "events.signins.buffer", "events.signins.none")

	// Without [store] the recent events answer, and the page says so.
	e.core.set(func(f *fakeCore) { f.signIns.Source = core.SourceBuffer })
	e.has(e.get(pathEvents+"?show=sign-ins"), "events.signins.buffer")
	if q := e.core.signinQuery; q != (core.SigninQuery{Limit: eventsShown}) {
		t.Errorf("no selection: %+v", q)
	}

	// Wrong values never reach the core.
	calls := e.core.called("sign-ins")
	for target, key := range map[string]string{
		"address=x":                     "events.signins.address_invalid",
		"address=198.51.100.7%2F99":     "events.signins.address_invalid",
		"result=maybe":                  "events.signins.choose",
		"from=2026-13-01":               "events.signins.date_invalid",
		"to=yesterday":                  "events.signins.date_invalid",
		"from=2026-12-10&to=2026-12-01": "events.signins.period_invalid",
		"account=" + strings.Repeat("a", maxSigninText+1): "events.signins.account_invalid",
		"account=a%00b": "events.signins.account_invalid",
	} {
		r := e.get(pathEvents + "?show=sign-ins&" + target)
		if r.Code != http.StatusBadRequest || !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%s: %d", target, r.Code)
		}
		e.has(r, key)
	}
	if n := e.core.called("sign-ins") - calls; n != 0 {
		t.Errorf("the core got %d wrong selections", n)
	}

	// Nothing found.
	e.core.set(func(f *fakeCore) { f.signIns = core.SigninList{Source: core.SourceHistory} })
	e.has(e.get(pathEvents+"?show=sign-ins&account=nobody"), "events.signins.none")

	// Only the role admin exports.
	for _, role := range []string{core.RoleViewer, core.RoleOperator} {
		e.core.set(func(f *fakeCore) { f.role = role })
		e.hasNot(e.get(pathEvents+"?show=sign-ins"), "events.export.title")
	}
}

// TestEventsExport_CSV is the export of a selection (SPEC §38.5): the role
// admin, a 2FA code for every file, a file a spreadsheet program does not
// run formulas from.
func TestEventsExport_CSV(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.set(func(f *fakeCore) {
		f.signIns = core.SigninList{Source: core.SourceHistory, Records: []core.Event{
			{TS: "2026-12-10T09:05:00Z", Event: "bind_ok", Account: "=HYPERLINK(\"http://example.org\")", ClientIP: "192.0.2.15", Profile: "chat",
				Data: map[string]any{"count": 3.0, "last": "2026-12-10T09:40:00Z"}},
			{TS: "2026-12-10T10:30:00Z", Event: "web_login_fail", Account: "o.koval", ClientIP: "198.51.100.7", Reason: "invalid_credentials", Data: map[string]any{"app": "portal"}},
			{TS: "2026-12-10T10:31:00Z", Event: "lock", Account: "-o.koval", AccountHash: "", Data: map[string]any{"scope": "all"}},
			{TS: "2026-12-10T10:32:00Z", Event: "unlock", AccountHash: "h:3f2a", Data: map[string]any{"scope": "app"}, Profile: "+chat"},
		}}
	})
	r := e.act(pathEventsExport, url.Values{"account": {"o.koval"}, "from": {"2026-12-01"}, "code": {testCode}})
	if r.Code != http.StatusOK || r.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
		!strings.HasPrefix(r.Header().Get("Content-Disposition"), `attachment; filename="sign-ins-`) || !strings.HasSuffix(r.Header().Get("Content-Disposition"), `.csv"`) ||
		r.Header().Get("Content-Security-Policy") != "sandbox; default-src 'none'" || r.Header().Get("Cache-Control") != "no-store" ||
		r.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("export: %d %v", r.Code, r.Header())
	}
	body, ok := strings.CutPrefix(r.body, csvBOM)
	if !ok {
		t.Error("no byte order mark")
	}
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(rows) != 5 {
		t.Fatalf("csv: %v %q", err, body)
	}
	if rows[0][0] != e.text("events.csv.time") || rows[0][7] != e.text("events.csv.scope") || len(rows[0]) != 10 {
		t.Errorf("header %q", rows[0])
	}
	for i, want := range [][]string{
		{"2026-12-10T09:05:00Z", "bind_ok", "ok", `'=HYPERLINK("http://example.org")`, "192.0.2.15", "chat", "", "", "3", "2026-12-10T09:40:00Z"},
		{"2026-12-10T10:30:00Z", "web_login_fail", "fail", "o.koval", "198.51.100.7", "portal", "invalid_credentials", "", "", ""},
		{"2026-12-10T10:31:00Z", "lock", "lock", "'-o.koval", "", "", "", "all", "", ""},
		{"2026-12-10T10:32:00Z", "unlock", "unlock", "h:3f2a", "", "'+chat", "", "app", "", ""},
	} {
		if strings.Join(rows[i+1], "|") != strings.Join(want, "|") {
			t.Errorf("row %d: %q, want %q", i+1, rows[i+1], want)
		}
	}
	if got := e.core.signinExports; len(got) != 1 || got[0] != (core.SigninQuery{Account: "o.koval", Since: localDay(t, "2026-12-01")}) {
		t.Errorf("exports %+v", got)
	}

	// A wrong code, no code, a wrong selection: the page again, no file.
	for name, form := range map[string]url.Values{
		"wrong code":      {"account": {"o.koval"}, "code": {"000000"}},
		"no code":         {"account": {"o.koval"}},
		"code not digits": {"account": {"o.koval"}, "code": {"12ab56"}},
	} {
		r := e.act(pathEventsExport, form)
		if r.Code != http.StatusForbidden || r.Header().Get("Content-Type") == "text/csv; charset=utf-8" || !strings.Contains(r.body, `value="o.koval"`) {
			t.Errorf("%s: %d", name, r.Code)
		}
		e.has(r, "dir.code.refused")
	}
	if r := e.act(pathEventsExport, url.Values{"address": {"x"}, "code": {testCode}}); r.Code != http.StatusBadRequest {
		t.Errorf("wrong selection: %d", r.Code)
	}
	if n := len(e.core.signinExports); n != 1 {
		t.Errorf("%d exports after refusals", n)
	}

	// Without the token of the session, and for another role.
	if r := e.act(pathEventsExport, url.Values{"csrf": {"x"}, "code": {testCode}}); r.Code != http.StatusForbidden {
		t.Errorf("no session token: %d", r.Code)
	}
	calls := e.core.called("signin export")
	e.core.set(func(f *fakeCore) { f.role = core.RoleOperator })
	if r := e.act(pathEventsExport, url.Values{"code": {testCode}}); r.Code != http.StatusForbidden {
		t.Errorf("operator: %d", r.Code)
	}
	if e.core.called("signin export") != calls {
		t.Error("the core was asked for the export of an operator")
	}
}

// TestCSVCell_Formula: a value a spreadsheet program would run as a
// formula gets an apostrophe first; other values stay.
func TestCSVCell_Formula(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"": "", "o.koval": "o.koval", "=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@SUM(A1)": "'@SUM(A1)", "\tx": "'\tx", "\rx": "'\rx",
		"198.51.100.7": "198.51.100.7", "2001:db8::1": "2001:db8::1", "a=b": "a=b",
	} {
		if got := csvCell(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestUser_SignIns is the section of the sign-ins of the card: a lock
// names where it acts, a refusal its reason, and the section says when
// only memory answers.
func TestUser_SignIns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.get(cardHref(dnKoval))
	for _, s := range []string{
		`<h2 id="si-h">Sign-ins</h2>`, `<a class="small" href="/events?account=o.koval&amp;show=sign-ins">All sign-ins of this user</a>`,
		`<span class="event-warn">Failed sign-in</span></td><td>Wrong password</td>`, `<td>Temporary lock after 10 failed sign-ins</td><td>chat</td>`,
		`<td>User page</td>`,
	} {
		if !strings.Contains(r.body, s) {
			t.Errorf("the card lacks %s", s)
		}
	}
	e.hasNot(r, "events.signins.buffer", "user.signins.none")

	e.core.set(func(f *fakeCore) {
		c := f.cards[dnKoval]
		c.SignIns, c.SignInsFrom = nil, core.SourceBuffer
		f.cards[dnKoval] = c
	})
	r = e.get(cardHref(dnKoval))
	e.has(r, "events.signins.buffer", "user.signins.none")
}

// TestStage38f_JoinedRefusals: a record of joined refusals says how many
// they are, and one that stands for other names says so, on the page of
// events and on the card.
func TestStage38f_JoinedRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	at := day(12, 10, 9, 5).Format(time.RFC3339Nano)
	last := day(12, 10, 9, 40).Format(time.RFC3339Nano)
	refused := func(reason, account string, count int, others bool) core.Event {
		ev := core.Event{TS: at, Event: "bind_blocked", Account: account, ClientIP: "192.0.2.15", Profile: "chat", Reason: reason,
			Data: map[string]any{"reason": reason, "count": float64(count), "last": last}}
		if others {
			ev.Data["others"] = true
		}
		return ev
	}
	list := []core.Event{refused("ip_locked", "o.koval", 12, false), refused("negative_cache", "o.koval", 1, false), refused("ip_locked", "", 250, true), refused("rate_limited", "", 1, true)}
	e.core.set(func(f *fakeCore) {
		f.signIns = core.SigninList{Source: core.SourceHistory, Records: list}
		c := sampleCard()
		c.SignIns = list[:2]
		f.cards[dnKoval] = c
	})
	r := e.get(pathEvents + "?show=sign-ins")
	for s, n := range map[string]int{
		`<span class="cell-sub">12 refusals, the last at 09:40</span>`:                    1,
		`<span class="cell-sub">250 refusals under other names, the last at 09:40</span>`: 1,
		`<span class="cell-sub">1 refusal under other names, the last at 09:40</span>`:    1,
		`the last at 09:40`: 3,
	} {
		if got := strings.Count(r.body, s); got != n {
			t.Errorf("%d times on the page: %s", got, s)
		}
	}
	card := e.get(cardHref(dnKoval)).body
	if !strings.Contains(card, "<td>The address is locked; 12 refusals, the last at 09:40</td>") || strings.Count(card, "refusal, the last at")+strings.Count(card, "refusals, the last at") != 1 {
		t.Error("the card does not count the refusals")
	}
}
