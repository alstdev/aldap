package admin

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

const sampleRequest = "0123456789abcdef0123456789abcdef"

func sampleApprovals() []core.Approval {
	return []core.Approval{{ID: sampleRequest, Account: "o.koval", Profile: "chat", ClientIP: "198.51.100.7", Requested: testNow, Expires: testNow.Add(30 * time.Second)}}
}

// TestApprovals_Locks: the page of locks lists the sign-ins that wait for
// their person and only cancels them; no form of the console confirms one
// (SPEC §36.3, TESTING 311). Without applications that ask for it and
// without requests the page has no word of it.
func TestApprovals_Locks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.hasNot(e.get(pathLocks), "locks.approvals.title")
	e.core.set(func(f *fakeCore) { f.guard.Approvals = true })
	e.has(e.get(pathLocks), "locks.approvals.title", "locks.approvals.none")

	// An operator sees the requests that wait; whether an application asks
	// for them is about the server.
	e = newEnv(t)
	e.core.role = core.RoleOperator
	e.signIn()
	e.core.set(func(f *fakeCore) { f.guard.Approvals = true })
	e.hasNot(e.get(pathLocks), "locks.approvals.title")

	e.core.set(func(f *fakeCore) { f.guard.Approvals, f.approvals = false, sampleApprovals() })
	r := e.get(pathLocks)
	webtest.CheckNoInline(t, "locks", r.body)
	want := `<td class="strong">o.koval</td><td class="mono">chat</td><td class="mono">198.51.100.7</td><td><time datetime="2026-12-10T10:45:30Z">10:45:30</time></td>`
	if !strings.Contains(r.body, want) {
		t.Errorf("the page lacks %s\n%s", want, r.body)
	}
	for _, no := range []string{"approve", "confirm\""} {
		if strings.Contains(r.body, `value="`+no) || strings.Contains(r.body, "/requests/"+no) {
			t.Errorf("the admin panel offers to confirm a sign-in: %q", no)
		}
	}
	form := url.Values{"id": {sampleRequest}}
	r = e.act(pathApprovalCancel, clone(form))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathLocks+"?notice=request-canceled" {
		t.Fatalf("canceled: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(pathLocks+"?notice=request-canceled"), "done.request_canceled")
	// The second press: the request is over.
	r = e.act(pathApprovalCancel, clone(form))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathLocks+"?notice=request-gone" {
		t.Errorf("the second press: %d %q", r.Code, r.Header().Get("Location"))
	}
	for _, id := range []string{"", strings.Repeat("a", maxAccountLen+1)} {
		if r = e.act(pathApprovalCancel, url.Values{"id": {id}}); r.Code != http.StatusBadRequest {
			t.Errorf("id of %d characters: %d", len(id), r.Code)
		}
	}
}

// TestApprovals_Events: the end of a request reads as what happened; after
// «This was not me» the row offers to require a new password, for the
// roles that may (SPEC §36.2, §31.9, TESTING 318).
func TestApprovals_Events(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	event := func(kind string, data map[string]any) core.Event {
		return core.Event{Event: kind, Level: "low", TS: testNow.UTC().Format(time.RFC3339Nano), Account: "o.koval", ClientIP: "198.51.100.7", Profile: "chat", Data: data}
	}
	set := func(list ...core.Event) { e.core.set(func(f *fakeCore) { f.events = list }) }
	for _, tc := range []struct{ decision, key string }{
		{"approved", "event.approval.approved"}, {"denied", "event.approval.denied"}, {"timeout", "event.approval.timeout"},
		{"canceled", "event.approval.canceled"}, {"not_me", "event.approval.not_me"}, {"another", "event.approval_decided"},
	} {
		set(event("approval_decided", map[string]any{"id": sampleRequest, "decision": tc.decision, "by": "portal"}))
		r := e.get(pathEvents)
		e.has(r, tc.key)
		if got := strings.Contains(r.body, e.text("events.row.require")); got != (tc.decision == "not_me") {
			t.Errorf("%s: the offer of a new password: %v", tc.decision, got)
		}
	}
	set(event("approval_requested", map[string]any{"id": sampleRequest}), event("approval_paused", map[string]any{"cause": "denied"}))
	e.has(e.get(pathEvents), "event.approval_requested", "event.approval_paused")
	set(event("approval_decided", map[string]any{"decision": "not_me"}))
	e.core.set(func(f *fakeCore) { f.role = core.RoleViewer })
	e.hasNot(e.get(pathEvents), "events.row.require")
}

// TestApprovals_Mode: the overview names what an application asks for, and
// the switch of the console over the file says the same (SPEC §36.1).
func TestApprovals_Mode(t *testing.T) {
	t.Parallel()
	for mode, keys := range map[string][2]string{
		"totp": {"overview.apps.on", "capp.field.second"}, "approve": {"overview.apps.approve", "capp.field.second_approve"},
		"totp_or_approve": {"overview.apps.either", "capp.field.second_either"},
	} {
		e := consoleEnv(t, core.RoleAdmin)
		e.core.set(func(f *fakeCore) {
			for i := range f.overview.Apps {
				f.overview.Apps[i].SecondFactor = "none"
			}
			for i := range f.apps {
				if f.apps[i].Name == "wiki" {
					f.apps[i].SecondFactor, f.overview.Apps[i].SecondFactor = mode, mode
				}
			}
		})
		if r := e.get(pathHome); !strings.Contains(r.body, `<td class="strong">`+e.text(keys[0])+`</td>`) {
			t.Errorf("%s: the overview", mode)
		}
		r := e.get(pathAppEdit + "?name=wiki")
		if !strings.Contains(r.body, "> "+e.text(keys[1])+"</label>") || !strings.Contains(r.body, `name="second_factor" value="1" checked`) {
			t.Errorf("%s: the switch\n%s", mode, r.body)
		}
	}
}

// TestGuide_ApproveMode is TESTING 343: the page of an application explains
// the two ways to confirm a sign-in until the administrator closes the
// explanation; the link next to approve_mode opens it again, also where
// nothing can be kept.
func TestGuide_ApproveMode(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.drafts.seen = nil })
	const open = `id="guide"`
	closing := `action="` + pathAppGuide + `"`
	app := pathApp + "?name=wiki"
	r := e.get(app)
	e.has(r, "apps.guide.title", "apps.guide.after.text", "apps.guide.ahead.text", "apps.guide.choose", "apps.guide.close")
	if !strings.Contains(r.body, open) || !strings.Contains(r.body, closing) {
		t.Fatalf("the first visit shows no explanation to close\n%s", r.body)
	}
	if r := e.act(pathAppGuide, url.Values{"name": {"wiki"}, "csrf": {"x"}}); r.Code != http.StatusForbidden || !strings.Contains(e.get(app).body, open) {
		t.Errorf("a form of another site: %d", r.Code)
	}
	if r := e.act(pathAppGuide, url.Values{"name": {"wiki"}}); r.Code != http.StatusSeeOther || r.Header().Get("Location") != app {
		t.Fatalf("closing: %d %s", r.Code, r.Header().Get("Location"))
	}
	if r := e.get(app); strings.Contains(r.body, open) {
		t.Error("the closed explanation is back")
	}
	if r := e.get(pathApp + "?name=chat"); strings.Contains(r.body, open) {
		t.Error("closed for one application only")
	}
	again := guideHref("profile.wiki.approve_mode")
	path, anchor, _ := strings.Cut(again, "#")
	if anchor != "guide" {
		t.Errorf("the link: %s", again)
	}
	if r := e.get(path); !strings.Contains(r.body, open) || strings.Contains(r.body, closing) {
		t.Errorf("the link does not open the closed explanation, or asks to close it again\n%s", r.body)
	}
	if r := e.get(pathConfigEdit + "?key=profile.wiki.approve_mode"); !strings.Contains(r.body, `href="`+html.EscapeString(again)+`"`) || !strings.Contains(r.body, e.text("apps.guide.link")) {
		t.Errorf("the page of the key has no link\n%s", r.body)
	}
	for _, name := range []string{"", strings.Repeat("x", 200)} {
		if r := e.act(pathAppGuide, url.Values{"name": {name}}); r.Code != http.StatusBadRequest {
			t.Errorf("closing for %q: %d", name, r.Code)
		}
	}

	bare := consoleEnv(t, core.RoleAdmin)
	bare.core.set(func(f *fakeCore) { f.noStore, f.drafts.seen = true, nil })
	if r := bare.get(app); strings.Contains(r.body, open) {
		t.Error("an explanation nobody can close")
	}
	if r := bare.get(path); !strings.Contains(r.body, open) || strings.Contains(r.body, closing) {
		t.Error("the link does not work without a store")
	}
}

// TestGuideHref: only the key approve_mode of an application has the link.
func TestGuideHref(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]string{
		"profile.wiki.approve_mode": pathApp + "?guide=approve_mode&name=wiki#guide",
		"profile.a b.approve_mode":  pathApp + "?guide=approve_mode&name=a+b#guide",
		"profile..approve_mode":     "", "profile.wiki.approve_ahead": "", "approve_mode": "", "profile.approve_mode": "", "approve.timeout": "",
	} {
		if got := guideHref(key); got != want {
			t.Errorf("%q: %q, want %q", key, got, want)
		}
	}
}
