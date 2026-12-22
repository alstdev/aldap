//go:build integration

package main

// Integration tests of sign-in opened ahead by the person (SPEC.md §36.5,
// TESTING.md 350, 351, 359) on a running core.

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/approve"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// startAhead is startApprovals with an application whose sign-in people
// open beforehand, for a minute.
func startAhead(t *testing.T, mode, factor, extra string) *pageRun {
	t.Helper()
	return &pageRun{panelRun: startPanelProfile(t, mode, pageGroups, pageClient(t)+"base_url = \"https://portal.example.org\"\n"+extra,
		replicaApp+"second_factor = \""+factor+"\"\napprove_mode = \"ahead\"\napprove_ahead = \"1m\"\n")}
}

// signed asks for a challenge and returns the signature of k over an
// action of the page.
func (p *pageRun) signed(t *testing.T, l webapi.PortalLogin, k browserKey, action, digest string) webapi.ActionProof {
	t.Helper()
	var ch webapi.PageChallenge
	status, body := p.page(t, http.MethodPost, "session/challenge", l, struct{}{}, &ch)
	want(t, "challenge", status, body, http.StatusOK, "")
	return webapi.ActionProof{Challenge: ch.Challenge, Signature: k.sign(t, webapi.PageActionMessage(ch.Challenge, action, digest))}
}

// window opens or closes sign-in to the application app.
func (p *pageRun) window(t *testing.T, l webapi.PortalLogin, k browserKey, open bool) (int, string) {
	t.Helper()
	return p.page(t, http.MethodPost, "approvals/window", l, webapi.PortalWindowSet{App: "app", Open: open,
		ActionProof: p.signed(t, l, k, webapi.SignWindow, webapi.WindowDigest(open, "app"))}, nil)
}

// disown says «This was not me» about a listed sign-in.
func (p *pageRun) disown(t *testing.T, l webapi.PortalLogin, k browserKey, id string) (int, string) {
	t.Helper()
	return p.page(t, http.MethodPost, "approvals/not-me", l, webapi.PortalDisown{ID: id,
		ActionProof: p.signed(t, l, k, webapi.SignApproval, webapi.ApprovalDigest(webapi.AnswerNotMe, id))}, nil)
}

// TestStage37d_Ahead is TESTING.md 350, 351 and 359 in both modes: the
// right password gets in only while the person holds sign-in open, at
// once and with one bind; the person sees each sign-in and says which of
// them was somebody else.
func TestStage37d_Ahead(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startAhead(t, mode, "approve", "")
			const upn = "bob.brown@test.aldap"
			p.refusedAs(t, "no 2FA", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveNotEnrolled, 1)
			key, danKey := makeBrowserKey(), makeBrowserKey()
			secret, danSecret := p.connect(t, "bob.brown", bobPass), p.connect(t, "dan.davis", "dan.davis-pass")
			bob := p.person(t, "bob.brown", bobPass, secret, key)
			dan := p.personNow(t, "dan.davis", "dan.davis-pass", danSecret, danKey)

			// Not open: refused at once, and the person hears of it only
			// after the right password.
			p.refusedAs(t, "wrong password", p.hold(t, upn, "not-the-password").answer(t), "bob.brown", upstream.ReasonInvalidPassword, 1)
			if l := p.requests(t, bob, 0); l.Asks || len(l.SignIns) != 0 || len(l.Windows) != 1 || l.Windows[0].App != "app" || l.Windows[0].OpenForS != 60 {
				t.Fatalf("the page after a wrong password: %+v", l)
			}
			p.refusedAs(t, "not open", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 1)
			if l := p.requests(t, bob, 0); len(l.SignIns) != 1 || !l.SignIns[0].Refused || l.SignIns[0].ClientIP != "127.0.0.1" {
				t.Fatalf("the refused sign-in: %+v", l.SignIns)
			}

			// Opening needs the signature of this browser over it.
			status, body := p.page(t, http.MethodPost, "approvals/window", bob, webapi.PortalWindowSet{App: "app", Open: true}, nil)
			want(t, "unsigned", status, body, http.StatusForbidden, "action_unsigned")
			status, body = p.window(t, dan, danKey, true)
			want(t, "another person opens the own sign-in", status, body, http.StatusNoContent, "")
			p.refusedAs(t, "open for another person", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 2)
			status, body = p.page(t, http.MethodPost, "approvals/window", bob, webapi.PortalWindowSet{App: "plain", Open: true,
				ActionProof: p.signed(t, bob, key, webapi.SignWindow, webapi.WindowDigest(true, "plain"))}, nil)
			want(t, "an application that asks for nothing", status, body, http.StatusNotFound, "not_found")

			status, body = p.window(t, bob, key, true)
			want(t, "open", status, body, http.StatusNoContent, "")
			ev := p.wantEvent(t, events.ApprovalWindowOpened, "bob.brown", nil)
			if ev.Profile != "app" || ev.Data["by"] != approve.ByPortal || ev.Data["until"] != p.b.clk.now().Add(time.Minute).UTC().Format(time.RFC3339) {
				t.Errorf("event %+v", ev)
			}
			before := p.r.dc.Calls().UserBinds()
			for range 2 {
				if err := p.hold(t, upn, bobPass).answer(t); err != nil {
					t.Fatalf("while open: %v", err)
				}
			}
			if n := p.r.dc.Calls().UserBinds() - before; n != 2 {
				t.Errorf("two sign-ins, %d binds", n)
			}
			p.wantEvent(t, events.BindOK, upn, func(e events.Record) bool { return e.Data["approval"] == "window" })
			if ev := p.wantEvent(t, events.ApprovalWindowUsed, "bob.brown", nil); ev.ClientIP != "127.0.0.1" || ev.Profile != "app" {
				t.Errorf("event %+v", ev)
			}
			if n := len(p.events(events.ApprovalRequested, nil)); n != 0 {
				t.Errorf("%d requests to the person", n)
			}

			// The time ends.
			p.b.clk.add(time.Minute)
			p.refusedAs(t, "after the time", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 3)
			p.wantEvent(t, events.ApprovalWindowClosed, "bob.brown", func(e events.Record) bool { return e.Data["reason"] == approve.EndExpired })

			// The person closes it earlier.
			for _, open := range []bool{true, false} {
				status, body = p.window(t, bob, key, open)
				want(t, "open and close", status, body, http.StatusNoContent, "")
			}
			p.refusedAs(t, "closed by the person", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 4)
			p.wantEvent(t, events.ApprovalWindowClosed, "bob.brown", func(e events.Record) bool { return e.Data["reason"] == approve.EndPerson })

			// «This was not me» closes the sign-in and tells the
			// administrators.
			status, body = p.window(t, bob, key, true)
			want(t, "open again", status, body, http.StatusNoContent, "")
			if err := p.hold(t, upn, bobPass).answer(t); err != nil {
				t.Fatalf("open again: %v", err)
			}
			list := p.requests(t, bob, 0).SignIns
			i := slices.IndexFunc(list, func(s webapi.PortalSignIn) bool { return !s.Refused })
			if i < 0 {
				t.Fatalf("the sign-in is not listed: %+v", list)
			}
			status, body = p.disown(t, dan, danKey, list[i].ID)
			want(t, "another person", status, body, http.StatusConflict, "approval_gone")
			status, body = p.disown(t, bob, key, list[i].ID)
			want(t, "not me", status, body, http.StatusNoContent, "")
			p.refusedAs(t, "after «This was not me»", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 5)
			ev = p.wantEvent(t, events.ApprovalDecided, "bob.brown", func(e events.Record) bool { return e.Data["decision"] == "not_me" })
			if ev.Level != events.LevelHigh || ev.ClientIP != "127.0.0.1" || ev.Profile != "app" || ev.Data["by"] != approve.ByPortal || ev.Data["id"] != list[i].ID {
				t.Errorf("event %+v", ev)
			}
			p.wantEvent(t, events.ApprovalWindowClosed, "bob.brown", func(e events.Record) bool { return e.Data["reason"] == approve.EndNotMe })

			schematest.Check(t, p.events("", nil)...)
			for _, s := range []string{bobPass, "dan.davis-pass", "not-the-password"} {
				if strings.Contains(p.r.logs.String(), s) {
					t.Errorf("the output holds %q", s)
				}
			}
		})
	}
}

// TestStage37d_NotMeCounts: «This was not me» about a sign-in counts as a
// failure of its address; sign-ins that were not open count for nobody.
func TestStage37d_NotMeCounts(t *testing.T) {
	p := startAhead(t, "proxy", "totp_or_approve", "[ratelimit.ip]\nmax_failures = 2\nwindow = \"10m\"\nlock_duration = \"10m\"\n")
	const upn = "bob.brown@test.aldap"
	key := makeBrowserKey()
	secret := p.connect(t, "bob.brown", bobPass)
	p.connect(t, "dan.davis", "dan.davis-pass")
	bob := p.person(t, "bob.brown", bobPass, secret, key)
	// With totp_or_approve a code opens at once, without the window.
	p.b.clk.add(time.Minute)
	if err := p.hold(t, upn, bobPass+"@"+p.stepCode(secret, 0)).answer(t); err != nil {
		t.Fatalf("the password with a code: %v", err)
	}
	blocked := func() bool {
		return len(p.events(events.Lock, nil)) != 0
	}
	// The address counts each account once: the failure of another account
	// is the first of the two that block it.
	p.refusedAs(t, "wrong password of another account", p.hold(t, "dan.davis@test.aldap", "not-the-password").answer(t), "dan.davis", upstream.ReasonInvalidPassword, 1)
	for i := range 3 {
		p.refusedAs(t, "not open", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, i+1)
	}
	list := p.requests(t, bob, 0).SignIns
	if blocked() || len(list) != 1 || list[0].Count != 3 {
		t.Fatalf("sign-ins that were not open: blocked %v, listed %+v", blocked(), list)
	}
	status, body := p.disown(t, bob, key, list[0].ID)
	want(t, "not me", status, body, http.StatusNoContent, "")
	eventually(t, "the address is blocked", blocked)
	schematest.Check(t, p.events("", nil)...)
}
