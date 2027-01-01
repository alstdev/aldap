//go:build integration

package main

// Integration tests of the confirmation of sign-ins by the person (SPEC.md
// §36.1–§36.4, TESTING.md 310–313, 315–318, 322, 324, 359) on a running
// core: a bind over TLS waits, the person answers on the user page.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// startApprovals is startCodePage with an application that asks people to
// confirm sign-ins; the term is longer than the tests run.
func startApprovals(t *testing.T, mode, factor, extra string) *pageRun {
	t.Helper()
	return &pageRun{panelRun: startPanelProfile(t, mode, pageGroups, pageClient(t)+"base_url = \"https://portal.example.org\"\n"+extra, replicaApp+"second_factor = \""+factor+"\"\napprove_timeout = \"5m\"\n")}
}

// held is a sign-in to the application that waits for its answer.
type held struct {
	conn *ldap.Conn
	done chan error
}

// hold starts a sign-in on a connection of its own.
func (p *pageRun) hold(t *testing.T, name, password string) held {
	t.Helper()
	h := held{conn: p.r.ldaps(t), done: make(chan error, 1)}
	t.Cleanup(func() { _ = h.conn.Close() })
	go func() { h.done <- h.conn.Bind(name, password) }()
	return h
}

// answer is what the application gets; the sign-in must not wait longer.
func (h held) answer(t *testing.T) error {
	t.Helper()
	select {
	case err := <-h.done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the application still waits")
		return nil
	}
}

// refusedAs checks a refused sign-in and its reason in the log.
func (p *pageRun) refusedAs(t *testing.T, what string, err error, account string, reason upstream.Reason, n int) {
	t.Helper()
	if ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("%s: %v", what, err)
	}
	eventually(t, what+": "+string(reason), func() bool {
		return len(p.events(events.BindFail, func(e events.Record) bool { return strings.HasPrefix(e.Account, account) && e.Reason == string(reason) })) == n
	})
}

// requests reads the page of the person until n requests wait.
func (p *pageRun) requests(t *testing.T, l webapi.PortalLogin, n int) webapi.PortalApprovals {
	t.Helper()
	var out webapi.PortalApprovals
	eventually(t, "requests on the page", func() bool {
		out = webapi.PortalApprovals{}
		status, body := p.page(t, http.MethodGet, "approvals", l, nil, &out)
		want(t, "requests", status, body, http.StatusOK, "")
		return len(out.Requests) == n
	})
	return out
}

// answerWith sends an answer to a request signed by the key k.
func (p *pageRun) answerWith(t *testing.T, l webapi.PortalLogin, k browserKey, id, answer string) (int, string) {
	t.Helper()
	var ch webapi.PageChallenge
	status, body := p.page(t, http.MethodPost, "session/challenge", l, struct{}{}, &ch)
	want(t, "challenge", status, body, http.StatusOK, "")
	msg := webapi.PageActionMessage(ch.Challenge, webapi.SignApproval, webapi.ApprovalDigest(answer, id))
	return p.page(t, http.MethodPost, "approvals/answer", l, webapi.PortalApprovalAnswer{ID: id, Answer: answer,
		ActionProof: webapi.ActionProof{Challenge: ch.Challenge, Signature: k.sign(t, msg)}}, nil)
}

// person signs an account in to the user page with its key and a code.
func (p *pageRun) person(t *testing.T, name, password string, secret []byte, k browserKey) webapi.PortalLogin {
	t.Helper()
	p.later()
	return p.personNow(t, name, password, secret, k)
}

// personNow is person without the time that ends the other sessions.
func (p *pageRun) personNow(t *testing.T, name, password string, secret []byte, k browserKey) webapi.PortalLogin {
	t.Helper()
	status, body, l := p.keyLogin(t, name, password, p.stepCode(secret, 0), k.text)
	want(t, "sign-in of "+name, status, body, http.StatusOK, "")
	return l
}

// TestStage37c_Approve is TESTING.md 310, 312, 315, 316, 318 and 322 in
// both modes: the right password waits for the person, every other one is
// refused without a request; only the session of that person with a code
// and a signature answers; an administrator only cancels.
func TestStage37c_Approve(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startApprovals(t, mode, "approve", "")
			const upn, danPass = "bob.brown@test.aldap", "dan.davis-pass"
			p.refusedAs(t, "no 2FA", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveNotEnrolled, 1)
			bobKey, danKey := makeBrowserKey(), makeBrowserKey()
			bobSecret, danSecret := p.connect(t, "bob.brown", bobPass), p.connect(t, "dan.davis", danPass)
			bob := p.person(t, "bob.brown", bobPass, bobSecret, bobKey)
			dan := p.personNow(t, "dan.davis", danPass, danSecret, danKey)
			p.refusedAs(t, "wrong password", p.hold(t, upn, "not-the-password").answer(t), "bob.brown", upstream.ReasonInvalidPassword, 1)
			if n := len(p.events(events.ApprovalRequested, nil)); n != 0 {
				t.Fatalf("%d requests without the right password", n)
			}

			// The request, with one bind in the directory.
			before := p.r.dc.Calls().UserBinds()
			h := p.hold(t, upn, bobPass)
			req := p.requests(t, bob, 1).Requests[0]
			if req.ClientIP != "127.0.0.1" || req.Title == "" || !req.Expires.Equal(req.Requested.Add(5*time.Minute)) {
				t.Errorf("request %+v", req)
			}
			// Nobody else sees or answers it, and the answer is the one of
			// an identifier that does not exist.
			if n := len(p.requests(t, dan, 0).Requests); n != 0 {
				t.Errorf("another person sees %d requests", n)
			}
			status, foreign := p.answerWith(t, dan, danKey, req.ID, webapi.AnswerApprove)
			want(t, "another person", status, foreign, http.StatusConflict, "approval_gone")
			status, unknown := p.answerWith(t, dan, danKey, strings.Repeat("0", 32), webapi.AnswerApprove)
			want(t, "unknown request", status, unknown, http.StatusConflict, "approval_gone")
			if foreign != unknown {
				t.Errorf("the answers tell a foreign request from an unknown one:\n%s\n%s", foreign, unknown)
			}
			status, body := p.page(t, http.MethodPost, "approvals/answer", bob, webapi.PortalApprovalAnswer{ID: req.ID, Answer: webapi.AnswerApprove}, nil)
			want(t, "unsigned", status, body, http.StatusForbidden, "action_unsigned")
			select {
			case err := <-h.done:
				t.Fatalf("answered without the person: %v", err)
			default:
			}
			status, body = p.answerWith(t, bob, bobKey, req.ID, webapi.AnswerApprove)
			want(t, "approve", status, body, http.StatusNoContent, "")
			if err := h.answer(t); err != nil {
				t.Fatalf("a confirmed sign-in: %v", err)
			}
			if n := p.r.dc.Calls().UserBinds() - before; n != 1 {
				t.Errorf("the directory saw %d binds", n)
			}
			status, body = p.answerWith(t, bob, bobKey, req.ID, webapi.AnswerDeny)
			want(t, "the second answer", status, body, http.StatusConflict, "approval_gone")

			// The same application checks the sign-in again.
			if err := p.hold(t, upn, bobPass).answer(t); err != nil {
				t.Fatalf("the repeat: %v", err)
			}
			for _, how := range []string{"given", "repeated"} {
				p.wantEvent(t, events.BindOK, upn, func(e events.Record) bool { return e.Data["approval"] == how })
			}

			// Later the person declines, then says it was somebody else.
			p.b.clk.add(approve.RepeatFor)
			h = p.hold(t, upn, bobPass)
			status, body = p.answerWith(t, bob, bobKey, p.requests(t, bob, 1).Requests[0].ID, webapi.AnswerDeny)
			want(t, "deny", status, body, http.StatusNoContent, "")
			p.refusedAs(t, "declined", h.answer(t), "bob.brown", upstream.ReasonApproveDenied, 1)
			h = p.hold(t, upn, bobPass)
			status, body = p.answerWith(t, bob, bobKey, p.requests(t, bob, 1).Requests[0].ID, webapi.AnswerNotMe)
			want(t, "not me", status, body, http.StatusNoContent, "")
			p.refusedAs(t, "not me", h.answer(t), "bob.brown", upstream.ReasonApproveDenied, 2)
			ev := p.wantEvent(t, events.ApprovalDecided, "bob.brown", func(e events.Record) bool { return e.Data["decision"] == "not_me" })
			if ev.Level != events.LevelHigh || ev.ClientIP != "127.0.0.1" || ev.Profile != "app" || ev.Data["by"] != approve.ByPortal {
				t.Errorf("event %+v", ev)
			}

			// An administrator sees the request and cancels it; no call of
			// the console approves, and its session opens no page of people.
			em := p.rescue(t)
			status, body = p.do(t, http.MethodGet, "users/"+ev.Account, em, nil, nil)
			want(t, "the card of the event", status, body, http.StatusOK, "")
			h = p.hold(t, upn, bobPass)
			id := p.requests(t, bob, 1).Requests[0].ID
			var list []api.Approval
			status, body = p.do(t, http.MethodGet, "approvals", em, nil, &list)
			want(t, "requests in the admin panel", status, body, http.StatusOK, "")
			if len(list) != 1 || list[0].ID != id || list[0].Account != "bob.brown" || list[0].Profile != "app" {
				t.Errorf("requests in the admin panel: %+v", list)
			}
			for _, word := range []string{"approve", "answer", "decide"} {
				status, body = p.do(t, http.MethodPost, "approvals/"+id+"/"+word, em, struct{}{}, nil)
				want(t, "the admin panel: "+word, status, body, http.StatusNotFound, "not_found")
			}
			status, _ = p.page(t, http.MethodPost, "approvals/answer", webapi.PortalLogin{Session: em.Session, CSRF: em.CSRF},
				webapi.PortalApprovalAnswer{ID: id, Answer: webapi.AnswerApprove}, nil)
			if status/100 == 2 {
				t.Error("the session of the admin panel answered as a person")
			}
			status, body = p.do(t, http.MethodPost, "approvals/"+id+"/cancel", em, struct{}{}, nil)
			want(t, "cancel", status, body, http.StatusNoContent, "")
			p.refusedAs(t, "canceled", h.answer(t), "bob.brown", upstream.ReasonApproveCanceled, 1)
			p.wantEvent(t, events.ApprovalDecided, "bob.brown", func(e events.Record) bool {
				return e.Data["decision"] == "canceled" && e.Data["by"] == approve.ByAdmin
			})
			eventually(t, "the action of the administrator", func() bool {
				return len(p.events(events.AdminAction, func(e events.Record) bool {
					return e.Data["action"] == webapi.ActionApprovalCancel && e.Data["target"] == "bob.brown" && e.Data["by"] != ""
				})) == 1
			})

			// The profile next to it asks for nothing.
			if err := p.r.plainBind(t, upn, bobPass); err != nil {
				t.Errorf("the profile without a confirmation: %v", err)
			}
			schematest.Check(t, p.events("", nil)...)
			for _, s := range []string{bobPass, danPass, "not-the-password"} {
				if strings.Contains(p.r.logs.String(), s) {
					t.Errorf("the output holds %q", s)
				}
			}
		})
	}
}

// TestStage37c_Waiting is TESTING.md 317 and 324: at most three requests
// of an account wait, a closed connection ends its request, a request
// survives nothing of the core's end, and none of it takes the time of
// the term.
func TestStage37c_Waiting(t *testing.T) {
	p := startApprovals(t, "proxy", "approve", "")
	const upn = "bob.brown@test.aldap"
	key := makeBrowserKey()
	bob := p.person(t, "bob.brown", bobPass, p.connect(t, "bob.brown", bobPass), key)
	open := make([]held, 0, approve.MaxPerAccount)
	for range approve.MaxPerAccount {
		open = append(open, p.hold(t, upn, bobPass))
	}
	p.requests(t, bob, approve.MaxPerAccount)
	p.refusedAs(t, "one more", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveBusy, 1)

	// Others sign in meanwhile, and the application that gives up takes
	// its request with it.
	if err := p.r.plainBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Errorf("another person while requests wait: %v", err)
	}
	_ = open[0].conn.Close()
	p.requests(t, bob, approve.MaxPerAccount-1)
	eventually(t, "the event of the closed connection", func() bool {
		return len(p.events(events.ApprovalDecided, func(e events.Record) bool {
			_, by := e.Data["by"]
			return e.Data["decision"] == "canceled" && !by
		})) == 1
	})

	// The approval of one is not the approval of the other.
	status, body := p.answerWith(t, bob, key, p.requests(t, bob, 2).Requests[0].ID, webapi.AnswerApprove)
	want(t, "approve", status, body, http.StatusNoContent, "")
	p.requests(t, bob, 1)

	// The confirmed one gets in; the end of the core ends the other one at
	// once.
	left := open[1]
	select {
	case err := <-open[1].done:
		left = open[2]
		if err != nil {
			t.Errorf("the confirmed sign-in: %v", err)
		}
	case err := <-open[2].done:
		if err != nil {
			t.Errorf("the confirmed sign-in: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no sign-in was answered")
	}
	p.stopWeb()
	start := time.Now()
	p.r.d.stop()
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("the core waited %s for its end", d)
	}
	if left.answer(t) == nil {
		t.Error("a sign-in nobody confirmed got in at the end of the core")
	}
}

// TestStage37c_Pause is TESTING.md 317: denials in a row stop the requests
// of the account; the page says until when, and after that the person is
// asked again.
func TestStage37c_Pause(t *testing.T) {
	p := startApprovals(t, "vault", "approve", "[approve]\ndenied_limit = 2\npause = \"1m\"\n")
	const upn = "bob.brown@test.aldap"
	key := makeBrowserKey()
	secret := p.connect(t, "bob.brown", bobPass)
	bob := p.person(t, "bob.brown", bobPass, secret, key)
	for range 2 {
		h := p.hold(t, upn, bobPass)
		status, body := p.answerWith(t, bob, key, p.requests(t, bob, 1).Requests[0].ID, webapi.AnswerDeny)
		want(t, "deny", status, body, http.StatusNoContent, "")
		_ = h.answer(t)
	}
	p.refusedAs(t, "during the pause", p.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApprovePaused, 1)
	ev := p.wantEvent(t, events.ApprovalPaused, "bob.brown", nil)
	if ev.Level != events.LevelHigh || ev.Data["cause"] != approve.CauseDenied {
		t.Errorf("event %+v", ev)
	}
	if l := p.requests(t, bob, 0); l.PausedUntil == nil || !l.PausedUntil.Equal(p.b.clk.now().Add(time.Minute)) {
		t.Errorf("the page tells of the pause: %+v", l)
	}
	schematest.Check(t, p.events("", nil)...)
	p.b.clk.add(time.Minute)
	h := p.hold(t, upn, bobPass)
	l := p.requests(t, bob, 1)
	if l.PausedUntil != nil {
		t.Errorf("a pause after its end: %+v", l)
	}
	status, body := p.answerWith(t, bob, key, l.Requests[0].ID, webapi.AnswerApprove)
	want(t, "approve", status, body, http.StatusNoContent, "")
	if err := h.answer(t); err != nil {
		t.Errorf("after the pause: %v", err)
	}
}

// TestStage37c_Either is TESTING.md 311 with the passwords of the
// directory: a good code after the sign gets in at once, a wrong one is
// refused and never a request, a password alone is one; the directory
// sees at most one bind each time.
func TestStage37c_Either(t *testing.T) {
	p := startApprovals(t, "vault", "totp_or_approve", "")
	const upn = "bob.brown@test.aldap"
	key := makeBrowserKey()
	secret := p.connect(t, "bob.brown", bobPass)
	bob := p.person(t, "bob.brown", bobPass, secret, key)
	p.b.clk.add(time.Minute) // the code of the sign-in is used up
	for _, tc := range []struct {
		name, password string
		reason         upstream.Reason
		sent           int64
	}{
		{"code", bobPass + "@" + p.stepCode(secret, 0), "", 1},
		{"wrong code", bobPass + "@" + p.badCode(secret), upstream.ReasonTOTPInvalid, 0},
		{"digits without the sign", bobPass + p.stepCode(secret, 1), upstream.ReasonInvalidPassword, 1},
	} {
		sent, err := p.sent(t, upn, tc.password)
		if sent != tc.sent {
			t.Errorf("%s: the directory saw %d binds, want %d", tc.name, sent, tc.sent)
		}
		if tc.reason == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		p.refusedAs(t, tc.name, err, "bob.brown", tc.reason, 1)
	}
	if n := len(p.events(events.ApprovalRequested, nil)); n != 0 {
		t.Fatalf("%d requests of sign-ins with a code", n)
	}
	before := p.r.dc.Calls().UserBinds()
	h := p.hold(t, upn, bobPass)
	status, body := p.answerWith(t, bob, key, p.requests(t, bob, 1).Requests[0].ID, webapi.AnswerApprove)
	want(t, "approve", status, body, http.StatusNoContent, "")
	if err := h.answer(t); err != nil || p.r.dc.Calls().UserBinds()-before != 1 {
		t.Errorf("without a code: %v, %d binds", err, p.r.dc.Calls().UserBinds()-before)
	}
}

// TestStage37c_Session is TESTING.md 312: a session from before the 2FA in
// force does not answer; the page of a person without such an application
// has no requests.
func TestStage37c_Session(t *testing.T) {
	p := startApprovals(t, "vault", "approve", "")
	v := p.r.d.state.vault
	p.connect(t, "bob.brown", bobPass)
	key := p.r.ownAccount(t, "bob.brown").Key
	at := p.b.clk.now()
	for _, tc := range []struct {
		name  string
		since time.Time
		want  bool
	}{{"no code", time.Time{}, false}, {"before the 2FA", at.Add(-time.Minute), false}, {"after it", at.Add(time.Minute), true}} {
		if ok, err := v.mayAnswer(key, tc.since); err != nil || ok != tc.want {
			t.Errorf("%s: %v, %v", tc.name, ok, err)
		}
	}
	if err := v.twofa.ResetTOTP(p.r.ownAccount(t, "bob.brown"), "a.admin"); err != nil {
		t.Fatal(err)
	}
	if ok, err := v.mayAnswer(key, at.Add(time.Minute)); err != nil || ok {
		t.Errorf("after a reset of the 2FA: %v, %v", ok, err)
	}
	other := startCodePage(t, "proxy", "")
	l := other.person(t, "bob.brown", bobPass, other.connect(t, "bob.brown", bobPass), makeBrowserKey())
	status, body := other.page(t, http.MethodGet, "approvals", l, nil, nil)
	want(t, "requests where nobody is asked", status, body, http.StatusNotFound, "not_found")
}
