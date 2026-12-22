package webapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/totp"
)

// approvalEnv is the user page with a queue of requests.
func approvalEnv(t *testing.T) (*env, *fakePortal, *approve.Queue) {
	t.Helper()
	e, page := pageEnv(t)
	page.queue = approve.New(approve.Options{Events: e.ev, Now: e.clk.now})
	page.queue.Configure(approve.Settings{UnansweredLimit: 5, DeniedLimit: 3, Pause: 15 * time.Minute})
	return e, page, page.queue
}

// asks opens a request of the account of key.
func asks(t *testing.T, q *approve.Queue, key string) *approve.Waiting {
	t.Helper()
	w, d, err := q.Open(approve.Ask{Key: key, Account: strings.TrimPrefix(key, "k-"), Profile: "wiki", IP: "198.51.100.20", By: []string{approve.ByPortal}, Timeout: 30 * time.Second})
	if err != nil || w == nil {
		t.Fatalf("request: %v %q", err, d)
	}
	return w
}

// heard is the answer the bind of w got; "" while it waits.
func heard(q *approve.Queue, w *approve.Waiting) approve.Decision {
	for _, r := range q.All() {
		if r.ID == w.ID {
			return ""
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return w.Wait(ctx)
}

// coded signs victor in with the password and the 2FA code.
func (e *env) codedSignIn(k browserKey) PortalLogin {
	e.t.Helper()
	e.clk.add(totp.Period)
	return e.userCode(e.keySignIn("victor", victorPass, k, ""))
}

func (e *env) approvals(l PortalLogin) (PortalApprovals, resp) {
	e.t.Helper()
	r := e.page(l, "GET", "approvals", nil)
	var out PortalApprovals
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &out); err != nil {
			e.t.Fatal(err)
		}
	}
	return out, r
}

// answerOf signs the answer of a person with k over a fresh challenge.
func (e *env) answerOf(l PortalLogin, k browserKey, answer, id string) PortalApprovalAnswer {
	e.t.Helper()
	ch := e.pageChallenge(l, "")
	return PortalApprovalAnswer{ID: id, Answer: answer, ActionProof: ActionProof{Challenge: ch.Challenge,
		Signature: k.sign(e.t, PageActionMessage(ch.Challenge, SignApproval, ApprovalDigest(answer, id)))}}
}

// TestApprovals_Answer is TESTING 310: the person sees the own requests
// and answers each of them once.
func TestApprovals_Answer(t *testing.T) {
	for answer, want := range map[string]approve.Decision{AnswerApprove: approve.Approved, AnswerDeny: approve.Denied, AnswerNotMe: approve.NotMe} {
		t.Run(answer, func(t *testing.T) {
			e, _, q := approvalEnv(t)
			asks(t, q, "k-victor")
			foreign := asks(t, q, "k-uma")
			l := e.codedSignIn(testKey)
			// The term went on while victor signed in.
			w := asks(t, q, "k-victor")
			list, _ := e.approvals(l)
			if !list.Coded || len(list.Requests) != 1 || list.Requests[0].ID != w.ID || list.Requests[0].Title != "wiki" || list.Requests[0].ClientIP != "198.51.100.20" {
				t.Fatalf("the list: %+v", list)
			}
			if r := e.page(l, "POST", "approvals/answer", e.answerOf(l, testKey, answer, w.ID)); r.status != http.StatusNoContent {
				t.Fatalf("answer: %d %s", r.status, r.body)
			}
			if got := heard(q, w); got != want {
				t.Errorf("the bind heard %q, want %q", got, want)
			}
			// Answered, unknown, of another person: the same refusal.
			for name, id := range map[string]string{"answered": w.ID, "unknown": strings.Repeat("0", 32), "of another person": foreign.ID} {
				if r := e.page(l, "POST", "approvals/answer", e.answerOf(l, testKey, AnswerApprove, id)); r.status != http.StatusConflict || r.code() != "approval_gone" {
					t.Errorf("%s: %d %s", name, r.status, r.body)
				}
			}
			if list, _ := e.approvals(l); len(list.Requests) != 0 {
				t.Errorf("still listed: %+v", list.Requests)
			}
		})
	}
}

// TestApprovals_Unsigned is TESTING 359 for the answers: without the
// signature of the browser over exactly this answer nothing is approved.
func TestApprovals_Unsigned(t *testing.T) {
	e, _, q := approvalEnv(t)
	l := e.codedSignIn(testKey)
	plain := e.codedSignIn(browserKey{})
	w := asks(t, q, "k-victor")
	refused := func(what string, r resp, status int, code string) {
		t.Helper()
		if r.status != status || r.code() != code {
			t.Errorf("%s: %d %s", what, r.status, r.body)
		}
		if got := heard(q, w); got != "" {
			t.Fatalf("%s: the bind heard %q", what, got)
		}
	}
	refused("a browser without a key", e.page(plain, "POST", "approvals/answer", PortalApprovalAnswer{ID: w.ID, Answer: AnswerApprove}), http.StatusConflict, ReasonNoSessionKey)
	refused("no signature", e.page(l, "POST", "approvals/answer", PortalApprovalAnswer{ID: w.ID, Answer: AnswerApprove}), http.StatusForbidden, "action_unsigned")
	good := e.answerOf(l, testKey, AnswerApprove, w.ID)
	refused("another address", e.pageFrom(l, "203.0.113.200", "POST", "approvals/answer", good), http.StatusConflict, EndAddressChanged)
	refused("no token of the session", e.page(PortalLogin{Session: l.Session, CSRF: "x"}, "POST", "approvals/answer", good), http.StatusForbidden, "csrf_failed")
	for name, body := range map[string]PortalApprovalAnswer{"no answer": {ID: w.ID}, "an unknown answer": {ID: w.ID, Answer: "approve_all"}, "no request": {Answer: AnswerApprove}} {
		body.ActionProof = good.ActionProof
		refused(name, e.page(l, "POST", "approvals/answer", body), http.StatusBadRequest, "bad_request")
	}

	// A signature of one answer does not carry another: it was not made by
	// a page of the session, which ends.
	for name, signed := range map[string]func(id string) PortalApprovalAnswer{
		"a denial sent as an approval":  func(id string) PortalApprovalAnswer { return PortalApprovalAnswer{Answer: AnswerDeny, ID: id} },
		"the answer to another request": func(string) PortalApprovalAnswer { return PortalApprovalAnswer{Answer: AnswerApprove, ID: "other"} },
	} {
		e.clk.add(time.Minute)
		s := e.codedSignIn(testKey)
		w = asks(t, q, "k-victor")
		of := signed(w.ID)
		body := e.answerOf(s, testKey, of.Answer, of.ID)
		body.Answer, body.ID = AnswerApprove, w.ID
		refused(name, e.page(s, "POST", "approvals/answer", body), http.StatusUnauthorized, "session_required")
		if got := e.ended(EndProofFailed); len(got) == 0 || got[len(got)-1].Level != events.LevelHigh {
			t.Errorf("%s: events %+v", name, got)
		}
		if _, err := q.Cancel(w.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// TestApprovals_Code is TESTING 311: a session without the 2FA code learns
// nothing and answers nothing, and neither does one from before the 2FA
// was connected again.
func TestApprovals_Code(t *testing.T) {
	e, page, q := approvalEnv(t)
	uma := e.keySignIn("uma", umaPass, testKey, "")
	w := asks(t, q, "k-uma")
	list, r := e.approvals(uma)
	if list.Coded || len(list.Requests) != 0 || strings.Contains(string(r.body), w.ID) || strings.Contains(string(r.body), "198.51.100.20") {
		t.Errorf("without 2FA: %s", r.body)
	}
	r = e.page(uma, "POST", "approvals/answer", e.answerOf(uma, testKey, AnswerApprove, w.ID))
	if r.status != http.StatusForbidden || r.code() != "session_without_code" || heard(q, w) != "" {
		t.Errorf("an answer without 2FA: %d %s", r.status, r.body)
	}
	// The step of the code opens neither call.
	e.clk.add(totp.Period)
	half := e.keySignIn("victor", victorPass, testKey, "")
	for _, c := range [][2]string{{"GET", "approvals"}, {"POST", "approvals/answer"}} {
		if r := e.page(half, c[0], c[1], struct{}{}); r.status != http.StatusForbidden || r.code() != "wrong_step" {
			t.Errorf("before the code %v: %d %s", c, r.status, r.body)
		}
	}
	// The 2FA was reset and connected again: the old session answers no
	// more, a new one does.
	old := e.codedSignIn(testKey)
	e.clk.add(time.Second)
	page.connected = e.clk.now()
	w = asks(t, q, "k-victor")
	if list, _ := e.approvals(old); list.Coded || len(list.Requests) != 0 {
		t.Errorf("a session with the code of the previous 2FA: %+v", list)
	}
	if r := e.page(old, "POST", "approvals/answer", e.answerOf(old, testKey, AnswerApprove, w.ID)); r.status != http.StatusForbidden || r.code() != "session_without_code" || heard(q, w) != "" {
		t.Errorf("an answer of it: %d %s", r.status, r.body)
	}
	l := e.codedSignIn(testKey)
	w = asks(t, q, "k-victor")
	if r := e.page(l, "POST", "approvals/answer", e.answerOf(l, testKey, AnswerApprove, w.ID)); r.status != http.StatusNoContent {
		t.Errorf("a new session: %d %s", r.status, r.body)
	}
}

// TestApprovals_Account: the home page tells how many requests wait, only
// where an application asks for approval; the list does not extend the
// session, so a page left open ends with it.
func TestApprovals_Account(t *testing.T) {
	e, page, q := approvalEnv(t)
	l := e.codedSignIn(testKey)
	waiting := func() *int {
		t.Helper()
		var a PortalAccount
		if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &a) != nil {
			t.Fatalf("account: %d %s", r.status, r.body)
		}
		return a.Approvals
	}
	asks(t, q, "k-victor")
	if n := waiting(); n == nil || *n != 1 {
		t.Errorf("waiting: %v", n)
	}
	page.queue = nil
	if n := waiting(); n != nil {
		t.Errorf("no application asks: %d", *n)
	}
	if _, r := e.approvals(l); r.status != http.StatusNotFound {
		t.Errorf("no application asks: %d %s", r.status, r.body)
	}
	page.queue = q
	for range int(e.web.Portal.SessionIdle.D()/time.Minute) - 1 {
		e.clk.add(time.Minute)
		if _, r := e.approvals(l); r.status != http.StatusOK {
			t.Fatalf("the open page: %d %s", r.status, r.body)
		}
	}
	e.clk.add(time.Minute)
	if _, r := e.approvals(l); r.status != http.StatusUnauthorized {
		t.Errorf("the list extended the session: %d", r.status)
	}
	page.down = true
}

// TestApprovals_Console is TESTING 313 for the console: an administrator
// sees the requests and cancels them, with an event that names the
// administrator; no call of the console approves one.
func TestApprovals_Console(t *testing.T) {
	waiting := []api.Approval{{ID: strings.Repeat("ab", 16), Account: "alice.adams", Profile: "wiki", ClientIP: "198.51.100.20"}}
	for _, tc := range []struct {
		role string
		want int
	}{{config.RoleViewer, http.StatusForbidden}, {config.RoleOperator, http.StatusNoContent}, {config.RoleAdmin, http.StatusNoContent}} {
		t.Run(tc.role, func(t *testing.T) {
			e, p, _ := permitEnv(t, 0)
			p.approvals = waiting
			l := e.sessionAs("sam", tc.role)
			r := e.as(l, "GET", "approvals", nil)
			var list []api.Approval
			if r.status != http.StatusOK || json.Unmarshal(r.body, &list) != nil || len(list) != 1 || list[0].Account != "alice.adams" {
				t.Fatalf("list: %d %s", r.status, r.body)
			}
			id := list[0].ID
			if r := e.as(l, "POST", "approvals/"+id+"/cancel", struct{}{}); r.status != tc.want {
				t.Fatalf("cancel: %d %s", r.status, r.body)
			}
			if got := e.actionsOf(ActionApprovalCancel); (len(got) == 1) != (tc.want == http.StatusNoContent) ||
				len(got) == 1 && (got[0].Data["target"] != "alice.adams" || got[0].Account != "sam" && got[0].Data["by"] != "sam") {
				t.Errorf("admin actions: %+v", got)
			}
			for _, call := range []string{"approve", "deny", "answer", "not_me"} {
				if r := e.as(l, "POST", "approvals/"+id+"/"+call, struct{}{}); r.status != http.StatusNotFound {
					t.Errorf("%s: %d %s", call, r.status, r.body)
				}
			}
		})
	}
	for _, rt := range Routes() {
		if strings.Contains(rt.Path, "approvals") && rt.App == AppAdmin && rt.Method != http.MethodGet && !strings.HasSuffix(rt.Path, "/cancel") {
			t.Errorf("the console has %s %s", rt.Method, rt.Path)
		}
	}
}
