package portal

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

const (
	requestOne = "0123456789abcdef0123456789abcdef"
	requestTwo = "fedcba9876543210fedcba9876543210"
)

// withRequests gives the person requests to confirm a sign-in.
func withRequests(e *env, ids ...string) {
	e.core.set(func(f *fakeCore) {
		f.account.TOTP = true
		f.approvals = &core.PortalApprovals{Coded: true}
		titles := []string{"Chat", "Mail"}
		for i, id := range ids {
			f.approvals.Requests = append(f.approvals.Requests, core.PortalApproval{ID: id, Title: titles[i%2], ClientIP: "198.51.100.7",
				Requested: testNow, Expires: testNow.Add(30 * time.Second)})
		}
		f.account.Approvals = new(len(ids))
	})
}

func answerForm(id, answer string) url.Values {
	return url.Values{"id": {id}, "answer": {answer}}
}

// TestApprovals_Page: the page names the application, the address and the
// times of every request and signs each answer for itself; without
// requests it says so (SPEC §36.3, TESTING 311).
func TestApprovals_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withRequests(e, requestOne, requestTwo)
	e.signIn()
	r := e.get(pathApprove)
	if r.Code != http.StatusOK {
		t.Fatalf("%d\n%s", r.Code, r.body)
	}
	for _, want := range []string{`id="` + requestOne + `"`, `id="` + requestTwo + `"`, "Chat", "Mail", "198.51.100.7", "<title>(2) ",
		`data-sign-digest="approve:` + requestOne + `"`, `data-sign-digest="deny:` + requestOne + `"`, `data-sign-digest="not_me:` + requestTwo + `"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page has no %q\n%s", want, r.body)
		}
	}
	if n := strings.Count(r.body, `data-page-sign="approval"`); n != 6 {
		t.Errorf("%d forms, want 6", n)
	}
	withRequests(e)
	r = e.get(pathApprove)
	e.has(r, "portal.approvals.none", "portal.approvals.refresh")
	if strings.Contains(r.body, "data-page-sign") {
		t.Error("a form without a request")
	}
	// The home page tells how many wait.
	withRequests(e, requestOne)
	if r = e.get(pathHome); !strings.Contains(r.body, "1 request is waiting") || !strings.Contains(r.body, `href="`+pathApprove+`"`) {
		t.Errorf("the home page\n%s", r.body)
	}
	// Nobody asks this person: no page and no line.
	e.core.set(func(f *fakeCore) { f.approvals, f.account.Approvals = nil, nil })
	if r = e.get(pathApprove); r.Code != http.StatusNotFound {
		t.Errorf("without applications: %d", r.Code)
	}
	e.hasNot(e.get(pathHome), "portal.approvals.title")
}

// TestApprovals_Answer: every answer reaches the core once and the page
// tells what it did; the second answer is told the request is over
// (TESTING 311, 312).
func TestApprovals_Answer(t *testing.T) {
	t.Parallel()
	for answer, notice := range map[string]string{core.AnswerApprove: "portal.approvals.approved", core.AnswerDeny: "portal.approvals.denied",
		core.AnswerNotMe: "portal.approvals.not_me"} {
		e := newEnv(t)
		withRequests(e, requestOne, requestTwo)
		e.signIn()
		r := e.actSigned(pathApprove, answerForm(requestOne, answer))
		if want := pathApprove + "?notice=" + answer; r.Code != http.StatusSeeOther || r.Header().Get("Location") != want {
			t.Fatalf("%s: %d %q\n%s", answer, r.Code, r.Header().Get("Location"), r.body)
		}
		r = e.get(r.Header().Get("Location"))
		e.has(r, notice)
		if strings.Contains(r.body, requestOne) || !strings.Contains(r.body, requestTwo) {
			t.Errorf("%s: the list after the answer\n%s", answer, r.body)
		}
		if got := strings.Contains(r.body, `btn panel-action link-start" href="`+pathChange+`"`); got != (answer == core.AnswerNotMe) {
			t.Errorf("%s: the way to change the password: %v", answer, got)
		}
		r = e.actSigned(pathApprove, answerForm(requestOne, core.AnswerApprove))
		if r.Code != http.StatusConflict {
			t.Errorf("%s: the second answer: %d", answer, r.Code)
		}
		e.has(r, "portal.approvals.gone")
		e.core.set(func(f *fakeCore) {
			if !slices.Equal(f.answers, []string{answer + ":" + requestOne}) {
				t.Errorf("answers %q", f.answers)
			}
		})
	}
}

// TestApprovals_Refused: nothing is answered without a signature, by a
// session without a 2FA code, with a broken form or by a link
// (SPEC §36.6, TESTING 311, 359).
func TestApprovals_Refused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withRequests(e, requestOne)
	e.signIn()
	r := e.act(pathApprove, answerForm(requestOne, core.AnswerApprove))
	if r.Code != http.StatusForbidden {
		t.Errorf("without a signature: %d", r.Code)
	}
	e.has(r, "portal.sign.unsigned")
	for name, form := range map[string]url.Values{
		"no answer":       answerForm(requestOne, ""),
		"another answer":  answerForm(requestOne, "allow"),
		"no request":      answerForm("", core.AnswerApprove),
		"a short request": answerForm("0123", core.AnswerApprove),
	} {
		if r := e.actSigned(pathApprove, form); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	form := answerForm(requestOne, core.AnswerApprove)
	form.Set("csrf", "another")
	if r := e.actSigned(pathApprove, form); r.Code != http.StatusForbidden {
		t.Errorf("a foreign form: %d", r.Code)
	}
	if r := e.get(pathApprove + "?answer=approve&id=" + requestOne); r.Code != http.StatusOK {
		t.Errorf("a link: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) { f.approvals.Coded = false })
	r = e.actSigned(pathApprove, answerForm(requestOne, core.AnswerApprove))
	if r.Code != http.StatusForbidden || strings.Contains(r.body, requestOne) {
		t.Errorf("a session without a code: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.approvals.code.title", "portal.sign.again")
	r = e.get(pathApprove)
	e.has(r, "portal.approvals.code.title")
	e.hasNot(r, "portal.approvals.none")
	e.core.set(func(f *fakeCore) {
		if len(f.answers) != 0 {
			t.Errorf("answers %q", f.answers)
		}
	})
}

// TestApprovals_SignInFirst: a link to a request leads through the sign-in
// and the 2FA code back to the list.
func TestApprovals_SignInFirst(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withRequests(e, requestOne)
	e.core.set(func(f *fakeCore) { f.step = core.StepTOTP })
	r := e.get(pathApprove)
	at := r.Header().Get("Location")
	if at != pathSignIn+"?next=approvals" {
		t.Fatalf("%d %q", r.Code, at)
	}
	if r = e.get(at); !strings.Contains(r.body, `name="next" value="approvals"`) {
		t.Fatalf("the sign-in forgets the page\n%s", r.body)
	}
	form := signInForm(testUser, testPassword)
	form.Set("next", "approvals")
	if r = e.post(pathSignIn, form); r.Header().Get("Location") != pathCode+"?next=approvals" {
		t.Fatalf("after the password: %q", r.Header().Get("Location"))
	}
	if r = e.act(pathCode, url.Values{"otp": {testCode}, "next": {"approvals"}}); r.Header().Get("Location") != pathApprove {
		t.Errorf("after the code: %q", r.Header().Get("Location"))
	}
	// An ended session comes back to the list too.
	e.core.failWith("approvals", core.ErrSession)
	if r = e.get(pathApprove); r.Header().Get("Location") != pathSignIn+"?notice=ended&next=approvals" {
		t.Errorf("an ended session: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestApprovals_Quiet: the list that follows the requests by itself does
// not extend the session: neither the question of the script nor the page
// it opens again (SPEC §36.3, §36.6).
func TestApprovals_Quiet(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withRequests(e, requestOne)
	e.signIn()
	r := e.get(pathApprove)
	if len(sessionCookies(r)) != 1 {
		t.Fatal("the page a person opens replaces the cookie")
	}
	_, seen, _ := strings.Cut(r.body, `data-approvals="`)
	seen, _, _ = strings.Cut(seen, `"`)
	extended := e.core.called("session")
	ask := func(seen string) resp { return e.get(pathApproveChanged + "?seen=" + seen + "&at=1") }
	if r = ask(seen); r.Code != http.StatusNoContent || r.body != "" {
		t.Errorf("nothing changed: %d %q", r.Code, r.body)
	}
	withRequests(e, requestOne, requestTwo)
	if r = ask(seen); r.Code != http.StatusOK || r.Header().Get("Content-Type") != "image/gif" || r.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("a new request: %d %v", r.Code, r.Header())
	}
	r = e.get(pathApprove + "?" + keyRefresh)
	if r.Code != http.StatusOK || !strings.Contains(r.body, requestTwo) || len(sessionCookies(r)) != 0 {
		t.Errorf("the page opened again: %d, cookies %q", r.Code, sessionCookies(r))
	}
	if n := e.core.called("session"); n != extended {
		t.Errorf("the session was extended %d times by the script", n-extended)
	}
	// The core is down: nothing changed as far as anybody knows; an ended
	// session is a change.
	e.core.failWith("approvals", core.ErrUnavailable)
	if r = ask(seen); r.Code != http.StatusNoContent {
		t.Errorf("the core is down: %d", r.Code)
	}
	e.core.failWith("approvals", core.ErrSession)
	if r = ask(seen); r.Code != http.StatusOK {
		t.Errorf("an ended session: %d", r.Code)
	}
}

// TestApprovals_Paused: a pause is told with its end.
func TestApprovals_Paused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	withRequests(e)
	until := testNow.Add(30 * time.Minute)
	e.core.set(func(f *fakeCore) { f.approvals.PausedUntil = &until })
	e.signIn()
	e.has(e.get(pathApprove), "portal.approvals.none")
	if r := e.get(pathApprove); !strings.Contains(r.body, "do not let you in") {
		t.Errorf("no word of the pause\n%s", r.body)
	}
}
