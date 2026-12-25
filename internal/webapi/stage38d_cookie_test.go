package webapi

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/totp"
	"aldap/internal/web/core"
)

// followCookie makes who go on with the cookie the core gives it after a
// 2FA code, as the page and the browser do.
func followCookie(who *core.Caller) {
	who.Renewed = func(id string) { who.Session = id }
}

// stepUp confirms the session l with a fresh 2FA code and returns its new
// cookie.
func (e *env) stepUp(l Login) (Login, resp) {
	e.t.Helper()
	e.clk.add(totp.Period)
	r := e.do(req{method: "POST", path: adminPrefix + "step-up", token: adminToken, session: l.Session, csrf: l.CSRF, oldCookie: true, body: StepUpRequest{Code: e.code()}})
	return Login{Session: r.header.Get(HeaderSession), CSRF: l.CSRF}, r
}

// sessionAs asks for the session with exactly this cookie.
func (e *env) sessionAs(l Login) (SessionInfo, resp) {
	e.t.Helper()
	r := e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session, csrf: l.CSRF, oldCookie: true})
	var in SessionInfo
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &in); err != nil {
			e.t.Fatal(err)
		}
	}
	return in, r
}

// TestStage38d_CookieAfterCode is scenario 479: a 2FA code gives the
// session of the console a new cookie at once; the former one is served for
// a call on its way without the confirmation, then not at all, and the key
// of the browser signs on.
func TestStage38d_CookieAfterCode(t *testing.T) {
	e := newEnv(t)
	first := e.login()
	idle := time.Duration(e.web.Admin.StepUpAfter) + time.Second
	for spent := time.Duration(0); spent < idle; spent += time.Minute {
		e.clk.add(time.Minute)
		if _, r := e.sessionAs(first); r.status != http.StatusOK {
			t.Fatalf("session: %d %s", r.status, r.body)
		}
	}
	if in, _ := e.sessionAs(first); !in.StepUpRequired {
		t.Fatal("the 2FA check of the sign-in is still fresh: the test shows nothing")
	}
	now, r := e.stepUp(first)
	if r.status != http.StatusOK || now.Session == "" || now.Session == first.Session {
		t.Fatalf("step-up: %d, cookie changed: %t", r.status, now.Session != "" && now.Session != first.Session)
	}
	if in, r := e.sessionAs(now); r.status != http.StatusOK || in.StepUpRequired {
		t.Errorf("the new cookie: %d, step-up required %t", r.status, in.StepUpRequired)
	}

	// A call that was on its way: served, but the code does not count for it.
	if in, r := e.sessionAs(first); r.status != http.StatusOK || !in.StepUpRequired {
		t.Errorf("a parallel call with the former cookie: %d, step-up required %t; want served and required", r.status, in.StepUpRequired)
	}
	if r := e.do(req{method: "POST", path: adminPrefix + "locks", token: adminToken, session: first.Session, csrf: first.CSRF, oldCookie: true,
		body: map[string]string{"target": "ip", "key": "192.0.2.7", "duration": "1h", "reason": "test"}}); r.code() != "step_up_required" {
		t.Errorf("a sensitive action with the former cookie: %d %s, want step_up_required", r.status, r.body)
	}
	if _, r := e.sessionAs(now); r.status != http.StatusOK {
		t.Errorf("the parallel call ended the session: %d", r.status)
	}

	// The key of the browser goes on, with the cookie replaced by it too.
	next := e.extend(now, testKey)
	if _, r := e.sessionAs(next); r.status != http.StatusOK || next.Session == now.Session {
		t.Errorf("after a signature: %d", r.status)
	}

	// Later the former cookie gets the sign-in page.
	e.clk.add(confirmGrace)
	if _, r := e.sessionAs(first); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Errorf("the former cookie after %s: %d %s", confirmGrace, r.status, r.body)
	}
	if ev := e.ended(EndOldCookie); len(ev) != 1 || ev[0].Level != events.LevelHigh {
		t.Errorf("a cookie used outside its browser: %+v", ev)
	}
}

// TestStage38d_CookieAfterCode_Unused: a cookie the browser never used,
// given out with a signature before the code, does not outlive the code.
func TestStage38d_CookieAfterCode_Unused(t *testing.T) {
	e := newEnv(t)
	l := e.login()
	unused := e.extend(l, testKey)
	now, r := e.stepUp(l)
	if r.status != http.StatusOK || now.Session == "" {
		t.Fatalf("step-up: %d %s", r.status, r.body)
	}
	if _, r := e.sessionAs(now); r.status != http.StatusOK {
		t.Fatalf("the new cookie: %d", r.status)
	}
	e.clk.add(confirmGrace)
	if _, r := e.sessionAs(unused); r.status != http.StatusUnauthorized {
		t.Errorf("a cookie from before the code: %d, want 401", r.status)
	}
}

// TestStage38d_CookieAfterCode_Wrong: a wrong code changes no cookie.
func TestStage38d_CookieAfterCode_Wrong(t *testing.T) {
	e := newEnv(t)
	l := e.login()
	e.clk.add(totp.Period)
	r := e.do(req{method: "POST", path: adminPrefix + "step-up", token: adminToken, session: l.Session, csrf: l.CSRF, body: StepUpRequest{Code: "000000"}})
	if r.status != http.StatusForbidden || r.header.Get(HeaderSession) != "" {
		t.Errorf("a wrong code: %d, new cookie %t", r.status, r.header.Get(HeaderSession) != "")
	}
	if _, r := e.sessionAs(l); r.status != http.StatusOK {
		t.Errorf("the session after a wrong code: %d", r.status)
	}
}
