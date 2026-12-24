package webapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/totp"
	"aldap/internal/useragent"
)

const (
	otherIP   = "198.51.100.77"
	pathEnd   = "sessions/end"
	pathOwn   = "account/sessions/end"
	umaPhone  = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"
	phoneName = "chrome/android"
	deskName  = "firefox/linux"
)

// userFrom signs a user in from the address with the browser named agent.
func (e *env) userFrom(name, password, addr, agent string) PortalLogin {
	e.t.Helper()
	r := e.do(req{method: "POST", path: portalPrefix + "login", token: portalToken, addr: addr, agent: agent,
		body: PortalLoginRequest{Username: name, Password: password}})
	var l PortalLogin
	if r.status != http.StatusOK || json.Unmarshal(r.body, &l) != nil {
		e.t.Fatalf("sign-in of %s: %d %s", name, r.status, r.body)
	}
	return l
}

// openOf returns the sessions of the user page as l sees them.
func (e *env) openOf(l PortalLogin) ([]OpenSession, resp) {
	e.t.Helper()
	r := e.page(l, "GET", "account", nil)
	var acc PortalAccount
	if r.status != http.StatusOK || json.Unmarshal(r.body, &acc) != nil {
		e.t.Fatalf("account: %d %s", r.status, r.body)
	}
	return acc.Sessions, r
}

// consoleOpenOf returns the sessions of the console as l sees them.
func (e *env) consoleOpenOf(l Login) []OpenSession {
	e.t.Helper()
	r := e.as(l, "GET", "account", nil)
	var acc ConsoleAccount
	if r.status != http.StatusOK || json.Unmarshal(r.body, &acc) != nil {
		e.t.Fatalf("account: %d %s", r.status, r.body)
	}
	return acc.Sessions
}

func endOne(id, current, code string) PortalSessionsEnd {
	return PortalSessionsEnd{SessionsEnd: SessionsEnd{Session: id}, Current: current, Code: code}
}

func endOthers(current, code string) PortalSessionsEnd {
	return PortalSessionsEnd{SessionsEnd: SessionsEnd{Others: true}, Current: current, Code: code}
}

// TestOwnSessions_List is scenario 466 at the core: both sessions of the
// person with the address of the last action, the browser and its system
// and the times; no unfinished sign-in, nobody else, and nothing a cookie
// or the User-Agent could be taken from.
func TestOwnSessions_List(t *testing.T) {
	e, page := pageEnv(t)
	start := e.clk.now()
	desk := e.userFrom("uma", umaPass, browserIP, deskName)
	e.clk.add(5 * time.Minute)
	phone := e.userFrom("uma", umaPass, otherIP, phoneName)
	e.clk.add(time.Minute)
	victor := e.signIn("victor", victorPass)
	if victor.Step != StepTOTP {
		t.Fatalf("the sign-in of victor waits for %q", victor.Step)
	}
	e.userSession(page.users["k-uma"], StepNotice)

	list, r := e.openOf(desk)
	want := []OpenSession{
		{Current: true, Address: browserIP, Browser: useragent.Firefox, System: useragent.Linux, Created: start, Seen: start},
		{Address: otherIP, Browser: useragent.Chrome, System: useragent.Android, Created: start.Add(5 * time.Minute), Seen: start.Add(5 * time.Minute)},
	}
	if len(list) != len(want) {
		t.Fatalf("%d sessions: %s", len(list), r.body)
	}
	mark := list[1].ID
	if mark == "" || list[0].ID != "" {
		t.Errorf("names %q and %q", list[0].ID, mark)
	}
	for i := range want {
		got := list[i]
		got.ID = ""
		if !got.Created.Equal(want[i].Created) || !got.Seen.Equal(want[i].Seen) {
			t.Errorf("row %d: %v and %v, want %v and %v", i, got.Created, got.Seen, want[i].Created, want[i].Seen)
		}
		got.Created, got.Seen = want[i].Created, want[i].Seen
		if got != want[i] {
			t.Errorf("row %d: %+v, want %+v", i, got, want[i])
		}
	}
	for _, secret := range []string{phone.Session, phone.CSRF, desk.Session, desk.CSRF} {
		if strings.Contains(string(r.body), secret) || strings.Contains(secret, mark) {
			t.Errorf("the answer carries a session: %s", r.body)
		}
	}
	if e.page(PortalLogin{Session: mark, CSRF: desk.CSRF}, "GET", "session", nil).status != http.StatusUnauthorized {
		t.Error("the name of a session opened the page")
	}

	// The last action moves the time and the address of its session; a
	// call that does not extend it moves neither.
	e.clk.add(time.Minute)
	if r := e.pageFrom(phone, "203.0.113.200", "GET", "session", nil); r.status != http.StatusOK {
		t.Fatalf("the phone: %d", r.status)
	}
	moved := e.clk.now()
	e.clk.add(time.Minute)
	if r := e.pageFrom(phone, "203.0.113.201", "GET", "account", nil); r.status != http.StatusOK {
		t.Fatalf("the phone: %d", r.status)
	}
	if list, _ = e.openOf(desk); list[1].Address != "203.0.113.200" || !list[1].Seen.Equal(moved) || list[1].ID != mark {
		t.Errorf("after the last action: %+v", list[1])
	}

	// A session past its time is not open, though nothing removed it yet.
	if !e.alive(desk) {
		t.Fatal("the session of the desk ended early")
	}
	e.clk.add(e.s.state.Load().portalIdle - 2*time.Minute)
	if !e.alive(desk) {
		t.Fatal("the session of the desk ended early")
	}
	e.clk.add(3 * time.Minute)
	if list, _ = e.openOf(desk); len(list) != 1 {
		t.Errorf("a session past its time is listed: %+v", list)
	}
}

// TestOwnSessions_AddressIsShownOnly: the address of the last action is for
// the list alone. An action the browser signs is still taken only from the
// address of the sign-in, whatever address the page was used from since
// (SPEC §36.6).
func TestOwnSessions_AddressIsShownOnly(t *testing.T) {
	e, _ := pageEnv(t)
	l := e.keySignIn("uma", umaPass, testKey, browserIP)
	desk := e.userFrom("uma", umaPass, browserIP, deskName)
	const elsewhere = "203.0.113.200"
	for range 2 {
		if r := e.pageFrom(l, elsewhere, "GET", "session", nil); r.status != http.StatusOK {
			t.Fatalf("the page elsewhere: %d", r.status)
		}
		if list, _ := e.openOf(desk); len(list) != 2 || list[1].Address != elsewhere {
			t.Fatalf("the list: %+v", list)
		}
		if r := e.pageFrom(l, elsewhere, "POST", "session/challenge", struct{}{}); r.status != http.StatusConflict || r.code() != EndAddressChanged {
			t.Errorf("a challenge elsewhere: %d %s", r.status, r.body)
		}
	}
	e.pageChallenge(l, browserIP)
}

// TestOwnSessions_AgentHeader is the rest of scenario 466: whatever a web
// container sends, the core keeps two codes only.
func TestOwnSessions_AgentHeader(t *testing.T) {
	e, _ := pageEnv(t)
	l := e.userFrom("uma", umaPass, browserIP, umaPhone)
	list, r := e.openOf(l)
	if list[0].Browser != useragent.Other || list[0].System != useragent.Other {
		t.Errorf("a whole header was read: %+v", list[0])
	}
	all, err := json.Marshal(e.ev.all())
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(r.body), string(all), e.logs.String()} {
		if strings.Contains(out, "Pixel") || strings.Contains(out, "Mozilla/5.0") {
			t.Errorf("the header is kept: %s", out)
		}
	}
}

// TestOwnSessions_EndOne is scenario 467 for one session.
func TestOwnSessions_EndOne(t *testing.T) {
	e, page := pageEnv(t)
	desk, phone := e.signIn("uma", umaPass), e.signIn("uma", umaPass)
	stranger := e.userSession(page.users["k-yuri"], "")
	list, _ := e.openOf(desk)
	mark := list[1].ID
	theirs, _ := e.openOf(e.userSession(page.users["k-yuri"], ""))

	for _, current := range []string{"", "S3CR3T-wrong"} {
		r := e.page(desk, "POST", pathEnd, endOne(mark, current, ""))
		if r.status != http.StatusForbidden || r.code() != "invalid_credentials" || !e.alive(phone) || !e.alive(desk) {
			t.Fatalf("the password %q: %d %s", current, r.status, r.body)
		}
	}
	if n := e.ev.count(events.WebLoginFail, ""); n != 2 {
		t.Errorf("%d failures counted, want 2", n)
	}

	// An unknown name and that of another person: one answer, nothing
	// ends, and no password is checked.
	checks := page.checks
	answers := make([]string, 0, 2)
	for _, id := range []string{"unknown", theirs[1].ID} {
		r := e.page(desk, "POST", pathEnd, endOne(id, "S3CR3T-wrong", ""))
		answers = append(answers, http.StatusText(r.status)+string(r.body))
	}
	if answers[0] != http.StatusText(http.StatusNoContent) || answers[1] != answers[0] || page.checks != checks || !e.alive(stranger) || !e.alive(phone) {
		t.Errorf("a foreign and an unknown name: %q, %d checks", answers, page.checks-checks)
	}
	if n := len(e.ended(EndByUser)); n != 0 {
		t.Errorf("%d events for nothing", n)
	}

	for i := range 2 { // the form sent twice
		if r := e.page(desk, "POST", pathEnd, endOne(mark, umaPass, "")); r.status != http.StatusNoContent {
			t.Fatalf("sending %d: %d %s", i, r.status, r.body)
		}
	}
	if e.alive(phone) || !e.alive(desk) || !e.alive(stranger) {
		t.Error("another session than the one named ended")
	}
	ended := e.ended(EndByUser)
	if len(ended) != 1 || ended[0].Level != events.LevelLow || ended[0].Account != "uma" || ended[0].Key != "k-uma" || ended[0].ClientIP != browserIP ||
		ended[0].Data["app"] != AppPortal || ended[0].Data["kind"] != KindUser || ended[0].Data["count"] != 1 || len(ended[0].Data) != 3 {
		t.Errorf("events: %+v", ended)
	}
	for _, bad := range []PortalSessionsEnd{{Current: umaPass}, {SessionsEnd: SessionsEnd{Session: mark, Others: true}, Current: umaPass}} {
		if r := e.page(desk, "POST", pathEnd, bad); r.status != http.StatusBadRequest {
			t.Errorf("%+v: %d", bad.SessionsEnd, r.status)
		}
	}
	if r := e.page(PortalLogin{Session: desk.Session, CSRF: "x"}, "POST", pathEnd, endOthers(umaPass, "")); r.status != http.StatusForbidden {
		t.Errorf("without the token of the session: %d", r.status)
	}
}

// TestOwnSessions_EndOthers is scenario 467 for all the others: the code
// of 2FA is needed and used up, and the unfinished sign-ins close too.
func TestOwnSessions_EndOthers(t *testing.T) {
	e, page := pageEnv(t)
	victor, yuri := page.users["k-victor"], page.users["k-yuri"]
	desk, phone, waits, stranger := e.userSession(victor, ""), e.userSession(victor, ""), e.signIn("victor", victorPass), e.userSession(yuri, "")
	code := func() string { return totp.Code(victorSecret, totp.Step(e.clk.now())) }
	if r := e.page(desk, "POST", pathEnd, endOthers(victorPass, "")); r.status != http.StatusForbidden || !e.alive(phone) || !e.alive(waits) {
		t.Fatalf("without a code: %d %s", r.status, r.body)
	}
	used := code()
	if r := e.page(desk, "POST", pathEnd, endOthers(victorPass, used)); r.status != http.StatusNoContent {
		t.Fatalf("ending: %d %s", r.status, r.body)
	}
	if !e.alive(desk) || e.alive(phone) || e.alive(waits) || !e.alive(stranger) {
		t.Error("the sessions after the end of the others")
	}
	if ended := e.ended(EndByUser); len(ended) != 1 || ended[0].Data["count"] != 2 {
		t.Errorf("events: %+v", ended)
	}
	// Alone, the same form ends nothing and asks for nothing.
	if r := e.page(desk, "POST", pathEnd, endOthers("", "")); r.status != http.StatusNoContent || len(e.ended(EndByUser)) != 1 {
		t.Errorf("with nothing to end: %d", r.status)
	}
	// The code opens nothing twice.
	again := e.userSession(victor, "")
	if r := e.page(desk, "POST", pathEnd, endOthers(victorPass, used)); r.status != http.StatusForbidden || !e.alive(again) {
		t.Errorf("a used code: %d", r.status)
	}
	// An unfinished sign-in ends no session.
	if r := e.page(e.signIn("victor", victorPass), "POST", pathEnd, endOthers(victorPass, code())); r.status == http.StatusNoContent || !e.alive(again) {
		t.Errorf("before the 2FA code: %d", r.status)
	}
}

// TestOwnSessions_DoublePress: two forms at once with the same code end the
// sessions once, and neither is an error.
func TestOwnSessions_DoublePress(t *testing.T) {
	e, page := pageEnv(t)
	victor := page.users["k-victor"]
	desk := e.userSession(victor, "")
	e.userSession(victor, "")
	body := endOthers(victorPass, totp.Code(victorSecret, totp.Step(e.clk.now())))
	status := make([]int, 4)
	var wg sync.WaitGroup
	for i := range status {
		wg.Go(func() { status[i] = e.page(desk, "POST", pathEnd, body).status })
	}
	wg.Wait()
	if slices.ContainsFunc(status, func(s int) bool { return s != http.StatusNoContent }) {
		t.Errorf("answers %v", status)
	}
	if n := len(e.ended(EndByUser)); n != 1 {
		t.Errorf("%d events", n)
	}
}

// TestOwnSessions_DirectoryPassword: a session the password of the
// directory opened is confirmed with that password.
func TestOwnSessions_DirectoryPassword(t *testing.T) {
	e, page := pageEnv(t)
	wendy := page.users["k-wendy"]
	wendy.enrolled, wendy.secret = true, victorSecret
	code := totp.Code(victorSecret, totp.Step(e.clk.now()))
	open := func() PortalLogin {
		id, csrf, err := e.s.sessions.create(&session{app: AppPortal, kind: KindUser, account: wendy.name, key: wendy.key, ip: browserIP, dirPassword: true}, e.clk.now())
		if err != nil {
			t.Fatal(err)
		}
		return PortalLogin{Session: id, CSRF: csrf}
	}
	desk, phone := open(), open()
	if r := e.page(desk, "POST", pathEnd, endOthers("S3CR3T-wrong", code)); r.status != http.StatusForbidden || !e.alive(phone) {
		t.Fatalf("a wrong password: %d", r.status)
	}
	if r := e.page(desk, "POST", pathEnd, endOthers(wendyDir, code)); r.status != http.StatusNoContent || e.alive(phone) || !e.alive(desk) {
		t.Errorf("the password of the directory: %d %s", r.status, r.body)
	}
}

// TestOwnSessions_Console is scenario 468: the sessions of an
// administrator of every role and of the emergency administrator, ended
// with a fresh 2FA code only; no session of another person or another
// application is listed or ends.
func TestOwnSessions_Console(t *testing.T) {
	e, dir := dirEnv(t)
	admin := func(name, role string) *fakeAdmin {
		a := &fakeAdmin{key: "k-" + name, name: name, role: role, secret: aliceSecret, enrolled: true}
		dir.add(a)
		return a
	}
	reader, helper := admin("the-viewer", config.RoleViewer), admin("the-helper", config.RoleOperator)
	for name, open := range map[string]func() Login{
		"admin":     func() Login { return e.sessionOf(admin("the-admin", config.RoleAdmin)) },
		"operator":  func() Login { return e.sessionOf(helper) },
		"viewer":    func() Login { return e.sessionOf(reader) },
		"emergency": e.login,
	} {
		first, second, third := open(), open(), open()
		other := admin("other-"+name, config.RoleAdmin)
		stranger := e.sessionOf(other)
		live := func(l Login) bool { return e.as(l, "GET", "session", nil).status == http.StatusOK }
		list := e.consoleOpenOf(first)
		if len(list) != 3 || !list[0].Current || list[1].Current || list[2].Current {
			t.Fatalf("%s: %+v %s", name, list, e.as(first, "GET", "account", nil).body)
		}
		// Any call for a fresh code: the last check is too old.
		e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
		if r := e.as(first, "POST", pathOwn, SessionsEnd{Session: list[1].ID}); r.status != http.StatusForbidden || r.code() != "step_up_required" || !live(second) || !live(third) {
			t.Fatalf("%s: without a fresh code: %d %s", name, r.status, r.body)
		}
		secret := aliceSecret
		if name == "emergency" {
			secret = rescueSecret
		}
		if r := e.as(first, "POST", "step-up", StepUpRequest{Code: totp.Code(secret, totp.Step(e.clk.now()))}); r.status != http.StatusOK {
			t.Fatalf("%s: the code: %d %s", name, r.status, r.body)
		}
		for range 2 {
			if r := e.as(first, "POST", pathOwn, SessionsEnd{Session: list[1].ID}); r.status != http.StatusNoContent {
				t.Fatalf("%s: ending one: %d %s", name, r.status, r.body)
			}
		}
		if live(second) == live(third) {
			t.Errorf("%s: one session ends, not both or none", name)
		}
		theirs := e.consoleOpenOf(e.sessionOf(other))
		for _, id := range []string{"unknown", theirs[1].ID} {
			if r := e.as(first, "POST", pathOwn, SessionsEnd{Session: id}); r.status != http.StatusNoContent || !live(stranger) {
				t.Errorf("%s: the name %q: %d", name, id, r.status)
			}
		}
		if r := e.as(first, "POST", pathOwn, SessionsEnd{Others: true}); r.status != http.StatusNoContent || live(second) || live(third) || !live(first) || !live(stranger) {
			t.Errorf("%s: ending the others: %d", name, r.status)
		}
		if r := e.as(first, "POST", pathOwn, SessionsEnd{}); r.status != http.StatusBadRequest {
			t.Errorf("%s: nothing named: %d", name, r.status)
		}
	}
	for _, ev := range e.ended(EndByUser) {
		if ev.Data["app"] != AppAdmin || ev.Data["count"] != 1 || ev.Level != events.LevelLow {
			t.Errorf("event %+v", ev)
		}
	}
	if n := len(e.ended(EndByUser)); n != 8 {
		t.Errorf("%d events, want 8", n)
	}
}

// TestOwnSessions_SignedSessionEnds: the signature of the key of the
// browser does not bring an ended session back (SPEC §33.7).
func TestOwnSessions_SignedSessionEnds(t *testing.T) {
	e := newEnv(t)
	k := newBrowserKey(t)
	first, second := e.keyLogin(testKey, browserIP), e.keyLogin(k, browserIP)
	ch, r := e.challenge(second, "", "")
	if r.status != http.StatusOK {
		t.Fatalf("challenge: %d", r.status)
	}
	if r := e.as(first, "POST", pathOwn, SessionsEnd{Others: true}); r.status != http.StatusNoContent {
		t.Fatalf("ending: %d %s", r.status, r.body)
	}
	if _, r := e.proof(second, ch.Challenge, k.sign(t, ProofMessage(ch.Challenge))); r.status != http.StatusUnauthorized {
		t.Errorf("a signature after the end: %d %s", r.status, r.body)
	}
	if r := e.sessionFrom(second, browserIP); r.status != http.StatusUnauthorized {
		t.Errorf("the session after the signature: %d", r.status)
	}
}

// TestOwnSessions_Unsigned: a console session whose browser has not signed
// for session_proof is over, so it is not shown as open.
func TestOwnSessions_Unsigned(t *testing.T) {
	e := newEnv(t)
	e.lazyBrowser = true
	first := e.keyLogin(testKey, browserIP)
	e.keyLogin(newBrowserKey(t), browserIP)
	if n := len(e.consoleOpenOf(first)); n != 2 {
		t.Fatalf("%d sessions", n)
	}
	proof := e.s.state.Load().proof
	e.clk.add(proof / 2)
	first = e.extend(first, testKey)
	e.clk.add(proof/2 + time.Second)
	if list := e.consoleOpenOf(first); len(list) != 1 {
		t.Errorf("a session without a signature is listed: %+v", list)
	}
}
