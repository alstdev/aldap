package webapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/totp"
)

// view asks for the session of the user page, as every page does, and
// returns the answer.
func (e *env) view(l PortalLogin) (PortalExtended, resp) {
	e.t.Helper()
	r := e.page(l, "GET", "session", nil)
	var x PortalExtended
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &x); err != nil {
			e.t.Fatal(err)
		}
	}
	return x, r
}

// opened opens a page: the browser keeps the new cookie of the answer.
func (e *env) opened(l PortalLogin) PortalLogin {
	e.t.Helper()
	x, r := e.view(l)
	if r.status != http.StatusOK || x.NewSession == "" || x.NewSession == l.Session {
		e.t.Fatalf("a page: %d %s", r.status, r.body)
	}
	l.Session = x.NewSession
	return l
}

// keySignIn signs a person in to the user page from addr with the key k;
// the zero key is a browser without scripts.
func (e *env) keySignIn(name, password string, k browserKey, addr string) PortalLogin {
	e.t.Helper()
	r := e.do(req{method: "POST", path: portalPrefix + "login", token: portalToken, addr: addr,
		body: PortalLoginRequest{Username: name, Password: password, Key: k.text}})
	var l PortalLogin
	if r.status != http.StatusOK || json.Unmarshal(r.body, &l) != nil {
		e.t.Fatalf("sign-in of %s: %d %s", name, r.status, r.body)
	}
	return l
}

func (e *env) pageFrom(l PortalLogin, addr, method, path string, body any) resp {
	e.t.Helper()
	return e.do(req{method: method, path: portalPrefix + path, token: portalToken, session: l.Session, csrf: l.CSRF, addr: addr, body: body})
}

// pageChallenge asks for the challenge of a page.
func (e *env) pageChallenge(l PortalLogin, addr string) PageChallenge {
	e.t.Helper()
	r := e.pageFrom(l, addr, "POST", "session/challenge", struct{}{})
	var ch PageChallenge
	if r.status != http.StatusOK || json.Unmarshal(r.body, &ch) != nil || ch.Challenge == "" {
		e.t.Fatalf("challenge of a page: %d %s", r.status, r.body)
	}
	return ch
}

// TestPortalCookie_Replaced: every extension of a session of the user page
// gives a new cookie without any signature. The previous one stays in
// force until the browser uses the new one, then works for 30 seconds
// without extending the session, and its use after that ends the session
// with an event of level high (SPEC §36.6, TESTING 358).
func TestPortalCookie_Replaced(t *testing.T) {
	e, _ := pageEnv(t)
	first := e.signIn("uma", umaPass)
	lost := e.opened(first)
	// The answer with the new cookie was lost: the old one still works and
	// gets another.
	e.clk.add(time.Minute)
	second := e.opened(first)
	if second.Session == lost.Session {
		t.Fatal("the same cookie was given twice")
	}
	if n := e.ev.count(events.WebSessionEnded, ""); n != 0 {
		t.Fatalf("a lost answer ended the session: %v", e.ev.all())
	}
	used, r := e.view(second)
	if r.status != http.StatusOK {
		t.Fatalf("new cookie: %d %s", r.status, r.body)
	}
	e.clk.add(20 * time.Second)
	old, r := e.view(first)
	if r.status != http.StatusOK || old.NewSession != "" {
		t.Fatalf("old cookie within 30 s: %d %s", r.status, r.body)
	}
	if !old.Expires.Equal(used.Expires) {
		t.Errorf("the old cookie extended the session: %v, was %v", old.Expires, used.Expires)
	}
	e.clk.add(11 * time.Second)
	if r := e.page(first, "GET", "account", nil); r.status != http.StatusUnauthorized || r.code() != "session_required" {
		t.Fatalf("old cookie after 30 s: %d %s", r.status, r.body)
	}
	third := second
	third.Session = used.NewSession
	for name, l := range map[string]PortalLogin{"in force": second, "newer": third} {
		if e.alive(l) {
			t.Errorf("the session lives on with the cookie %s", name)
		}
	}
	got := e.ended(EndOldCookie)
	if len(got) != 1 || got[0].Level != events.LevelHigh || got[0].Account != "uma" || got[0].Data["app"] != AppPortal || got[0].Data["kind"] != KindUser {
		t.Fatalf("events: %+v", got)
	}
}

// TestPortalCookie_OldForever: a cookie replaced many pages ago is still
// known: its use ends the session, however many came after it.
func TestPortalCookie_OldForever(t *testing.T) {
	e, _ := pageEnv(t, func(w *config.Web, _ *config.Ratelimit, _ *Options) {
		w.Portal.SessionMax = config.Duration(4 * time.Hour)
	})
	stolen := e.signIn("uma", umaPass)
	l := e.opened(stolen)
	for range 3 * maxPast {
		l = e.opened(l)
	}
	if n := len(e.s.sessions.old); n > maxPast {
		t.Errorf("%d replaced cookies kept, at most %d", n, maxPast)
	}
	for range 5 {
		e.clk.add(time.Minute)
		l = e.opened(l)
	}
	if n := len(e.s.sessions.old); n > 1 {
		t.Errorf("%d replaced cookies kept after their 30 seconds", n)
	}
	if e.alive(stolen) || e.alive(l) || len(e.ended(EndOldCookie)) != 1 {
		t.Errorf("the first cookie did not end the session: %+v", e.ended(EndOldCookie))
	}
	if n := e.s.sessions.len() + len(e.s.sessions.m) + len(e.s.sessions.refs); n != 0 {
		t.Errorf("%d records of an ended session", n)
	}
	// A cookie of nobody is only a sign-in, never an event.
	for _, id := range []string{"", "x", strings.Repeat("A", 65), stolen.Session[:refLen], stolen.Session} {
		if r := e.page(PortalLogin{Session: id}, "GET", "session", nil); r.status != http.StatusUnauthorized {
			t.Errorf("cookie %.10q: %d", id, r.status)
		}
	}
	if n := len(e.ended("")) + e.ev.count(events.WebSessionEnded, ""); n != 1 {
		t.Errorf("%d events, want 1", n)
	}
}

// TestPortalCookie_TwoTabs: pages opened at the same time get one new
// cookie each, and the browser may keep any of them, even after another
// one was used. It costs the person nothing.
func TestPortalCookie_TwoTabs(t *testing.T) {
	e, _ := pageEnv(t)
	l := e.signIn("uma", umaPass)
	for i := range 5 {
		// Both requests leave with the same cookie; the answer of the
		// slower one arrives after the next page is on its way.
		fast, slow := e.opened(l), e.opened(l)
		next := e.opened(fast)
		e.clk.add(time.Minute)
		if i%2 == 0 {
			l = e.opened(slow)
		} else {
			l = e.opened(next)
		}
	}
	if !e.alive(l) || e.ev.count(events.WebSessionEnded, "") != 0 {
		t.Fatalf("two tabs ended the session: %+v", e.ended(EndOldCookie))
	}
	// More pages at once than cookies kept: the rest get none and go on
	// with the one they have.
	given := 0
	for range maxIssued + 3 {
		if x, r := e.view(l); r.status != http.StatusOK {
			t.Fatal(r.status)
		} else if x.NewSession != "" {
			given++
		}
	}
	if given >= maxIssued+3 || given == 0 {
		t.Errorf("%d new cookies given at once, at most %d are kept", given, maxIssued)
	}
	e.clk.add(oldCookieGrace)
	e.opened(e.opened(l))
	if e.ev.count(events.WebSessionEnded, "") != 0 {
		t.Error("many pages at once ended the session")
	}
}

// TestPortalCookie_Thief: a person and a thief with the same cookie never
// both keep a live one, whoever acts first and however often: the session
// ends with an event of level high at the next step of the one left behind.
func TestPortalCookie_Thief(t *testing.T) {
	for name, tc := range map[string]struct{ thiefPages, personPages int }{
		"the thief first":         {thiefPages: 1},
		"the thief many times":    {thiefPages: 20},
		"the person first":        {personPages: 1},
		"both at the same time":   {},
		"both, the thief further": {thiefPages: 3, personPages: 1},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := pageEnv(t)
			person := e.signIn("uma", umaPass)
			thief := person
			step := func(l *PortalLogin) bool {
				x, r := e.view(*l)
				if r.status == http.StatusOK && x.NewSession != "" {
					l.Session = x.NewSession
				}
				return r.status == http.StatusOK
			}
			step(&person)
			step(&thief)
			for range tc.thiefPages {
				step(&thief)
			}
			for range tc.personPages {
				step(&person)
			}
			ended := false
			for range 6 {
				e.clk.add(oldCookieGrace)
				if !step(&thief) || !step(&person) {
					ended = true
					break
				}
			}
			if got := e.ended(EndOldCookie); !ended || len(got) != 1 || got[0].Level != events.LevelHigh {
				t.Fatalf("ended %v, events %+v", ended, got)
			}
			if step(&thief) || step(&person) {
				t.Error("a cookie works after the end")
			}
		})
	}
}

// TestPortalCookie_OnlyExtends: a call that gives no new cookie does not
// extend the session either.
func TestPortalCookie_OnlyExtends(t *testing.T) {
	e, _ := pageEnv(t)
	idle := e.web.Portal.SessionIdle.D()
	l := e.signIn("uma", umaPass)
	e.clk.add(idle - time.Second)
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK {
		t.Fatal(r.status)
	}
	e.clk.add(2 * time.Second)
	if e.alive(l) {
		t.Error("a call without a new cookie extended the session")
	}
}

// TestPortalKey_AppPassword: a password for an application needs the
// signature of the key the browser created at sign-in and the address of
// that sign-in (SPEC §36.6, TESTING 359).
func TestPortalKey_AppPassword(t *testing.T) {
	const other = "203.0.113.200"
	for _, path := range []string{"app-passwords/generate", "app-passwords/set"} {
		t.Run(path, func(t *testing.T) {
			e, page := pageEnv(t)
			victor := page.users["k-victor"]
			body := func(p ActionProof) any {
				e.clk.add(totp.Period)
				if path == "app-passwords/set" {
					return PortalAppPasswordSetRequest{Profile: "mail", Current: victorPass, Code: e.codeOf(victorSecret), Password: "Mail-Password-of-Victor-7", ActionProof: p}
				}
				return PortalAppPasswordNewRequest{Profile: "chat", Current: victorPass, Code: e.codeOf(victorSecret), ActionProof: p}
			}
			profile := map[string]string{"app-passwords/generate": "chat", "app-passwords/set": "mail"}[path]
			signIn := func(k browserKey, addr string) PortalLogin {
				t.Helper()
				e.clk.add(totp.Period)
				l := e.keySignIn("victor", victorPass, k, addr)
				r := e.pageFrom(l, addr, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)})
				if r.status != http.StatusOK || json.Unmarshal(r.body, &l) != nil {
					t.Fatalf("code: %d %s", r.status, r.body)
				}
				return l
			}
			refused := func(what string, r resp, status int, code string) {
				t.Helper()
				if r.status != status || r.code() != code || len(victor.apps) != 0 {
					t.Fatalf("%s: %d %s; passwords %v", what, r.status, r.body, victor.apps)
				}
			}

			// A browser without scripts has no key.
			plain := signIn(browserKey{}, "")
			refused("a challenge without a key", e.page(plain, "POST", "session/challenge", struct{}{}), http.StatusConflict, ReasonNoSessionKey)
			refused("without a key", e.page(plain, "POST", path, body(ActionProof{})), http.StatusConflict, ReasonNoSessionKey)

			l := signIn(testKey, "")
			ch := e.pageChallenge(l, "")
			if ch.Key != testKey.id {
				t.Errorf("key %q, want %q", ch.Key, testKey.id)
			}
			good := ActionProof{Challenge: ch.Challenge, Signature: testKey.sign(t, PageActionMessage(ch.Challenge, SignAppPassword, profile))}
			refused("without a signature", e.page(l, "POST", path, body(ActionProof{})), http.StatusForbidden, "action_unsigned")
			refused("the challenge alone", e.page(l, "POST", path, body(ActionProof{Challenge: ch.Challenge})), http.StatusForbidden, "action_unsigned")
			refused("an unknown challenge", e.page(l, "POST", path, body(ActionProof{Challenge: strings.Repeat("A", 43), Signature: good.Signature})), http.StatusForbidden, "challenge_invalid")
			refused("a challenge from another address", e.pageFrom(l, other, "POST", "session/challenge", struct{}{}), http.StatusConflict, EndAddressChanged)
			refused("another address", e.pageFrom(l, other, "POST", path, body(good)), http.StatusConflict, EndAddressChanged)
			// The rest of the page works from there, and so does the
			// session at the address of the sign-in.
			if r := e.pageFrom(l, other, "GET", "account", nil); r.status != http.StatusOK {
				t.Errorf("the page from another address: %d", r.status)
			}
			if r := e.page(l, "POST", path, body(good)); r.status >= 300 || victor.apps[profile] == "" {
				t.Fatalf("signed: %d %s", r.status, r.body)
			}
			delete(victor.apps, profile)
			refused("the same signature again", e.page(l, "POST", path, body(good)), http.StatusForbidden, "challenge_invalid")
			old := e.pageChallenge(l, "")
			e.clk.add(pageChallengeTTL)
			l = signIn(testKey, "")
			refused("a challenge of another session", e.page(l, "POST", path,
				body(ActionProof{Challenge: old.Challenge, Signature: testKey.sign(t, PageActionMessage(old.Challenge, SignAppPassword, profile))})), http.StatusForbidden, "challenge_invalid")
			if n := e.ev.count(events.WebSessionEnded, ""); n != 0 {
				t.Fatalf("%d sessions ended", n)
			}

			// A wrong signature over a challenge of the session was not made
			// by its page: the session ends.
			for what, sign := range map[string]func(v string) string{
				"another key":     func(v string) string { return newBrowserKey(t).sign(t, PageActionMessage(v, SignAppPassword, profile)) },
				"another action":  func(v string) string { return testKey.sign(t, PageActionMessage(v, "approve", profile)) },
				"another profile": func(v string) string { return testKey.sign(t, PageActionMessage(v, SignAppPassword, "wiki")) },
				"a message of the admin panel": func(v string) string {
					return testKey.sign(t, ActionMessage(v, SignAppPassword, profile))
				},
				"not a signature": func(string) string { return "AAAA" },
			} {
				l := signIn(testKey, "")
				v := e.pageChallenge(l, "").Challenge
				before := len(e.ended(EndProofFailed))
				refused(what, e.page(l, "POST", path, body(ActionProof{Challenge: v, Signature: sign(v)})), http.StatusUnauthorized, "session_required")
				got := e.ended(EndProofFailed)
				if e.alive(l) || len(got) != before+1 || got[before].Level != events.LevelHigh || got[before].Data["app"] != AppPortal {
					t.Errorf("%s: events %+v", what, got)
				}
			}
		})
	}
}

// TestPortalKey_IPv6 keeps an IPv6 address by its /64 network.
func TestPortalKey_IPv6(t *testing.T) {
	e, _ := pageEnv(t)
	l := e.keySignIn("uma", umaPass, testKey, "2001:db8:1:2::10")
	e.pageChallenge(l, "2001:db8:1:2:ffff::1")
	if r := e.pageFrom(l, "2001:db8:1:3::10", "POST", "session/challenge", struct{}{}); r.status != http.StatusConflict || r.code() != EndAddressChanged {
		t.Errorf("another network: %d %s", r.status, r.body)
	}
}

// TestPortalKey_Malformed refuses a sign-in with a key that is not one,
// before the password is looked at and without counting a failure.
func TestPortalKey_Malformed(t *testing.T) {
	e, _ := pageEnv(t, withLimits(2, 3))
	for i := range 5 {
		r := e.page(PortalLogin{}, "POST", "login", PortalLoginRequest{Username: "uma", Password: umaPass, Key: "not a key"})
		if r.status != http.StatusBadRequest || r.code() != ReasonNoSessionKey {
			t.Fatalf("%d: %d %s", i, r.status, r.body)
		}
	}
	if n := e.ev.count(events.WebLoginFail, ReasonNoSessionKey); n != 5 {
		t.Errorf("%d events, want 5", n)
	}
	e.signIn("uma", umaPass)
}

// TestPortalKey_ChallengesBounded keeps at most maxPageChallenges open: a
// further one drops the oldest.
func TestPortalKey_ChallengesBounded(t *testing.T) {
	e, _ := pageEnv(t)
	l := e.keySignIn("uma", umaPass, testKey, "")
	all := make([]string, 0, maxPageChallenges+1)
	for range maxPageChallenges + 1 {
		all = append(all, e.pageChallenge(l, "").Challenge)
	}
	for i, want := range map[int]int{0: http.StatusForbidden, 1: http.StatusOK, maxPageChallenges: http.StatusOK} {
		r := e.page(l, "POST", "app-passwords/generate", PortalAppPasswordNewRequest{Profile: "chat", Current: umaPass,
			ActionProof: ActionProof{Challenge: all[i], Signature: testKey.sign(t, PageActionMessage(all[i], SignAppPassword, "chat"))}})
		if r.status != want {
			t.Errorf("challenge %d: %d %s, want %d", i, r.status, r.body, want)
		}
	}
}
