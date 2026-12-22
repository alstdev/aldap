//go:build integration

package main

// Integration tests of the protection of a session of the user page
// (SPEC.md §36.6, TESTING.md 358, 359).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/webapi"
)

// keyLogin sends the form of the sign-in with the key of the browser.
func (p *pageRun) keyLogin(t *testing.T, name, password, code, key string) (int, string, webapi.PortalLogin) {
	t.Helper()
	var l webapi.PortalLogin
	status, body := p.page(t, http.MethodPost, "login", webapi.PortalLogin{}, webapi.PortalLoginRequest{Username: name, Password: password, Code: code, Key: key}, &l)
	return status, body, l
}

// signPage asks for a challenge of the page and signs a password of the
// application profile with it.
func (p *pageRun) signPage(t *testing.T, l webapi.PortalLogin, k browserKey, profile string) webapi.ActionProof {
	t.Helper()
	var ch webapi.PageChallenge
	status, body := p.page(t, http.MethodPost, "session/challenge", l, struct{}{}, &ch)
	want(t, "challenge", status, body, http.StatusOK, "")
	return webapi.ActionProof{Challenge: ch.Challenge, Signature: k.sign(t, webapi.PageActionMessage(ch.Challenge, webapi.SignAppPassword, profile))}
}

// open is a page of the person: it extends the session and gives the
// browser the new cookie.
func (p *pageRun) open(t *testing.T, l *webapi.PortalLogin) {
	t.Helper()
	var s webapi.PortalExtended
	status, body := p.page(t, http.MethodGet, "session", *l, nil, &s)
	want(t, "a page", status, body, http.StatusOK, "")
	if s.NewSession == "" || s.NewSession == l.Session {
		t.Fatalf("the page did not replace the cookie: %+v", s)
	}
	l.Session = s.NewSession
}

// endedSession waits for the event of a session of the page the core ended.
func (p *pageRun) endedSession(t *testing.T, account, reason string) {
	t.Helper()
	ev := p.wantEvent(t, events.WebSessionEnded, account, func(e events.Record) bool { return e.Reason == reason })
	if ev.Level != events.LevelHigh || ev.Data["app"] != "portal" || ev.Data["kind"] != webapi.KindUser {
		t.Errorf("event %+v", ev)
	}
	schematest.Check(t, ev)
}

// TestStage37a_Cookie is TESTING.md 358: every page replaces the cookie,
// the old one works for 30 seconds without extending the session, and its
// use after that ends the session with an event of level high.
func TestStage37a_Cookie(t *testing.T) {
	p := startDirectoryPage(t, "password = \"main_or_per_profile\"\n", "")
	secret := p.connect(t, "bob.brown", bobPass)
	l := p.signedIn(t, "bob.brown", bobPass, secret)
	taken := l
	p.open(t, &l)
	p.open(t, &l)
	p.b.clk.add(20 * time.Second)
	p.account(t, taken)
	var s webapi.PortalExtended
	status, body := p.page(t, http.MethodGet, "session", taken, nil, &s)
	want(t, "the old cookie within 30 seconds", status, body, http.StatusOK, "")
	if s.NewSession != "" {
		t.Error("the old cookie got a new one")
	}
	p.open(t, &l)

	p.b.clk.add(20 * time.Second)
	status, body = p.page(t, http.MethodGet, "account", taken, nil, nil)
	want(t, "the old cookie after 30 seconds", status, body, http.StatusUnauthorized, "session_required")
	p.endedSession(t, "bob.brown", webapi.EndOldCookie)
	if p.alive(t, l) {
		t.Error("the session outlived the late use of its old cookie")
	}
}

// TestStage37a_AppPassword is TESTING.md 359 for a password of an
// application: without a signature, with the signature of another key or
// from another address none is made and the directory gets no bind; the
// rest of the page works.
func TestStage37a_AppPassword(t *testing.T) {
	p := startDirectoryPage(t, "password = \"main_or_per_profile\"\n", "")
	secret := p.connect(t, "bob.brown", bobPass)
	generate := func(l webapi.PortalLogin, addr string, proof webapi.ActionProof) (int, string) {
		t.Helper()
		before := p.r.dc.Calls().UserBinds()
		status, raw := p.call(t, http.MethodPost, "/v1/web/portal/app-passwords/generate", webCall{token: tPageToken, session: l.Session, csrf: l.CSRF, addr: addr,
			body: webapi.PortalAppPasswordNewRequest{Profile: "app", Current: bobPass, Code: p.stepCode(secret, 1), ActionProof: proof}})
		if n := p.r.dc.Calls().UserBinds() - before; status != http.StatusOK && n != 0 {
			t.Errorf("a refused password for the application: %d binds", n)
		}
		return status, string(raw)
	}

	// A browser without scripts: the page works, the action does not.
	p.later()
	status, body, plain, _ := p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
	want(t, "sign-in without a key", status, body, http.StatusOK, "")
	p.open(t, &plain)
	p.account(t, plain)
	status, body = p.page(t, http.MethodPost, "session/challenge", plain, struct{}{}, nil)
	want(t, "a challenge without a key", status, body, http.StatusConflict, webapi.ReasonNoSessionKey)
	status, body = generate(plain, "", webapi.ActionProof{})
	want(t, "without a key", status, body, http.StatusConflict, webapi.ReasonNoSessionKey)

	l := p.signedIn(t, "bob.brown", bobPass, secret)
	status, body = generate(l, "", webapi.ActionProof{})
	want(t, "without a signature", status, body, http.StatusForbidden, "action_unsigned")

	// Another network: the page works, the action does not, and the
	// session goes on.
	const elsewhere = "198.51.100.23"
	status, raw := p.call(t, http.MethodGet, "/v1/web/portal/account", webCall{token: tPageToken, session: l.Session, csrf: l.CSRF, addr: elsewhere})
	want(t, "the page from another address", status, string(raw), http.StatusOK, "")
	status, body = generate(l, elsewhere, p.signPage(t, l, consoleKey, "app"))
	want(t, "from another address", status, body, http.StatusConflict, webapi.EndAddressChanged)
	if !p.alive(t, l) {
		t.Fatal("another address ended the session")
	}

	proof := p.signPage(t, l, consoleKey, "app")
	status, body = generate(l, "", proof)
	want(t, "signed", status, body, http.StatusOK, "")
	status, body = generate(l, "", proof)
	want(t, "the same signature again", status, body, http.StatusForbidden, "challenge_invalid")

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	status, body = generate(l, "", p.signPage(t, l, browserKey{priv: priv}, "app"))
	want(t, "signed by another key", status, body, http.StatusUnauthorized, "session_required")
	p.endedSession(t, "bob.brown", webapi.EndProofFailed)
	if p.alive(t, l) {
		t.Error("the session outlived a forged signature")
	}
	schematest.Check(t, p.events("", nil)...)
}
