//go:build integration

package main

// Stage 38d: the tolerance of 2FA codes (SPEC §43.2) on a running core.

import (
	"net/http"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// moreThanTheLimit is above every limit of failed attempts in force.
const moreThanTheLimit = 25

// atOnce keeps the delays of refused sign-ins out of these tests.
const atOnce = "[ratelimit.delay]\nbase = \"1ms\"\nmax = \"1ms\"\n"

// TestStage38d_CodeOfItsOwnStep is TESTING.md 471: by default only the code
// of the current step works, wherever a code is typed. The right code of the
// step before or after gets the answer of a wrong one and locks nobody,
// however often it is sent; a random code counts.
func TestStage38d_CodeOfItsOwnStep(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			// The empty table keeps the default and the helpers from
			// widening it.
			p := startCodePage(t, mode, "[totp]\n"+atOnce)

			// The connection of 2FA: the link stays valid.
			link := p.appLink(t, "bob.brown")
			status, body, secret, _ := p.linkStart(t, "bob.brown", link, bobPass)
			want(t, "start", status, body, http.StatusOK, "")
			_, wrongLink := p.linkConfirm(t, "bob.brown", link, p.badCode(secret))
			for i := range moreThanTheLimit {
				status, body = p.linkConfirm(t, "bob.brown", link, p.stepCode(secret, 1-i%2*2))
				want(t, "confirm with the neighboring code", status, body, http.StatusForbidden, "invalid_code")
				if body != wrongLink {
					t.Fatalf("the answer %q differs from that of a wrong code %q", body, wrongLink)
				}
			}
			status, body = p.linkConfirm(t, "bob.brown", link, p.stepCode(secret, 0))
			want(t, "confirm with the current code", status, body, http.StatusNoContent, "")

			// The user page and the application, by turns.
			p.later()
			_, wrongPage, _, _ := p.codeLogin(t, "nobody", bobPass, "123456")
			for i := range moreThanTheLimit {
				near := p.stepCode(secret, 1-i%2*2)
				status, body, _, binds := p.codeLogin(t, "bob.brown", bobPass, near)
				if status != http.StatusUnauthorized || body != wrongPage || binds != 0 {
					t.Fatalf("the page, attempt %d: %d %q, %d binds, want the answer of a wrong name", i, status, body, binds)
				}
				if n, err := p.sent(t, bobUPN, bobPass+"@"+near); ldapCode(err) != ldap.LDAPResultInvalidCredentials || n != 0 {
					t.Fatalf("the application, attempt %d: %v, %d binds", i, err, n)
				}
			}
			p.refused(t, "the page", "bob.brown", http.StatusUnauthorized, webapi.ReasonTOTPNeighbor)
			p.r.wantEvent(t, events.BindFail, string(upstream.ReasonTOTPNeighbor))
			if evs := p.events(events.WebBlocked, nil); len(evs) != 0 {
				t.Errorf("locks of the page: %+v", evs)
			}
			if evs := p.events(events.Lock, nil); len(evs) != 0 {
				t.Errorf("locks: %+v", evs)
			}
			status, body, _, _ = p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
			want(t, "the page with the current code", status, body, http.StatusOK, "")
			p.b.clk.add(30 * 1e9)
			if err := p.r.userBind(t, bobUPN, bobPass+"@"+p.stepCode(secret, 0)); err != nil {
				t.Errorf("the application with the current code: %v", err)
			}

			// A random code counts: the account is locked.
			for range 5 {
				p.codeLogin(t, "bob.brown", bobPass, p.badCode(secret))
			}
			p.b.clk.add(30 * 1e9)
			status, body, _, _ = p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
			p.pageRefused(t, "after random codes", "bob.brown", status, body, webapi.ReasonBlocked)
			schematest.Check(t, p.events("", nil)...)
		})
	}
}

// TestStage38d_ConsoleCode is TESTING.md 471 in the console: the sign-in and
// the fresh code before a sensitive action, for an administrator of the
// directory and the emergency one.
func TestStage38d_ConsoleCode(t *testing.T) {
	p := startPanel(t, "vault", atOnce)
	p.connect2FA(t, "alice.adams")
	login := func(kind, name, password, code string) (int, string) {
		status, raw := p.call(t, http.MethodPost, "/v1/web/admin/login", webCall{
			body: webapi.LoginRequest{Kind: kind, Username: name, Password: password, Code: code, Key: consoleKey.text}})
		return status, string(raw)
	}
	for _, who := range []struct {
		kind, name, password string
		secret               []byte
	}{
		{webapi.KindDirectory, "alice.adams", consolePass("alice.adams"), p.secrets["alice.adams"]},
		{webapi.KindEmergency, tRescueUser, tRescuePass, p.b.secret},
	} {
		p.b.clk.add(60 * 1e9)
		_, wrong := login(who.kind, "nobody", who.password, "123456")
		for i := range moreThanTheLimit {
			if status, body := login(who.kind, who.name, who.password, p.stepCode(who.secret, 1-i%2*2)); status != http.StatusUnauthorized || body != wrong {
				t.Fatalf("%s, attempt %d: %d %q, want %q", who.kind, i, status, body, wrong)
			}
		}
		p.refused(t, who.kind, who.name, http.StatusUnauthorized, webapi.ReasonTOTPNeighbor)
		if evs := p.events(events.WebBlocked, nil); len(evs) != 0 {
			t.Fatalf("%s: locks: %+v", who.kind, evs)
		}
	}
	status, sess := p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK {
		t.Fatalf("the current code: %d", status)
	}
	// The code before this one is older than the one just used, which is a
	// replay and counts.
	for range moreThanTheLimit {
		status, body := p.do(t, http.MethodPost, "step-up", sess, webapi.StepUpRequest{Code: p.stepCode(p.secrets["alice.adams"], 1)}, nil)
		want(t, "a fresh code of the neighboring step", status, body, http.StatusForbidden, "invalid_code")
	}
	status, body := p.do(t, http.MethodPost, "step-up", sess, webapi.StepUpRequest{Code: p.code("alice.adams")}, nil)
	want(t, "the current fresh code", status, body, http.StatusOK, "")
}

// TestStage38d_WiderCode is TESTING.md 472: totp.tolerance = 1 takes the
// neighboring codes, each once, and no others; the console warns.
func TestStage38d_WiderCode(t *testing.T) {
	p := startCodePage(t, "proxy", "[totp]\ntolerance = 1\n")
	secret := p.connect(t, "bob.brown", bobPass) // with the code of the step before
	p.later()
	for _, s := range []struct {
		step int
		ok   bool
	}{{-1, true}, {-1, false}, {1, true}, {1, false}, {0, false}, {2, false}, {-2, false}} {
		status, body, _, _ := p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, s.step))
		if (status == http.StatusOK) != s.ok {
			t.Errorf("the code of step %+d: %d %s", s.step, status, body)
		}
	}
	var ov webapi.Overview
	status, body := p.do(t, http.MethodGet, "overview", p.rescue(t), nil, &ov)
	want(t, "overview", status, body, http.StatusOK, "")
	found := false
	for _, w := range ov.Warnings {
		found = found || w.Key == "totp.tolerance"
	}
	if !found {
		t.Errorf("no warning of the admin panel: %+v", ov.Warnings)
	}
	if n := config.Default().TOTP.Tolerance; n != 0 {
		t.Errorf("the default tolerance is %d", n)
	}
}
