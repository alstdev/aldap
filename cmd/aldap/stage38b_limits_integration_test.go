//go:build integration

package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// TestStage38b_PagesShareTheDirectoryBudget: passwords typed on the user
// page and in an application, one after another and at once, together stay
// within account_directory.max_failures (SPEC §38.1).
func TestStage38b_PagesShareTheDirectoryBudget(t *testing.T) {
	t.Run("transition", func(t *testing.T) {
		p := startPageWith(t, stage35aTransition(), "")
		limit := int64(p.r.d.cfg.Ratelimit.AccountDirectory.MaxFailures)
		c := p.r.ldaps(t)
		before := p.r.dc.Calls().UserBinds()
		for i := range 3 {
			if err := c.Bind("bob.brown@test.aldap", fmt.Sprintf("Wrong-Directory-Password-%d", i)); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				t.Fatalf("wrong password %d: %v", i, err)
			}
		}
		var wg sync.WaitGroup
		for i := range 3 {
			wg.Go(func() {
				p.page(t, http.MethodPost, "login", webapi.PortalLogin{}, webapi.PortalLoginRequest{Username: "bob.brown", Password: fmt.Sprintf("Wrong-Page-Password-%d", i)}, nil)
			})
		}
		wg.Wait()
		if n := p.r.dc.Calls().UserBinds() - before; n != limit {
			t.Errorf("%d wrong passwords reached the directory, want %d", n, limit)
		}
	})
	t.Run("directory", func(t *testing.T) {
		p := startCodePage(t, "proxy", selfEnroll())
		limit := int64(p.r.d.cfg.Ratelimit.AccountDirectory.MaxFailures)
		before := p.r.dc.Calls().UserBinds()
		var wg sync.WaitGroup
		for i := range 3 {
			wg.Go(func() { p.codeLogin(t, "bob.brown", fmt.Sprintf("page-%d", i), "") })
		}
		for i := range 6 {
			wg.Go(func() { _ = p.r.plainBind(t, bobUPN, fmt.Sprintf("app-%d", i)) })
		}
		wg.Wait()
		if n := p.r.dc.Calls().UserBinds() - before; n == 0 || n > limit {
			t.Errorf("the directory saw %d wrong passwords of one account, the limit is %d", n, limit)
		}
	})
}

// TestStage38b_TechnicalLogin: wrong passwords of a technical login close
// the address they came from, in that application; the login works from
// another address, and the console names the address (SPEC §42.7, TESTING
// 456).
func TestStage38b_TechnicalLogin(t *testing.T) {
	r := startDaemon(t, "")
	// from binds as the technical login from an address of this machine.
	from := func(local, password string) error {
		t.Helper()
		c, err := ldap.DialURL("ldaps://"+r.ldapsAddr, ldap.DialWithDialer(&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}), ldap.DialWithTLSConfig(r.tlsConfig(t)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		return c.Bind(tClientDN, password)
	}
	limit := r.d.cfg.Ratelimit.Account.MaxFailures
	for i := range limit {
		if err := from("127.0.0.2", fmt.Sprintf("Guess-%d", i)); err == nil {
			t.Fatal("a wrong password signs in")
		}
	}
	if err := from("127.0.0.2", clientPassword); err == nil {
		t.Error("the address with the wrong passwords is not closed")
	}
	if err := from("127.0.0.1", clientPassword); err != nil {
		t.Errorf("the login is refused from another address: %v", err)
	}
	locks := r.d.state.limiter.Locks()
	if len(locks) != 1 || locks[0].Target != ratelimit.TargetIP || locks[0].Key != "127.0.0.2" || locks[0].Scope != ratelimit.ScopeApp || locks[0].Profile != "app" {
		t.Errorf("locks: %+v", locks)
	}
	last, n, by := r.d.state.clientBinds.get("app", time.Now())
	if last.IsZero() || n != limit || len(by) != 1 || by[0].Address != "127.0.0.2" || by[0].Failures != limit {
		t.Errorf("the record: last %s, %d refused, %+v", last, n, by)
	}
}

// TestStage38b_PageLeftApproveBy: a request that waits when "portal"
// leaves approve_by is no longer confirmed on the page, as a system that
// left it cannot; it can still be refused there (SPEC §36.3).
func TestStage38b_PageLeftApproveBy(t *testing.T) {
	const by = "approve_by = [\"portal\", \"api:chat\"]"
	for _, answer := range []string{webapi.AnswerApprove, webapi.AnswerDeny} {
		t.Run(answer, func(t *testing.T) {
			s := startSystems(t, "vault", "second_factor = \"approve\"\napprove_timeout = \"5m\"\n"+by+"\n", trustedToken(t, "chat", scopesDecide, ""))
			s.serveReloads(t)
			key := makeBrowserKey()
			bob := s.person(t, "bob.brown", bobPass, s.connect(t, "bob.brown", bobPass), key)
			h := s.hold(t, "bob.brown@test.aldap", bobPass)
			id := s.requests(t, bob, 1).Requests[0].ID
			s.reloadFile(t, func(text string) string { return strings.Replace(text, by, "approve_by = [\"api:chat\"]", 1) })
			eventually(t, "the copy after the reload", func() bool { return s.ctl.daemon().portalByName("bob.brown") != nil })
			if r := s.requests(t, bob, 1).Requests[0]; !r.Elsewhere || len(r.Systems) != 1 || r.Systems[0] != "chat" {
				t.Errorf("the page offers its own answer: %+v", r)
			}
			status, body := s.answerWith(t, bob, key, id, answer)
			if answer == webapi.AnswerDeny {
				want(t, "deny", status, body, http.StatusNoContent, "")
				if err := h.answer(t); err == nil {
					t.Error("a refused sign-in passed")
				}
				return
			}
			if status == http.StatusNoContent {
				t.Error("the page confirmed the sign-in after the reload")
			}
			if n := len(s.r.d.state.vault.approvals.All()); n != 1 {
				t.Errorf("%d requests wait, want the same one for the system", n)
			}
			_ = h.conn.Close()
		})
	}
}

// TestStage38b_NotMeIsTheSameAccount: a wrong password and «This was not
// me» of one account are one account for the limit of the address, about a
// request and about a listed sign-in alike (SPEC §38.2, §36.2).
func TestStage38b_NotMeIsTheSameAccount(t *testing.T) {
	const ip = "[ratelimit.ip]\nmax_failures = 2\nwindow = \"10m\"\nlock_duration = \"10m\"\n"
	const upn = "bob.brown@test.aldap"
	for name, start := range map[string]func(t *testing.T, mode, factor, extra string) *pageRun{"listed": startAhead, "request": startApprovals} {
		t.Run(name, func(t *testing.T) {
			p := start(t, "proxy", "approve", ip)
			key := makeBrowserKey()
			bob := p.person(t, "bob.brown", bobPass, p.connect(t, "bob.brown", bobPass), key)
			p.refusedAs(t, "wrong password", p.hold(t, upn, "not-the-password").answer(t), "bob.brown", upstream.ReasonInvalidPassword, 1)
			h := p.hold(t, upn, bobPass)
			if name == "listed" {
				p.refusedAs(t, "not open", h.answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 1)
				status, body := p.disown(t, bob, key, p.requests(t, bob, 0).SignIns[0].ID)
				want(t, "not me", status, body, http.StatusNoContent, "")
			} else {
				status, body := p.answerWith(t, bob, key, p.requests(t, bob, 1).Requests[0].ID, webapi.AnswerNotMe)
				want(t, "not me", status, body, http.StatusNoContent, "")
				p.refusedAs(t, "not me", h.answer(t), "bob.brown", upstream.ReasonApproveDenied, 1)
			}
			if locks := p.r.d.state.limiter.Locks(); len(locks) != 0 {
				t.Errorf("one account locked the address as two: %+v", locks)
			}
			// Another account reaches the limit of two.
			if err := p.hold(t, "dan.davis@test.aldap", "not-the-password").answer(t); err == nil {
				t.Fatal("a wrong password signs in")
			}
			if locks := p.r.d.state.limiter.Locks(); len(locks) != 1 {
				t.Errorf("two accounts do not lock the address: %+v", locks)
			}
		})
	}
}
