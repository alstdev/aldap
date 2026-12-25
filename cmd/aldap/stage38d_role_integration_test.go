//go:build integration

package main

// Integration tests of Stage 38d: the sessions of the user page and a role
// in the console (SPEC §36.6).

import (
	"net/http"
	"testing"

	"aldap/internal/webapi"
)

// TestStage38d_RoleEndsPageSessions: a person who gets a role in the
// console while the user page is open signs in again, under the rules for
// such a person; sessions of others go on.
func TestStage38d_RoleEndsPageSessions(t *testing.T) {
	const own = "Own-Password-Of-Bob-38"
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			var p *pageRun
			var l, other webapi.PortalLogin
			if mode == "proxy" {
				p = startAppLinks(t, mode)
				bob, dan := p.connect(t, "bob.brown", bobPass), p.connect(t, "dan.davis", "dan.davis-pass")
				l = p.person(t, "bob.brown", bobPass, bob, browserKey{})
				other = p.personNow(t, "dan.davis", "dan.davis-pass", dan, browserKey{})
			} else {
				p = startPage(t, "")
				p.r.setOwnPassword(t, "bob.brown", own)
				p.r.setOwnPassword(t, "dan.davis", own+"9")
				l, other = p.pageSignIn(t, "bob.brown", own), p.pageSignIn(t, "dan.davis", own+"9")
			}
			if !p.alive(t, l) || !p.alive(t, other) || isAdmin(t, p.ctl, "bob.brown") {
				t.Fatal("before the role")
			}
			p.r.setDirAttr(t, bobDN, "memberOf", "CN=Directors,CN=Users,DC=test,DC=aldap")
			p.r.syncCopy(t)
			p.r.d.state.vault.adminKick <- struct{}{}
			waitFor(t, func() bool { return isAdmin(t, p.ctl, "bob.brown") })
			for _, path := range []string{"approvals", "account"} {
				status, body := p.page(t, http.MethodGet, path, l, nil, nil)
				want(t, path+" after the role", status, body, http.StatusUnauthorized, "session_required")
			}
			if !p.alive(t, other) {
				t.Error("the session of another person ended")
			}
		})
	}
}
