package webapi

import (
	"fmt"
	"net/http"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
)

// TestStage25f_UserLink_PassesRole: the password link of the panel goes
// to the daemon with the role of the session, which refuses an operator
// for an account with a role in the panel (SPEC §18.5, scenario 153); the
// answer of that refusal is 403 forbidden.
func TestStage25f_UserLink_PassesRole(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	for _, role := range []string{config.RoleAdmin, config.RoleOperator} {
		dir.mu.Lock()
		dir.admins["k-alice"].role = role
		dir.mu.Unlock()
		if r := e.as(l, "POST", "users/dan/link", nil); r.status != http.StatusOK {
			t.Fatalf("%s: %d %s", role, r.status, r.body)
		}
		p.mu.Lock()
		got := p.linkRole
		p.mu.Unlock()
		if got != role {
			t.Fatalf("the daemon got role %q, the session has %q", got, role)
		}
	}
	p.mu.Lock()
	p.err = fmt.Errorf("%w: account olga has a role in the admin panel", api.ErrForbidden)
	p.mu.Unlock()
	if r := e.as(l, "POST", "users/olga/link", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("refusal of the daemon: %d %s", r.status, r.body)
	}
}
