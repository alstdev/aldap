package webapi

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
)

// TestRequireChange (SPEC §21.1, §31.9): the roles operator and admin ask
// for a new password with a fresh 2FA code; the core gets the kind, the
// profile and the role of the session; viewer is refused; the action is
// audited with the account only.
func TestRequireChange(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	vw := &fakeAdmin{key: "k-vw", name: "vera", role: viewer, enrolled: true}
	dir.add(op)
	dir.add(vw)
	if r := e.as(e.sessionOf(vw), "POST", "users/dan/require-change", api.RequireChange{Kind: api.AgeKindMain}); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("viewer: %d %s", r.status, r.body)
	}
	s := e.sessionOf(op)
	if r := e.as(s, "POST", "users/dan/require-change", map[string]string{"kind": "main", "password": "x"}); r.status != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d %s", r.status, r.body)
	}
	r := e.as(s, "POST", "users/dan/require-change", api.RequireChange{Kind: api.AgeKindApp, Profile: "mail"})
	if r.status != http.StatusNoContent {
		t.Fatalf("operator: %d %s", r.status, r.body)
	}
	if !slices.Contains(p.noted(), "require-change dan app mail by olga as operator") {
		t.Fatalf("the core was asked: %v", p.noted())
	}
	var audited []events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionRequireChange {
			audited = append(audited, ev)
		}
	}
	if len(audited) != 1 || audited[0].Data["target"] != "dan" || audited[0].Data["by"] != "olga" {
		t.Fatalf("admin_action: %+v", audited)
	}

	// The core refuses an account with a role for an operator.
	p.err = fmt.Errorf("%w: only the role admin", api.ErrForbidden)
	if r := e.as(s, "POST", "users/bob/require-change", api.RequireChange{Kind: api.AgeKindMain}); r.status != http.StatusForbidden {
		t.Errorf("refused by the core: %d %s", r.status, r.body)
	}
	p.err = nil

	// A sensitive action: an old 2FA check asks for a fresh code.
	e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
	if r := e.as(s, "POST", "users/dan/require-change", api.RequireChange{Kind: api.AgeKindMain}); r.status != http.StatusForbidden || r.code() != "step_up_required" {
		t.Fatalf("no fresh code asked: %d %s", r.status, r.code())
	}
}
