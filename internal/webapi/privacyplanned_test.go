package webapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/totp"
)

// The planned deletion of fakePrivacy: one step of one account, a held
// pass of two accounts under the token "t-held".

func (f *fakePrivacy) plannedItem() privacy.Planned {
	since := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	return privacy.Planned{ID: "k-petro", Account: "petro", Cause: privacy.CauseAccess, Since: since, Step: privacy.StepSecrets,
		Days: 30, Rule: privacy.RuleGrace, Due: since.AddDate(0, 0, 30), At: time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)}
}

func (f *fakePrivacy) PlannedDeletion(context.Context) (privacy.PlannedView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := privacy.PlannedView{Items: []privacy.Planned{f.plannedItem()}, PostponeMax: 30, MassGuard: 20}
	if !f.heldRun {
		v.Held = &privacy.Held{Count: 2, Token: "t-held", Items: []privacy.Planned{f.plannedItem(), f.plannedItem()}}
	}
	return v, nil
}

func (f *fakePrivacy) PostponeDeletion(_ context.Context, id string, in api.PlannedPostpone, by string) (privacy.Planned, error) {
	if id != "k-petro" {
		return privacy.Planned{}, privacy.ErrNotFound
	}
	if in.Days < 1 || in.Days > 30 || in.Reason == "" {
		return privacy.Planned{}, privacy.ErrInvalid
	}
	p := f.plannedItem()
	p.Postponed = &privacy.Postponement{Until: p.Due.AddDate(0, 0, in.Days), Reason: in.Reason, By: by}
	return p, nil
}

func (f *fakePrivacy) ConfirmHeldDeletion(_ context.Context, token, _ string) (api.HeldResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if token == "t-stale" {
		return api.HeldResult{}, privacy.ErrCopiesStale
	}
	if f.heldRun || token != "t-held" {
		return api.HeldResult{}, privacy.ErrHeldChanged
	}
	f.heldRun = true
	return api.HeldResult{Secrets: 2}, nil
}

// TestPlanned_Console is scenarios 146 and 147 on the web API: the role
// admin sees the planned deletion and postpones a step; a held pass runs
// once with its token and a fresh 2FA code; the actions name no person.
func TestPlanned_Console(t *testing.T) {
	p := newFakePrivacy(0)
	e, dir := dirEnv(t, withPrivacy(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	dir.add(op)
	l := e.login()
	if r := e.as(e.sessionOf(op), "GET", "privacy/planned", nil); r.status != http.StatusForbidden {
		t.Fatalf("operator: %d %s", r.status, r.body)
	}
	var v privacy.PlannedView
	if r := e.as(l, "GET", "privacy/planned", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &v) != nil || len(v.Items) != 1 || v.Held == nil {
		t.Fatalf("planned: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/planned/k-petro/postpone", PostponeRequest{Days: 31, Reason: "x"}); r.status != http.StatusBadRequest {
		t.Errorf("31 days: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/planned/k-nobody/postpone", PostponeRequest{Days: 3, Reason: "x"}); r.status != http.StatusNotFound {
		t.Errorf("unknown account: %d %s", r.status, r.body)
	}
	var got privacy.Planned
	if r := e.as(l, "POST", "privacy/planned/k-petro/postpone", PostponeRequest{Days: 10, Reason: "A dispute"}); r.status != http.StatusOK ||
		json.Unmarshal(r.body, &got) != nil || got.Postponed == nil || got.Postponed.By == "" {
		t.Fatalf("postpone: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/planned/held/confirm", HeldConfirmRequest{Token: "t-held", Code: "000000"}); r.code() != "invalid_code" {
		t.Fatalf("a wrong code: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", "privacy/planned/held/confirm", HeldConfirmRequest{Token: "t-other", Code: e.code()}); r.status != http.StatusConflict || r.code() != "held_changed" {
		t.Fatalf("another list: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", "privacy/planned/held/confirm", HeldConfirmRequest{Token: "t-stale", Code: e.code()}); r.status != http.StatusServiceUnavailable || r.code() != "copies_stale" {
		t.Fatalf("copies out of date: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	var res api.HeldResult
	if r := e.as(l, "POST", "privacy/planned/held/confirm", HeldConfirmRequest{Token: "t-held", Code: e.code()}); r.status != http.StatusOK || json.Unmarshal(r.body, &res) != nil || res.Secrets != 2 {
		t.Fatalf("confirm: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", "privacy/planned/held/confirm", HeldConfirmRequest{Token: "t-held", Code: e.code()}); r.code() != "held_changed" {
		t.Fatalf("second confirm: %d %s", r.status, r.body)
	}
	got2 := map[string]any{}
	for _, rec := range e.ev.all() {
		switch action, _ := rec.Data["action"].(string); action {
		case ActionDeletionPostpone, ActionDeletionConfirm:
			got2[action] = rec.Data["target"]
		}
	}
	if got2[ActionDeletionPostpone] != "k-petro" || got2[ActionDeletionConfirm] != "" {
		t.Errorf("admin_action events: %v", got2)
	}
}
