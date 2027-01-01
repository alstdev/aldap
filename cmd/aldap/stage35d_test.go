//go:build integration

package main

// Stage 35d: the warning of the lock for inactivity, giving access back,
// the console, the CLI and the user page (SPEC §34.3-§34.5).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/webapi"
)

// inactiveOf lists where account stands under the lock for inactivity as
// "profile:state" (an empty profile for the whole account).
func inactiveOf(t *testing.T, ctl *controller, account string, q api.InactivityQuery) []string {
	t.Helper()
	list, err := ctl.Inactivity(context.Background(), q)
	if err != nil {
		t.Fatalf("inactivity: %v", err)
	}
	var out []string
	for _, e := range list.Entries {
		if e.Account == account {
			out = append(out, e.Profile+":"+e.State)
		}
	}
	return out
}

// sweepTo moves the clock of p to at and runs a pass over the accounts.
func (p *panelRun) sweepTo(at time.Time) {
	if d := at.Sub(p.b.clk.now()); d > 0 {
		p.b.clk.add(d)
	}
	p.r.d.state.vault.sweepInactive()
}

// TestStage35d_WarningAndRestore: the coming lock is listed for the
// warning period of its rule, the value of the application over the
// general one; the person gives the access to the application back with
// a 2FA code only, an operator does it for anybody but a whole account
// with a role in the console; every return is an event; the users list,
// the overview, the card, the user page and the copy of data show the
// state and the date (TESTING.md 292, 294, 295).
func TestStage35d_WarningAndRestore(t *testing.T) {
	p := startAged(t, map[string]string{
		"ALDAP_VAULT_POLICY_INACTIVE_LOCK_AFTER": "720h",
		"ALDAP_VAULT_POLICY_INACTIVE_WARNING":    "48h",
	}, "", "inactive_after = \"240h\"\ninactive_warning = \"120h\"\n")
	ctx := context.Background()
	waitFor(t, func() bool { return copySynced(p.ctl, "app") })
	p.connect2FA(t, "alice.adams")
	p.r.setOwnPassword(t, "alice.adams", aliceOwn)
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	t0 := p.b.clk.now()
	p.sweepTo(t0)
	p.sweepTo(t0.Add(day))
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatal(err)
	}

	// The warning of the application is 120h: bob, without a bind, is
	// listed 5 days after the start, alice 6 days after her bind; the
	// account rule (48h) lists nobody yet.
	p.sweepTo(t0.Add(5*day + 12*time.Hour))
	if got := inactiveOf(t, p.ctl, "bob.brown", api.InactivityQuery{}); !slices.Equal(got, []string{"app:" + api.InactiveSoon}) {
		t.Fatalf("bob after 5.5 days: %v", got)
	}
	if got := inactiveOf(t, p.ctl, "alice.adams", api.InactivityQuery{}); got != nil {
		t.Fatalf("alice before the warning: %v", got)
	}
	p.sweepTo(t0.Add(6*day + 12*time.Hour))
	if got := inactiveOf(t, p.ctl, "alice.adams", api.InactivityQuery{}); !slices.Equal(got, []string{"app:" + api.InactiveSoon}) {
		t.Fatalf("alice after 6.5 days: %v", got)
	}
	// With an account, every coming lock: the account rule too.
	if got := inactiveOf(t, p.ctl, "alice.adams", api.InactivityQuery{Account: "alice.adams"}); !slices.Contains(got, ":"+api.InactiveSoon) {
		t.Fatalf("every coming lock of alice: %v", got)
	}
	// The counts of the tile of the overview and of the list.
	all, err := p.ctl.Inactivity(ctx, api.InactivityQuery{Account: "alice.adams"})
	if err != nil || !all.On || all.Soon < 2 || all.Locked != 0 {
		t.Fatalf("counts: %+v %v", all, err)
	}
	alice := p.r.ownAccount(t, "alice.adams")
	acc, err := p.ctl.PortalAccount(alice.Key)
	if err != nil || len(acc.Inactivity) != 1 || acc.Inactivity[0].Profile != "app" || acc.Inactivity[0].Locked ||
		!acc.Inactivity[0].Date.Equal(t0.Add(11*day)) {
		t.Fatalf("user page of alice: %+v %v", acc.Inactivity, err)
	}

	// The locks: bob after 10 days, alice 10 days after her bind.
	p.sweepTo(t0.Add(11 * day))
	waitFor(t, func() bool {
		return len(findEvents(p.r, events.AppAccessInactive, func(e events.Record) bool { return e.Account == "alice.adams" })) == 1
	})
	page, err := p.ctl.UserList(ctx, webapi.UserQuery{Filter: webapi.FilterInactive, App: "app", Page: 1, PerPage: 50})
	if err != nil || page.Counts[webapi.FilterInactive] < 2 {
		t.Fatalf("users locked for inactivity: %+v %v", page.Counts, err)
	}
	for _, u := range page.Users {
		if !slices.Contains(u.InactiveApps, "app") {
			t.Errorf("%s is listed without a lock", u.Account)
		}
	}
	card, err := p.ctl.UserCard(ctx, "bob.brown")
	if err != nil || len(card.Inactivity) == 0 || card.Inactivity[0].State != api.InactiveLocked || card.Inactivity[0].Date == nil {
		t.Fatalf("card of bob: %+v %v", card.Inactivity, err)
	}
	cp, err := p.r.d.copyData(ctx, p.r.d.state.vault, &privacy.Request{Key: alice.Key, Account: "alice.adams"})
	if err != nil || len(cp.Inactivity) == 0 || !cp.Inactivity[0].Locked || cp.Inactivity[0].Date.IsZero() {
		t.Fatalf("copy of alice: %+v %v", cp.Inactivity, err)
	}
	// The copy also says when the account and the application were last used
	// and what is kept of an administrator (SPEC §47.3).
	bound := t0.Add(day)
	if cp.LastAction == nil || cp.LastAction.Before(bound) || len(cp.AppUses) != 1 || !cp.AppUses[0].Last.Equal(bound) || cp.AppUses[0].App == "" {
		t.Errorf("the last use in the copy: %v %+v, want %v", cp.LastAction, cp.AppUses, bound)
	}
	if cp.Role != config.RoleAdmin || cp.ConsolePasswordSet == nil {
		t.Errorf("the role in the copy: %q, admin panel password set %v", cp.Role, cp.ConsolePasswordSet)
	}

	// The person: without 2FA, a refusal that says so; with a wrong code,
	// a refusal; with the code, the access is back and the count starts
	// again.
	bob := p.r.ownAccount(t, "bob.brown")
	if err := p.ctl.PortalRestoreAccess(ctx, bob.Key, "app", "123456"); !errors.Is(err, webapi.ErrNoTOTP) {
		t.Fatalf("bob without 2FA: %v", err)
	}
	if err := p.ctl.PortalRestoreAccess(ctx, alice.Key, "app", "000000"); !errors.Is(err, webapi.ErrCode) {
		t.Fatalf("alice with a wrong code: %v", err)
	}
	if err := p.ctl.PortalRestoreAccess(ctx, alice.Key, "plain", p.code("alice.adams")); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("an access that is not locked: %v", err)
	}
	if err := p.ctl.PortalRestoreAccess(ctx, alice.Key, "app", p.code("alice.adams")); err != nil {
		t.Fatalf("alice with the code: %v", err)
	}
	restored := waitEvents(t, p.r, "alice", events.AppAccessRestored, func(e events.Record) bool { return e.Account == "alice.adams" })
	if restored.Profile != "app" || restored.Data["by"] != "alice.adams" || restored.Data["source"] != api.RestoreSourcePortal {
		t.Fatalf("app_access_restored: %+v", restored)
	}
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("alice after the return: %v", err)
	}

	// An operator gives bob's access back.
	if err := p.ctl.InactivityRestoreAs(ctx, "bob.brown", "app", "frank.foster", api.RestoreSourcePanel, config.RoleOperator); err != nil {
		t.Fatalf("an operator for bob: %v", err)
	}
	ev := waitEvents(t, p.r, "bob", events.AppAccessRestored, func(e events.Record) bool { return e.Account == "bob.brown" })
	if ev.Data["by"] != "frank.foster" || ev.Data["source"] != api.RestoreSourcePanel {
		t.Fatalf("app_access_restored of bob: %+v", ev)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bob after the return: %v", err)
	}
	if err := p.ctl.InactivityRestoreAs(ctx, "bob.brown", "app", "frank.foster", api.RestoreSourcePanel, config.RoleOperator); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("a second return: %v", err)
	}

	// The accounts: 30 days after the last bind. An operator does not
	// give back alice, who has a role in the console; an admin does.
	p.sweepTo(t0.Add(42 * day))
	waitFor(t, func() bool { return len(findEvents(p.r, events.AccountInactiveLocked, nil)) >= 2 })
	if err := p.ctl.InactivityRestoreAs(ctx, "alice.adams", "", "frank.foster", api.RestoreSourcePanel, config.RoleOperator); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("an operator for an account with a role: %v", err)
	}
	if err := p.ctl.InactivityRestoreAs(ctx, "bob.brown", "", "frank.foster", api.RestoreSourcePanel, config.RoleOperator); err != nil {
		t.Fatalf("an operator for bob: %v", err)
	}
	if err := p.ctl.InactivityRestore(ctx, "alice.adams", "", "aldapctl", api.BlockSourceCLI); err != nil {
		t.Fatalf("the CLI for alice: %v", err)
	}
	// An event reaches the log after the action has answered.
	eventually(t, "account_inactive_restored of both accounts", func() bool {
		return len(findEvents(p.r, events.AccountInactiveRestored, nil)) >= 2
	})
	got := findEvents(p.r, events.AccountInactiveRestored, nil)
	who := make([]string, 0, len(got))
	for _, e := range got {
		who = append(who, e.Account+"/"+e.Data["by"].(string)+"/"+e.Data["source"].(string))
	}
	slices.Sort(who)
	if want := []string{"alice.adams/aldapctl/cli", "bob.brown/frank.foster/panel"}; !slices.Equal(who, want) {
		t.Fatalf("account_inactive_restored: %v, want %v", who, want)
	}
	if got := inactiveOf(t, p.ctl, "bob.brown", api.InactivityQuery{State: api.InactiveLocked, Kind: api.InactiveKindAccount}); got != nil {
		t.Fatalf("bob is still locked: %v", got)
	}
}

// TestStage35d_WarningOff: with the warning "off" nobody is listed before
// the lock; the lock comes at its time with its event (TESTING.md 292).
func TestStage35d_WarningOff(t *testing.T) {
	s := startStage35c(t, map[string]string{
		"ALDAP_VAULT_POLICY_INACTIVE_LOCK_AFTER": "240h",
		"ALDAP_VAULT_POLICY_INACTIVE_WARNING":    "off",
	}, localApp)
	s.sweep(0)
	s.sweep(10*day - time.Minute)
	list, err := s.ctl.Inactivity(context.Background(), api.InactivityQuery{})
	if err != nil || !list.On || len(list.Entries) != 0 || list.Soon != 0 {
		t.Fatalf("before the lock: %+v %v", list, err)
	}
	s.sweep(time.Minute)
	waitEvents(t, s.r, "bob", events.AccountInactiveLocked, func(e events.Record) bool { return e.Account == "bob.brown" })
	list, err = s.ctl.Inactivity(context.Background(), api.InactivityQuery{State: api.InactiveLocked})
	if err != nil || list.Locked == 0 || !strings.Contains(entriesText(list), "bob.brown") {
		t.Fatalf("after the lock: %+v %v", list, err)
	}
}

// entriesText writes the accounts of a list on one line.
func entriesText(l api.InactivityList) string {
	var b strings.Builder
	for _, e := range l.Entries {
		b.WriteString(e.Account + " ")
	}
	return b.String()
}
