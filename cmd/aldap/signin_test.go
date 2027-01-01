package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/privacy"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// breachedNext is a password of the tests of breached passwords; it meets
// the default policy and is not in the list.
const breachedNext = "S3CR3T-next-Passw0rd-b93"

// withBreached puts a list that holds passwords in force, as a list file
// or a list by link would.
func withBreached(t *testing.T, p *panelRun, passwords ...string) {
	t.Helper()
	list, err := vault.ReadBreached(strings.NewReader(strings.Join(passwords, "\n")+"\n"), 0)
	if err != nil {
		t.Fatal(err)
	}
	p.r.d.state.vault.pw.SetBreached(list)
}

// recordsOf returns the events of kind in the output of the core whose
// data hold want.
func recordsOf(r *running, kind string, want map[string]any) []events.Record {
	var out []events.Record
	for _, line := range strings.Split(r.logs.String(), "\n") {
		if !strings.HasPrefix(line, `{"schema":"aldap.event.v1"`) {
			continue
		}
		var rec events.Record
		if json.Unmarshal([]byte(line), &rec) != nil || rec.Event != kind {
			continue
		}
		match := true
		for k, v := range want {
			match = match && rec.Data[k] == v
		}
		if match {
			out = append(out, rec)
		}
	}
	return out
}

// markEvents counts the events of kind whose data hold want.
func markEvents(r *running, kind string, want map[string]any) int {
	return len(recordsOf(r, kind, want))
}

// TestSignIn_BreachedWarn (SPEC §31.9): under the default warn a bind
// with a breached password is accepted and marks it once; the channels
// get the count without the name; the console sees the mark, a token of
// the API does not; «Require a change» then refuses the password until a
// new one is set, which clears both marks.
func TestSignIn_BreachedWarn(t *testing.T) {
	p := startAged(t, nil, "", "")
	ctx := context.Background()
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	key := p.r.ownAccount(t, "bob.brown").Key
	withBreached(t, p, bobOwn)
	for i := range 2 {
		if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
			t.Fatalf("bind %d with a breached password under warn: %v", i, err)
		}
	}
	waitFor(t, func() bool { return markEvents(p.r, events.PasswordBreached, map[string]any{"kind": "main"}) == 1 })
	waitFor(t, func() bool {
		return markEvents(p.r, events.BreachedPasswordsFound, map[string]any{"count": float64(1)}) == 1
	})
	if n := markEvents(p.r, events.PasswordBreached, nil); n != 1 {
		t.Fatalf("password_breached %d times; once per password", n)
	}
	for _, e := range recordsOf(p.r, events.BreachedPasswordsFound, nil) {
		if e.Account != "" || e.AccountHash != "" {
			t.Fatalf("breached_passwords_found names someone: %+v", e)
		}
	}
	if f, err := p.r.d.state.vault.pw.FlagsOf(key, vault.AgeMain); err != nil || !f.Breached || f.Required != "" {
		t.Fatalf("marks under warn: %+v %v", f, err)
	}
	page, err := p.ctl.PortalAccount(key)
	if err != nil || !page.PasswordBreached {
		t.Fatalf("the user page: %+v %v", page, err)
	}
	marked := expiry(t, p.ctl, api.ExpiryQuery{Console: true, Breached: true})
	if marked.Breached != 1 || len(marked.Passwords) != 1 || !marked.Passwords[0].Breached || marked.Passwords[0].Account != "bob.brown" ||
		marked.Passwords[0].State != api.AgeNever || marked.Passwords[0].ID == "" {
		t.Fatalf("the admin panel list of breached passwords: %+v", marked)
	}
	token := expiry(t, p.ctl, api.ExpiryQuery{Account: "bob.brown"})
	if token.Breached != 0 || len(token.Passwords) != 1 || token.Passwords[0].Breached {
		t.Fatalf("a token sees the mark: %+v", token)
	}

	console := privacy.WithActor(ctx, privacy.Actor{By: "frank.foster", Role: config.RoleOperator})
	if err := p.ctl.UserRequireChangeAs(console, "bob.brown", api.AgeKindMain, "", "frank.foster", config.RoleOperator); err != nil {
		t.Fatalf("require a change: %v", err)
	}
	waitFor(t, func() bool {
		return markEvents(p.r, events.PasswordMustChange, map[string]any{"kind": "main", "cause": vault.RequiredAdmin, "by": "frank.foster"}) == 1
	})
	if err := p.ctl.UserRequireChangeAs(ctx, "bob.brown", api.AgeKindMain, "", "frank.foster", config.RoleOperator); err != nil {
		t.Fatalf("require a change again: %v", err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind with a password that must be changed: %v", err)
	}
	waitFor(t, func() bool { return markEvents(p.r, events.BindFail, nil) > 0 })
	if l := expiry(t, p.ctl, api.ExpiryQuery{}); l.MustChange != 1 || len(l.Passwords) != 1 || l.Passwords[0].State != api.AgeMustChange {
		t.Fatalf("the list with a change required: %+v", l)
	}
	res, err := p.ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "bob.brown", Password: bobOwn})
	if err != nil || res.Reason != "" || !res.Required || res.Expired || res.Cause != webapi.CauseAdmin || res.Step != webapi.StepSetPassword {
		t.Fatalf("sign-in of the user page: %+v %v", res, err)
	}
	if err := p.ctl.PortalSetPassword(ctx, key, "", breachedNext); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", breachedNext); err != nil {
		t.Fatalf("bind with the new password: %v", err)
	}
	if f, err := p.r.d.state.vault.pw.FlagsOf(key, vault.AgeMain); err != nil || f.Breached || f.Required != "" {
		t.Fatalf("marks after the new password: %+v %v", f, err)
	}
	if strings.Contains(p.r.logs.String(), bobOwn) || strings.Contains(p.r.logs.String(), breachedNext) {
		t.Fatal("a password in the output")
	}
	if n := markEvents(p.r, events.PasswordMustChange, nil); n != 1 {
		t.Fatalf("password_must_change %d times; a repeated request changes nothing", n)
	}
	if got := countEntries(entriesOf(t, p.r, "bob.brown"), privacy.ActRestrict, "frank.foster"); got == 0 {
		t.Error("the request is not in the log of actions with personal data")
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestSignIn_BreachedMustChange (SPEC §31.9): breached_on_sign_in =
// must_change, set in the file, puts the password in the state «must
// change» at the sign-in that finds it: the user page opens only the
// step that sets a new one, binds are refused after it.
func TestSignIn_BreachedMustChange(t *testing.T) {
	p := startAged(t, map[string]string{"ALDAP_VAULT_POLICY_BREACHED_ON_SIGN_IN": "must_change"}, "", "")
	ctx := context.Background()
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	key := p.r.ownAccount(t, "bob.brown").Key
	withBreached(t, p, bobOwn)
	res, err := p.ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "bob.brown", Password: bobOwn})
	if err != nil || !res.Required || res.Cause != webapi.CauseBreached || res.Step != webapi.StepSetPassword {
		t.Fatalf("sign-in of the user page: %+v %v", res, err)
	}
	waitFor(t, func() bool {
		return markEvents(p.r, events.PasswordMustChange, map[string]any{"kind": "main", "cause": vault.RequiredBreached}) == 1
	})
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind after must_change: %v", err)
	}
	if err := p.ctl.PortalSetPassword(ctx, key, "", breachedNext); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", breachedNext); err != nil {
		t.Fatalf("bind with the new password: %v", err)
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestSignIn_BreachedOff (SPEC §31.9): off compares nothing at a sign-in.
func TestSignIn_BreachedOff(t *testing.T) {
	p := startAged(t, map[string]string{"ALDAP_VAULT_POLICY_BREACHED_ON_SIGN_IN": "off"}, "", "")
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	key := p.r.ownAccount(t, "bob.brown").Key
	withBreached(t, p, bobOwn)
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if _, err := p.ctl.PortalSignIn(context.Background(), webapi.UserCredentials{Name: "bob.brown", Password: bobOwn}); err != nil {
		t.Fatal(err)
	}
	if f, err := p.r.d.state.vault.pw.FlagsOf(key, vault.AgeMain); err != nil || f.Breached {
		t.Fatalf("marks under off: %+v %v", f, err)
	}
	if n := markEvents(p.r, events.PasswordBreached, nil); n != 0 {
		t.Fatalf("password_breached under off: %d", n)
	}
}

// TestRequireChange_Roles (SPEC §21.1, §31.9): an operator does not
// require a change of the password of an account with a role in the
// console, an admin does; the kind and the password must exist.
func TestRequireChange_Roles(t *testing.T) {
	p := startAged(t, nil, "", "")
	ctx := context.Background()
	p.connect2FA(t, "alice.adams")
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	if err := p.ctl.UserRequireChangeAs(ctx, "alice.adams", api.AgeKindConsole, "", "frank.foster", config.RoleOperator); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("an operator for an account with a role: %v", err)
	}
	if err := p.ctl.UserRequireChangeAs(ctx, "alice.adams", api.AgeKindConsole, "", "frank.foster", config.RoleAdmin); err != nil {
		t.Fatalf("an admin for an account with a role: %v", err)
	}
	key := p.r.ownAccount(t, "alice.adams").Key
	if f, err := p.r.d.state.vault.pw.FlagsOf(key, vault.AgeConsole); err != nil || f.Required != vault.RequiredAdmin {
		t.Fatalf("console marks: %+v %v", f, err)
	}
	// The console opens only the change of its password, and says why.
	status, l := p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK || l.Step != webapi.StepSetPassword {
		t.Fatalf("admin panel sign-in with a change required: %d %q", status, l.Step)
	}
	sess := webCall{session: l.Session, csrf: l.CSRF}
	if status, raw := p.call(t, http.MethodGet, "/v1/web/admin/overview", sess); status != http.StatusForbidden {
		t.Fatalf("overview with a change required: %d %s", status, raw)
	}
	_, raw := p.call(t, http.MethodGet, "/v1/web/admin/session", sess)
	var info webapi.SessionInfo
	if err := json.Unmarshal(raw, &info); err != nil || info.Step != webapi.StepSetPassword || info.Cause != webapi.CauseAdmin {
		t.Fatalf("session: %s %v", raw, err)
	}
	for _, c := range []struct {
		kind, profile string
		want          error
	}{
		{"other", "", api.ErrBadRequest},
		{api.AgeKindApp, "", api.ErrBadRequest},
		{api.AgeKindMain, "app", api.ErrBadRequest},
		{api.AgeKindApp, "app", api.ErrNotFound},
		{api.AgeKindConsole, "", api.ErrNotFound},
	} {
		if err := p.ctl.UserRequireChange(ctx, "bob.brown", c.kind, c.profile, "token"); !errors.Is(err, c.want) {
			t.Errorf("%s/%s: %v, want %v", c.kind, c.profile, err, c.want)
		}
	}
	if err := p.ctl.UserRequireChange(ctx, "nobody.here", api.AgeKindMain, "", "token"); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("an unknown account: %v", err)
	}
}

// TestPasswordExpiry_Log (SPEC §27.6, §31.9): each account a client of
// the API receives is an entry of the log of actions with personal data;
// the console reading the list writes none.
func TestPasswordExpiry_Log(t *testing.T) {
	p := startAged(t, map[string]string{"ALDAP_VAULT_POLICY_MAX_AGE": "2160h"}, "", "")
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	count := func() int {
		return countEntries(entriesOf(t, p.r, "bob.brown"), privacy.ActExport, "reminders")
	}
	before := count()
	if _, err := p.ctl.PasswordExpiry(privacy.WithActor(context.Background(), privacy.Actor{By: "web", Role: config.RoleAdmin}), api.ExpiryQuery{Account: "bob.brown", Console: true}); err != nil {
		t.Fatal(err)
	}
	token := privacy.WithActor(context.Background(), privacy.Actor{By: "reminders", Role: privacy.RoleAPI})
	l, err := p.ctl.PasswordExpiry(token, api.ExpiryQuery{Account: "bob.brown"})
	if err != nil || len(l.Passwords) != 1 {
		t.Fatalf("the list: %+v %v", l, err)
	}
	if got := count(); got != before+1 {
		t.Fatalf("entries of the export: %d, want %d", got, before+1)
	}
	for _, e := range entriesOf(t, p.r, "bob.brown") {
		if e.Action == privacy.ActExport && e.By == "reminders" && (len(e.What) != 1 || e.What[0] != whatPasswordAge) {
			t.Fatalf("entry: %+v", e)
		}
	}
}

// TestBreachedFound_Period (SPEC §31.9): the first match is sent at once,
// the following ones of the hour in one count at its end, and a new hour
// starts with the next match.
func TestBreachedFound_Period(t *testing.T) {
	var f breachedFound
	t0 := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	if n := f.add(t0); n != 1 {
		t.Fatalf("the first match: %d", n)
	}
	if n := f.due(t0.Add(time.Hour)); n != 0 {
		t.Fatalf("an hour without more matches: %d", n)
	}
	f = breachedFound{}
	f.add(t0)
	for i := range 3 {
		if n := f.add(t0.Add(time.Duration(i+1) * time.Minute)); n != 0 {
			t.Fatalf("match %d within the hour sent at once", i+2)
		}
	}
	if n := f.due(t0.Add(59 * time.Minute)); n != 0 {
		t.Fatalf("before the end of the hour: %d", n)
	}
	if n := f.due(t0.Add(time.Hour)); n != 3 {
		t.Fatalf("at the end of the hour: %d", n)
	}
	if n := f.due(t0.Add(2 * time.Hour)); n != 0 {
		t.Fatalf("again: %d", n)
	}
	if n := f.add(t0.Add(3 * time.Hour)); n != 1 {
		t.Fatalf("a match after a quiet hour: %d", n)
	}
}

// TestCheckOnSignIn (SPEC §31.9): the console keeps warn or off for
// breached_on_sign_in; must_change comes only from the file, and the
// console does not replace it there.
func TestCheckOnSignIn(t *testing.T) {
	str := func(s string) *string { return &s }
	for _, c := range []struct {
		name, file string
		want, cur  *string
		ok         bool
	}{
		{"none", config.BreachedOnSignInWarn, nil, nil, true},
		{"warn", config.BreachedOnSignInWarn, str("warn"), nil, true},
		{"off", config.BreachedOnSignInWarn, str("off"), str("warn"), true},
		{"must_change", config.BreachedOnSignInWarn, str("must_change"), nil, false},
		{"unknown", config.BreachedOnSignInOff, str("block"), nil, false},
		{"file must_change", config.BreachedOnSignInMustChange, str("off"), nil, false},
		{"unchanged", config.BreachedOnSignInMustChange, str("off"), str("off"), true},
	} {
		cfg := &config.Config{}
		cfg.Vault.Policy.BreachedOnSignIn = c.file
		err := checkOnSignIn(cfg, vault.PolicyOverride{BreachedOnSignIn: c.want}, vault.PolicyOverride{BreachedOnSignIn: c.cur})
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, api.ErrBadRequest)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	file := ageLimits{OnSignIn: config.BreachedOnSignInMustChange}
	if got := withAgeOverride(file, vault.PolicyOverride{BreachedOnSignIn: str("off")}); got.OnSignIn != config.BreachedOnSignInMustChange {
		t.Errorf("a stored value replaced must_change of the file: %q", got.OnSignIn)
	}
	if got := withAgeOverride(ageLimits{OnSignIn: "warn"}, vault.PolicyOverride{BreachedOnSignIn: str("must_change")}); got.OnSignIn != "warn" {
		t.Errorf("a stored must_change applies: %q", got.OnSignIn)
	}
	if got := withAgeOverride(ageLimits{OnSignIn: "warn"}, vault.PolicyOverride{BreachedOnSignIn: str("off")}); got.OnSignIn != "off" {
		t.Errorf("a stored off does not apply: %q", got.OnSignIn)
	}
}

// TestSignIn_BreachedKinds (SPEC §31.9): the password of an application
// at a bind and the console password at a console sign-in are compared
// too, each marked under its kind, and the card shows each mark.
func TestSignIn_BreachedKinds(t *testing.T) {
	p := startAged(t, nil, "", "password = \"main_or_per_profile\"\napp_password = \"own\"\n")
	ctx := context.Background()
	p.connect2FA(t, "alice.adams")
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	acct := p.r.ownAccount(t, "bob.brown")
	if err := p.r.d.state.vault.pw.SetAppPassword(ctx, acct, "app", []byte(appOwn), nil); err != nil {
		t.Fatal(err)
	}
	withBreached(t, p, appOwn, consolePass("alice.adams"))
	if err := p.r.userBind(t, "bob.brown@test.aldap", appOwn); err != nil {
		t.Fatalf("bind with the password of the application: %v", err)
	}
	waitFor(t, func() bool { return markEvents(p.r, events.PasswordBreached, map[string]any{"kind": "app"}) == 1 })
	if e := recordsOf(p.r, events.PasswordBreached, nil)[0]; e.Profile != "app" || e.Account == "" {
		t.Fatalf("password_breached of the application: %+v", e)
	}
	if status, l := p.signIn(t, "alice.adams", consolePass("alice.adams")); status != http.StatusOK || l.Step != "" {
		t.Fatalf("admin panel sign-in under warn: %d %q", status, l.Step)
	}
	waitFor(t, func() bool { return markEvents(p.r, events.PasswordBreached, map[string]any{"kind": "console"}) == 1 })
	card, err := p.ctl.UserCard(ctx, "alice.adams")
	if err != nil || card.ConsolePassword == nil || !card.ConsolePassword.Breached {
		t.Fatalf("the card of alice.adams: %+v %v", card.ConsolePassword, err)
	}
	bob, err := p.ctl.UserCard(ctx, "bob.brown")
	if err != nil || len(bob.AppPasswords) != 1 || !bob.AppPasswords[0].Breached || bob.Password == nil || bob.Password.Breached {
		t.Fatalf("the card of bob.brown: %+v %+v %v", bob.Password, bob.AppPasswords, err)
	}
	schematest.Check(t, p.events("", nil)...)
}
