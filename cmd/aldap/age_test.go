package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// Passwords of the tests of the age; they meet the default policy.
const (
	bobNext = "S3CR3T-own-Passw0rd-a81"
	appNext = "S3CR3T-app-Passw0rd-c82"
)

// startAged starts a vault-mode panel with the keys of env, whose
// profile "app" checks own passwords. Only Directors (alice.adams,
// frank.foster) have a role: bob.brown signs in to the user page without
// a 2FA connected with a link.
func startAged(t *testing.T, env map[string]string, extra, appExtra string) *panelRun {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
	return startPanelGroups(t, "vault", "admin_group = \"CN=Directors,CN=Users,DC=test,DC=aldap\"\n", extra, appExtra)
}

// expiredBinds counts the bind_fail events of password_expired with the
// password of kind.
func expiredBinds(t *testing.T, logs, kind string) int {
	t.Helper()
	n := 0
	for _, e := range bindEvents(t, logs) {
		data, _ := e["data"].(map[string]any)
		if e["event"] == "bind_fail" && e["reason"] == "password_expired" && data["password"] == kind {
			n++
		}
	}
	return n
}

// expiry lists the passwords of the age with the query q.
func expiry(t *testing.T, ctl *controller, q api.ExpiryQuery) api.PasswordExpiryList {
	t.Helper()
	out, err := ctl.PasswordExpiry(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// SPEC §31.9: the main password ends max_age after it was set; within
// expire_warning the list and the user page show it, after the end the
// applications refuse it (password_expired) and the user page signs in
// only to set a new one.
func TestAge_MainPassword(t *testing.T) {
	p := startAged(t, map[string]string{"ALDAP_VAULT_POLICY_MAX_AGE": "2160h"}, "", "")
	ctx := context.Background()
	clk := p.b.clk
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	set := clk.now()
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bind before the end: %v", err)
	}
	if l := expiry(t, p.ctl, api.ExpiryQuery{}); !l.On || len(l.Passwords) != 0 || l.Expiring != 0 {
		t.Fatalf("the list before the warning: %+v", l)
	}
	l := expiry(t, p.ctl, api.ExpiryQuery{Account: "bob.brown"})
	if len(l.Passwords) != 1 || l.Passwords[0].Kind != api.AgeKindMain || l.Passwords[0].State != api.AgeDate ||
		!l.Passwords[0].Date.Equal(set.Add(2160*time.Hour)) {
		t.Fatalf("the passwords of bob.brown: %+v", l.Passwords)
	}
	key := p.r.ownAccount(t, "bob.brown").Key
	clk.add(2160*time.Hour - 10*24*time.Hour)
	if l := expiry(t, p.ctl, api.ExpiryQuery{}); l.Expiring != 1 || len(l.Passwords) != 1 || l.Passwords[0].Account != "bob.brown" {
		t.Fatalf("the list within the warning: %+v", l)
	}
	acct, err := p.ctl.PortalAccount(key)
	if err != nil {
		t.Fatal(err)
	}
	if acct.PasswordAge != vault.AgeExpiring || acct.PasswordExpires == nil {
		t.Fatalf("the user page within the warning: %q %v", acct.PasswordAge, acct.PasswordExpires)
	}
	clk.add(11 * 24 * time.Hour)
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind after the end: %v", err)
	}
	waitFor(t, func() bool { return expiredBinds(t, p.r.logs.String(), "main") == 1 })
	if l := expiry(t, p.ctl, api.ExpiryQuery{}); l.Expired != 1 || len(l.Passwords) != 1 || l.Passwords[0].State != api.AgeExpired {
		t.Fatalf("the list after the end: %+v", l)
	}
	res, err := p.ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "bob.brown", Password: bobOwn})
	if err != nil {
		t.Fatal(err)
	}
	if res.Reason != "" || !res.Required || !res.Expired || res.Step != webapi.StepSetPassword {
		t.Fatalf("sign-in of the user page after the end: %+v", res)
	}
	if res, err := p.ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "bob.brown", Password: bobOwn + "-wrong"}); err != nil || res.Reason != webapi.ReasonInvalid {
		t.Fatalf("a wrong password after the end: %+v %v", res, err)
	}
	if err := p.ctl.PortalSetPassword(ctx, key, "", bobNext); err != nil {
		t.Fatalf("new password after the end: %v", err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobNext); err != nil {
		t.Fatalf("bind with the new password: %v", err)
	}
	if l := expiry(t, p.ctl, api.ExpiryQuery{}); l.Expired != 0 || l.Expiring != 0 {
		t.Fatalf("the list after the new password: %+v", l)
	}
	if err := p.ctl.PortalSetPassword(ctx, key, "", bobOwn); !errors.Is(err, webapi.ErrRefused) {
		t.Fatalf("the step to set a password after it closed: %v", err)
	}
}

// SPEC §31.9: turning a limit on, or shortening it, in the console ends
// no password earlier than expire_warning after the change.
func TestAge_SettingsGrace(t *testing.T) {
	p := startAged(t, nil, consoleEdit, "")
	clk := p.b.clk
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	clk.add(400 * 24 * time.Hour)
	day := int64(24 * 3600)
	for _, bad := range []api.SettingsRequest{
		{Policy: &vault.PolicyOverride{MaxAge: ptr(day - 1)}},
		{Policy: &vault.PolicyOverride{MaxAge: ptr(int64(87600*3600 + 1))}},
		{Policy: &vault.PolicyOverride{MaxAge: ptr(int64(-1))}},
		{Policy: &vault.PolicyOverride{ConsoleMaxAge: ptr(int64(3600))}},
		{Policy: &vault.PolicyOverride{ExpireWarning: ptr(day - 1)}},
		{Policy: &vault.PolicyOverride{ExpireWarning: ptr(91 * day)}},
	} {
		if _, _, err := p.ctl.SetSettings(bad, "test", ""); !errors.Is(err, api.ErrBadRequest) {
			t.Fatalf("%+v: %v", *bad.Policy, err)
		}
	}
	out, keys, err := p.ctl.SetSettings(api.SettingsRequest{Policy: &vault.PolicyOverride{MaxAge: ptr(day)}}, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != "vault.policy.max_age" {
		t.Fatalf("changed keys: %v", keys)
	}
	if out.Policy.Age.MaxS != day || out.Policy.Age.ConfiguredMaxS != 0 || out.Policy.Age.WarningS != 14*day {
		t.Fatalf("age in the settings: %+v", out.Policy.Age)
	}
	if !slices.Contains(out.Policy.Warnings, "max_age") {
		t.Fatalf("warnings: %v", out.Policy.Warnings)
	}
	// Set 400 days ago, a limit of one day: the password ends 14 days
	// after the change, not at once.
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bind right after the limit was turned on: %v", err)
	}
	if l := expiry(t, p.ctl, api.ExpiryQuery{}); l.Expiring != 1 {
		t.Fatalf("the list right after the change: %+v", l)
	}
	clk.add(13 * 24 * time.Hour)
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bind 13 days after the change: %v", err)
	}
	clk.add(2 * 24 * time.Hour)
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind 15 days after the change: %v", err)
	}
	// Off again: the password is valid at once.
	if _, _, err := p.ctl.SetSettings(api.SettingsRequest{}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bind after the limit was turned off: %v", err)
	}
	if l := expiry(t, p.ctl, api.ExpiryQuery{}); l.On {
		t.Fatalf("the list without a limit: %+v", l)
	}
}

// SPEC §31.9: a console password past its age opens only the account
// page and the change of the password; the new password opens the rest.
func TestAge_ConsolePassword(t *testing.T) {
	p := startAged(t, map[string]string{"ALDAP_VAULT_POLICY_CONSOLE_MAX_AGE": "720h"}, "", "")
	clk := p.b.clk
	p.connect2FA(t, "alice.adams")
	status, l := p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK || l.Step != "" {
		t.Fatalf("sign-in before the end: %d %q", status, l.Step)
	}
	clk.add(721 * time.Hour)
	if got := expiry(t, p.ctl, api.ExpiryQuery{Kind: api.AgeKindConsole}); got.Expired != 1 || len(got.Passwords) != 1 || got.Passwords[0].Kind != api.AgeKindConsole {
		t.Fatalf("the list of admin panel passwords: %+v", got)
	}
	status, l = p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK || l.Step != webapi.StepSetPassword {
		t.Fatalf("sign-in after the end: %d %q", status, l.Step)
	}
	sess := webCall{session: l.Session, csrf: l.CSRF}
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/v1/web/admin/overview", http.StatusForbidden},
		{http.MethodGet, "/v1/web/admin/users", http.StatusForbidden},
		{http.MethodGet, "/v1/web/admin/settings", http.StatusForbidden},
		{http.MethodGet, "/v1/web/admin/passwords/expiry", http.StatusForbidden},
		{http.MethodGet, "/v1/web/admin/session", http.StatusOK},
		{http.MethodGet, "/v1/web/admin/account", http.StatusOK},
	} {
		if status, raw := p.call(t, c.method, c.path, sess); status != c.want {
			t.Fatalf("%s %s in the session after the end: %d %s", c.method, c.path, status, raw)
		}
	}
	_, raw := p.call(t, http.MethodGet, "/v1/web/admin/session", sess)
	var info webapi.SessionInfo
	if err := json.Unmarshal(raw, &info); err != nil || info.Step != webapi.StepSetPassword {
		t.Fatalf("session after the end: %s %v", raw, err)
	}
	next := consolePass("alice.adams") + "-next"
	status, raw = p.call(t, http.MethodPost, "/v1/web/admin/account/password", webCall{session: l.Session, csrf: l.CSRF,
		body: webapi.ConsolePasswordRequest{Current: consolePass("alice.adams"), Code: p.code("alice.adams"), Password: next}})
	if status != http.StatusNoContent {
		t.Fatalf("change of the admin panel password after the end: %d %s", status, raw)
	}
	status, l = p.signIn(t, "alice.adams", next)
	if status != http.StatusOK || l.Step != "" {
		t.Fatalf("sign-in with the new admin panel password: %d %q", status, l.Step)
	}
	if status, raw := p.call(t, http.MethodGet, "/v1/web/admin/overview", webCall{session: l.Session, csrf: l.CSRF}); status != http.StatusOK {
		t.Fatalf("overview with the new admin panel password: %d %s", status, raw)
	}
}

// SPEC §31.9: a password of an application ends app_password_max_age
// after it was set; the main password still signs in where the profile
// takes both, and the user page shows the state of each application.
func TestAge_AppPassword(t *testing.T) {
	p := startAged(t, nil, "", "password = \"main_or_per_profile\"\napp_password = \"own\"\napp_password_max_age = \"720h\"\n")
	ctx := context.Background()
	clk := p.b.clk
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	acct := p.r.ownAccount(t, "bob.brown")
	if err := p.r.d.state.vault.pw.SetAppPassword(ctx, acct, "app", []byte(appOwn), nil); err != nil {
		t.Fatal(err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", appOwn); err != nil {
		t.Fatalf("bind with the password of the application: %v", err)
	}
	clk.add(721 * time.Hour)
	if err := p.r.userBind(t, "bob.brown@test.aldap", appOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind with the password of the application after the end: %v", err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bind with the main password: %v", err)
	}
	waitFor(t, func() bool { return expiredBinds(t, p.r.logs.String(), "app") == 1 })
	l := expiry(t, p.ctl, api.ExpiryQuery{Kind: api.AgeKindApp})
	if len(l.Passwords) != 1 || l.Passwords[0].Profile != "app" || l.Passwords[0].State != api.AgeExpired {
		t.Fatalf("the list of passwords of applications: %+v", l)
	}
	page, err := p.ctl.PortalAccount(acct.Key)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.AppPasswords) != 1 || page.AppPasswords[0].Age != vault.AgeExpired || page.PasswordAge != "" {
		t.Fatalf("the user page: %+v", page)
	}
	if err := p.r.d.state.vault.pw.SetAppPassword(ctx, acct, "app", []byte(appNext), nil); err != nil {
		t.Fatal(err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", appNext); err != nil {
		t.Fatalf("bind with the new password of the application: %v", err)
	}
}

// SPEC §31.9: the attributes of shadow(5) follow the password the
// profile accepts: the day of the end less the limit, the limit and the
// warning in days; without a limit only the day of the change.
func TestAge_Shadow(t *testing.T) {
	p := startAged(t, map[string]string{"ALDAP_VAULT_POLICY_MAX_AGE": "2160h"}, "", "")
	v := p.r.d.state.vault
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	key := p.r.ownAccount(t, "bob.brown").Key
	set, _, err := v.pw.PasswordSetAt(key)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := v.shadowAge("app", "main")(key)
	end := set.Add(2160*time.Hour).Unix() / 86400
	if !ok || got.Max != 90 || got.Warning != 14 || got.LastChange != end-90 {
		t.Fatalf("shadow age: %+v %v, want the end on day %d", got, ok, end)
	}
	if _, ok := v.shadowAge("app", "per_profile")(key); ok {
		t.Fatal("shadow age of a password of the application the account has not")
	}
	other := p.r.ownAccount(t, "dan.davis").Key
	if _, ok := v.shadowAge("app", "main")(other); ok {
		t.Fatal("shadow age of an account without a password")
	}
}

// SPEC §31.9, §32.11: the page of an application of the file with
// console = "edit" sets which passwords it takes; a value equal to the
// file is not kept, and the file decides whether the values hold
// together.
func TestAge_AppEdit(t *testing.T) {
	p := startAged(t, nil, "", "console = \"edit\"\n")
	p.serveReloads(t)
	ctx := context.Background()
	per, own, month := "per_profile", "own", int64(720*3600)
	if _, err := p.ctl.EditApp(ctx, "app", webapi.EditRequest{Password: ptr("bogus")}, "test", ""); !errors.Is(err, api.ErrBadRequest) {
		t.Fatalf("an unknown value of password: %v", err)
	}
	if _, err := p.ctl.EditApp(ctx, "app", webapi.EditRequest{AppPasswordMaxAgeS: &month}, "test", ""); !errors.Is(err, api.ErrBadRequest) {
		t.Fatalf("app_password_max_age with password = main: %v", err)
	}
	if _, err := p.ctl.EditApp(ctx, "app", webapi.EditRequest{Password: &per, AppPassword: &own, AppPasswordMaxAgeS: &month}, "test", ""); err != nil {
		t.Fatal(err)
	}
	c := p.ctl.daemon().appConsole("app")
	if !c.Passwords || c.Stored == nil || c.Stored.Password == nil || *c.Stored.Password != per || c.Stored.AppPasswordMaxAgeS == nil || *c.Stored.AppPasswordMaxAgeS != month {
		t.Fatalf("the values of the admin panel: %+v", c)
	}
	waitFor(t, func() bool {
		cfg := p.ctl.daemon().cfg
		return cfg.Profiles["app"].Password == per && cfg.Profiles["app"].AppPasswordMaxAge.D() == 720*time.Hour
	})
	if l, ok := p.ctl.daemon().state.vault.limits(); !ok || l.Apps["app"] != 720*time.Hour {
		t.Fatalf("the limits in force: %+v", l)
	}
	main := "main"
	if _, err := p.ctl.EditApp(ctx, "app", webapi.EditRequest{Password: &main}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if c := p.ctl.daemon().appConsole("app"); c.Stored != nil {
		t.Fatalf("values equal to the file are kept: %+v", c.Stored)
	}
}

func ptr[T any](v T) *T { return &v }

// TestComparePasswordExpiry_Order: the earliest end first, then by
// account and kind; the passwords without a limit last.
func TestComparePasswordExpiry_Order(t *testing.T) {
	t.Parallel()
	at := func(d int) *time.Time {
		v := time.Date(2027, 1, d, 0, 0, 0, 0, time.UTC)
		return &v
	}
	got := []api.PasswordExpiry{
		{Account: "carol", Kind: api.AgeKindMain, State: api.AgeNever},
		{Account: "bob", Kind: api.AgeKindApp, Profile: "wiki", State: api.AgeDate, Date: at(5)},
		{Account: "bob", Kind: api.AgeKindMain, State: api.AgeDate, Date: at(5)},
		{Account: "alice", Kind: api.AgeKindMain, State: api.AgeNever},
		{Account: "dave", Kind: api.AgeKindConsole, State: api.AgeExpired, Date: at(1)},
		{Account: "alice", Kind: api.AgeKindApp, Profile: "mail", State: api.AgeDate, Date: at(5)},
	}
	slices.SortFunc(got, comparePasswordExpiry)
	want := []string{"dave/console", "alice/app/mail", "bob/app/wiki", "bob/main", "alice/main", "carol/main"}
	for i, e := range got {
		name := e.Account + "/" + e.Kind
		if e.Profile != "" {
			name += "/" + e.Profile
		}
		if name != want[i] {
			t.Fatalf("order %d = %s, want %s (all: %+v)", i, name, want[i], got)
		}
	}
}

// TestEditOf_Passwords (SPEC §31.2, §32.11): the passwords of an
// application change only where it checks them itself (auth = "local");
// a value equal to the file is not kept.
func TestEditOf_Passwords(t *testing.T) {
	t.Parallel()
	s := func(v string) *string { return &v }
	n := func(v int64) *int64 { return &v }
	up := &config.Profile{}
	for name, req := range map[string]webapi.EditRequest{
		"password":     {Password: s(config.PasswordPerProfile)},
		"app_password": {AppPassword: s(config.AppPasswordOwn)},
		"max_age":      {AppPasswordMaxAgeS: n(86400)},
	} {
		_, err := editOf(up, req)
		var fe *webapi.FieldError
		if !errors.As(err, &fe) || fe.Field != "password" || !errors.Is(err, api.ErrBadRequest) {
			t.Errorf("%s of an application of the directory: %v", name, err)
		}
	}
	local := &config.Profile{Auth: "local"}
	e, err := editOf(local, webapi.EditRequest{Password: s(config.PasswordMain), AppPassword: s(config.AppPasswordGenerated), AppPasswordMaxAgeS: n(0)})
	if err != nil || !e.Empty() {
		t.Errorf("the values of the file: %+v %v", e, err)
	}
	e, err = editOf(local, webapi.EditRequest{Password: s(config.PasswordPerProfile), AppPassword: s(config.AppPasswordOwn), AppPasswordMaxAgeS: n(86400)})
	if err != nil || e.Password == nil || *e.Password != config.PasswordPerProfile || e.AppPassword == nil || e.AppPasswordMaxAgeS == nil || *e.AppPasswordMaxAgeS != 86400 {
		t.Errorf("new values: %+v %v", e, err)
	}
}
