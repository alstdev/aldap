package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// appOwn is a password of an application a person chose: it meets the
// default policy and differs from aliceOwn.
const appOwn = "S3CR3T-app-Passw0rd-c74"

// appEvents counts the events of kind in the log whose data match want.
func appEvents(t *testing.T, logs, kind string, want map[string]string) int {
	t.Helper()
	n := 0
	for _, e := range bindEvents(t, logs) {
		if e["event"] != kind {
			continue
		}
		data, _ := e["data"].(map[string]any)
		ok := true
		for k, v := range want {
			if data[k] != v {
				ok = false
			}
		}
		if ok {
			n++
		}
	}
	return n
}

// SPEC §31.3: with password = "per_profile" the profile takes only the
// password of the application; the main password and a person without one
// are refused.
func TestAppPassword_DaemonPerProfile(t *testing.T) {
	r, _ := startLocal(t, "", "password = \"per_profile\"\n")
	ctx := context.Background()
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("main password without one of the application: %v", err)
	}
	gen, err := r.d.state.vault.pw.GenerateAppPassword(ctx, r.ownAccount(t, "alice.adams"), "app")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", gen); err != nil {
		t.Fatalf("password of the application: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("main password: %v", err)
	}
	waitFor(t, func() bool {
		logs := r.logs.String()
		return appEvents(t, logs, "bind_fail", map[string]string{"password": "app"}) >= 1 &&
			appEvents(t, logs, "bind_ok", map[string]string{"password": "app"}) == 1 &&
			strings.Contains(logs, `"reason":"no_app_password"`)
	})
}

// TestNoSecretsInOutput_AppPasswords (TESTING.md 41 for Stage 32): with
// password = "main_or_per_profile" both passwords sign in, and neither a
// password of an application nor its hash appears in a log line, event,
// API answer about users, configuration dump, copy of data or store
// backup.
func TestNoSecretsInOutput_AppPasswords(t *testing.T) {
	r, ctl := startLocal(t, "", "password = \"main_or_per_profile\"\napp_password = \"own\"\n")
	ctx := context.Background()
	pw := r.d.state.vault.pw
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	a := r.ownAccount(t, "alice.adams")
	gen, err := pw.GenerateAppPassword(ctx, a, "app")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", gen); err != nil {
		t.Fatalf("generated password: %v", err)
	}
	const refused, wrong = "S3CR3T-sh0rt", "S3CR3T-wrong-app-Passw0rd-75"
	if err := pw.SetAppPassword(ctx, a, "app", []byte(refused), nil); err == nil {
		t.Fatal("a short password of the application is accepted")
	}
	if err := pw.SetAppPassword(ctx, a, "app", []byte(appOwn), nil); err != nil {
		t.Fatal(err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", gen); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("replaced password: %v", err)
	}
	for _, p := range []string{appOwn, aliceOwn} {
		if err := r.userBind(t, "alice.adams@test.aldap", p); err != nil {
			t.Fatalf("bind: %v", err)
		}
	}
	if err := r.userBind(t, "alice.adams@test.aldap", wrong); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("wrong password: %v", err)
	}
	record, err := r.d.state.vault.st.Get(store.BucketAppPasswords, a.Key)
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Profiles map[string]struct {
			Hash    string   `json:"hash"`
			History []string `json:"history"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(record, &rec); err != nil || rec.Profiles["app"].Hash == "" || len(rec.Profiles["app"].History) == 0 {
		t.Fatalf("record of the application password: %v %s", err, record)
	}
	waitFor(t, func() bool {
		logs := r.logs.String()
		return appEvents(t, logs, "bind_ok", map[string]string{"password": "app"}) == 2 &&
			appEvents(t, logs, "bind_ok", map[string]string{"password": "main"}) == 1 &&
			appEvents(t, logs, "app_password_set", map[string]string{"kind": "generated"}) == 1 &&
			appEvents(t, logs, "app_password_set", map[string]string{"kind": "own"}) == 1
	})
	if err := pw.RevokeAppPassword(a, "app", "admin"); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	users, err := ctl.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(users)
	out.Write(raw)
	one, _ := ctl.User(ctx, "alice.adams")
	raw, _ = json.Marshal(one)
	out.Write(raw)
	cfgTOML, err := ctl.ConfigTOML()
	if err != nil {
		t.Fatal(err)
	}
	out.Write(cfgTOML)
	copyOf, err := r.d.copyData(ctx, r.d.state.vault, &privacy.Request{Key: a.Key, Account: "alice.adams"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(copyOf)
	out.Write(raw)
	var backup bytes.Buffer
	if err := ctl.StoreBackup(ctx, &backup); err != nil {
		t.Fatal(err)
	}
	r.d.stop()
	out.WriteString(r.logs.String())
	if !strings.Contains(out.String(), `"event":"app_password_revoked"`) {
		t.Error("the scenario did not run: no revocation event in the output")
	}

	hashes := append([]string{rec.Profiles["app"].Hash}, rec.Profiles["app"].History...)
	markers := make([]string, 0, 5+2*len(hashes))
	markers = append(markers, gen, appOwn, refused, wrong, aliceOwn)
	for _, h := range hashes {
		markers = append(markers, h, strings.SplitN(h, "$", 6)[5])
	}
	for i, m := range markers {
		if bytes.Contains(out.Bytes(), []byte(m)) {
			t.Errorf("marker %d found in the output", i)
		}
		if bytes.Contains(backup.Bytes(), []byte(m)) {
			t.Errorf("marker %d found in the backup", i)
		}
	}
}

// SPEC §31.4, §31.5: the person makes, replaces and revokes a password
// of an application on the user page; an administrator lists and revokes
// it; a reset of the main password with a link revokes every one, a
// change by the person none.
func TestAppPassword_DaemonManagement(t *testing.T) {
	r, ctl := startLocal(t, "", "password = \"main_or_per_profile\"\ntitle = \"Team chat\"\n")
	ctx := context.Background()
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	key := r.ownAccount(t, "alice.adams").Key
	acc, err := ctl.PortalAccount(key)
	if err != nil || len(acc.AppPasswords) != 1 {
		t.Fatalf("the account: %+v %v", acc.AppPasswords, err)
	}
	if a := acc.AppPasswords[0]; a.Profile != "app" || a.Title != "Team chat" || a.Mode != config.AppPasswordGenerated || a.Only || a.Set != nil {
		t.Fatalf("the application: %+v", a)
	}
	if _, err := ctl.PortalAppPasswordGenerate(ctx, key, "app", "S3CR3T-wrong-Passw0rd", ""); !errors.Is(err, webapi.ErrPassword) {
		t.Fatalf("a wrong password: %v", err)
	}
	if _, err := ctl.PortalAppPasswordGenerate(ctx, key, "other", aliceOwn, ""); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("another profile: %v", err)
	}
	if err := ctl.PortalAppPasswordSet(ctx, key, "app", aliceOwn, "", appOwn); !errors.Is(err, api.ErrBadRequest) {
		t.Fatalf("an own password for a generated one: %v", err)
	}
	gen, err := ctl.PortalAppPasswordGenerate(ctx, key, "app", aliceOwn, "")
	if err != nil || len(gen) < 20 {
		t.Fatalf("generate: %v", err)
	}
	for _, pw := range []string{gen, aliceOwn} {
		if err := r.userBind(t, "alice.adams@test.aldap", pw); err != nil {
			t.Fatalf("bind: %v", err)
		}
	}
	list, err := ctl.UserAppPasswords(ctx, "alice.adams")
	if err != nil || len(list) != 1 || list[0].Kind != "generated" || list[0].Title != "Team chat" || list[0].Unused || list[0].Last == nil {
		t.Fatalf("the list of the administrator: %+v %v", list, err)
	}
	// The administrator revokes it; a second revocation finds nothing.
	if n, err := ctl.UserAppPasswordRevoke(ctx, "alice.adams", "app", "anna.admin"); n != 1 || err != nil {
		t.Fatalf("revoke: %d %v", n, err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", gen); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("a revoked password: %v", err)
	}
	if _, err := ctl.UserAppPasswordRevoke(ctx, "alice.adams", "app", "anna.admin"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("revoke twice: %v", err)
	}
	// The person revokes a new one; a second revocation finds nothing.
	if _, err := ctl.PortalAppPasswordGenerate(ctx, key, "app", aliceOwn, ""); err != nil {
		t.Fatal(err)
	}
	if err := ctl.PortalAppPasswordRevoke(ctx, key, "app", aliceOwn, ""); err != nil {
		t.Fatalf("revoke by the person: %v", err)
	}
	if err := ctl.PortalAppPasswordRevoke(ctx, key, "app", aliceOwn, ""); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("revoke by the person twice: %v", err)
	}
	// A change by the person keeps it; a reset with a link revokes it.
	gen, err = ctl.PortalAppPasswordGenerate(ctx, key, "app", aliceOwn, "")
	if err != nil {
		t.Fatal(err)
	}
	const changed = "S3CR3T-own-Passw0rd-a75"
	if err := ctl.PortalChangePassword(ctx, key, aliceOwn, "", changed); err != nil {
		t.Fatalf("change: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", gen); err != nil {
		t.Fatalf("after a change by the person: %v", err)
	}
	r.setOwnPassword(t, "alice.adams", "S3CR3T-own-Passw0rd-a76")
	if err := r.userBind(t, "alice.adams@test.aldap", gen); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("after a reset with a link: %v", err)
	}
	if list, err := ctl.UserAppPasswords(ctx, "alice.adams"); err != nil || len(list) != 0 {
		t.Fatalf("after a reset: %+v %v", list, err)
	}
	waitFor(t, func() bool {
		logs := r.logs.String()
		return appEvents(t, logs, "app_password_set", map[string]string{"kind": "generated"}) == 3 &&
			appEvents(t, logs, "app_password_revoked", map[string]string{"by": "anna.admin"}) == 1 &&
			appEvents(t, logs, "app_password_revoked", map[string]string{"by": "alice.adams"}) == 1 &&
			appEvents(t, logs, "app_password_revoked", map[string]string{"by": "admin"}) == 1
	})
}

// SPEC §31.2: with app_password = "own" the person chooses the password;
// the policy applies, and the own main password is refused.
func TestAppPassword_DaemonOwn(t *testing.T) {
	r, ctl := startLocal(t, "", "password = \"per_profile\"\napp_password = \"own\"\n")
	ctx := context.Background()
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	key := r.ownAccount(t, "alice.adams").Key
	if _, err := ctl.PortalAppPasswordGenerate(ctx, key, "app", aliceOwn, ""); !errors.Is(err, api.ErrBadRequest) {
		t.Fatalf("generate for an own one: %v", err)
	}
	var pe *vault.PolicyError
	if err := ctl.PortalAppPasswordSet(ctx, key, "app", aliceOwn, "", aliceOwn); !errors.As(err, &pe) || !slices.Contains(pe.Rules, vault.RuleMainPassword) {
		t.Fatalf("the main password: %v", err)
	}
	if err := ctl.PortalAppPasswordSet(ctx, key, "app", aliceOwn, "", "short"); !errors.As(err, &pe) {
		t.Fatalf("a short password: %v", err)
	}
	if err := ctl.PortalAppPasswordSet(ctx, key, "app", aliceOwn, "", appOwn); err != nil {
		t.Fatalf("set: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", appOwn); err != nil {
		t.Fatalf("bind: %v", err)
	}
	acc, err := ctl.PortalAccount(key)
	if err != nil || len(acc.AppPasswords) != 1 || !acc.AppPasswords[0].Only || acc.AppPasswords[0].Mode != config.AppPasswordOwn || acc.AppPasswords[0].Set == nil {
		t.Fatalf("the account: %+v %v", acc.AppPasswords, err)
	}
}
