package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/privacy"
	"aldap/internal/store"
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
