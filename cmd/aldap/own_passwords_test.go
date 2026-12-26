package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events/schematest"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/vault"
)

// localApp makes [profile.app] check own passwords against the directory
// copy.
const localApp = "auth = \"local\"\ncache.mode = \"replica\"\ncache.sync_interval = \"1h\"\n"

// Own passwords of the tests; they meet the default policy and differ
// from the directory passwords of the fixture ("<name>-pass").
const (
	aliceOwn = "S3CR3T-own-Passw0rd-a71"
	bobOwn   = "S3CR3T-own-Passw0rd-b72"
	danOwn   = "S3CR3T-own-Passw0rd-d73"
)

// neighborCodes accepts the codes of the 30 seconds before and after: the
// test types several codes within one step.
const neighborCodes = "[totp]\ntolerance = 1\n"

// startLocal starts a vault-mode daemon whose profile "app" checks own
// passwords, and waits for the directory copy.
func startLocal(t *testing.T, extra, appExtra string) (*running, *controller) {
	t.Helper()
	vaultMode(t)
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML()+extra, localApp+appExtra)
	ctl := r.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	return r, ctl
}

// ownAccount returns the account of the copies as internal/vault names it.
func (r *running) ownAccount(t *testing.T, name string) vault.Account {
	t.Helper()
	ca, err := r.d.findCopyAccount(name)
	if err != nil {
		t.Fatal(err)
	}
	return vaultAccount(ca.acct)
}

// setOwnPassword gives an account an own password the way a user gets
// one: an administrator creates a link, the code sets the password.
func (r *running) setOwnPassword(t *testing.T, name, password string) {
	t.Helper()
	ctx := context.Background()
	l, err := r.controller().UserLinkAs(ctx, name, "admin", config.RoleAdmin)
	if err != nil {
		t.Fatalf("link for %s: %v", name, err)
	}
	a := r.ownAccount(t, name)
	if err := r.d.state.vault.pw.SetPasswordByLink(ctx, &a, l.Code, []byte(password)); err != nil {
		t.Fatalf("password of %s: %v", name, err)
	}
}

// syncCopy forces a sync of the copy of "app" and waits for one that
// read the directory after the call. A sync already running when it is
// called absorbs the request and may end first with what it read before
// (syncs of a copy run one at a time), so it waits twice: the second sync
// to end started after the first one ended.
func (r *running) syncCopy(t *testing.T) {
	t.Helper()
	r.syncProfile(t, "app")
}

// syncProfile is syncCopy for the copy of the named profile.
func (r *running) syncProfile(t *testing.T, name string) {
	t.Helper()
	synced := func() int {
		n := 0
		for _, line := range strings.Split(r.logs.String(), "\n") {
			if strings.Contains(line, `"event":"replica_synced"`) && strings.Contains(line, `"profile":"`+name+`"`) {
				n++
			}
		}
		return n
	}
	for range 2 {
		n := synced()
		if err := r.controller().Sync(context.Background(), name); err != nil {
			t.Fatal(err)
		}
		waitFor(t, func() bool { return synced() > n })
	}
}

// setDirAttr changes an attribute of a fixture entry in the directory.
func (r *running) setDirAttr(t *testing.T, dn, attr, value string) {
	t.Helper()
	e := r.dc.Dir.Lookup(dn)
	if e == nil {
		t.Fatalf("no entry %s", dn)
	}
	e = e.Clone()
	e.Set(attr, value)
	if err := r.dc.Dir.Upsert(e); err != nil {
		t.Fatal(err)
	}
}

// bindEvents returns the bind and own-password events of the log, each
// checked against docs/events.schema.json.
func bindEvents(t *testing.T, logs string) []map[string]any {
	t.Helper()
	s, err := schematest.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, `"schema":"aldap.event.v1"`) {
			continue
		}
		var doc map[string]any
		if json.Unmarshal([]byte(line), &doc) != nil {
			continue
		}
		switch doc["event"] {
		case "bind_ok", "bind_fail", "bind_blocked", "op_denied", "password_set", "password_changed", "password_link_created", "password_link_used",
			"password_link_revoked", "totp_enrolled", "totp_reset", "app_password_set", "app_password_revoked":
			var v any
			_ = json.Unmarshal([]byte(line), &v)
			if errs := s.Validate(v); len(errs) > 0 {
				t.Errorf("event violates the schema: %v\n%s", errs, line)
			}
			out = append(out, doc)
		}
	}
	return out
}

// hasBind reports a bind_ok event with the given data.via whose account
// (the name as the client sent it) starts with account.
func hasBind(evs []map[string]any, account, via string) bool {
	for _, e := range evs {
		data, _ := e["data"].(map[string]any)
		name, _ := e["account"].(string)
		if e["event"] == "bind_ok" && strings.HasPrefix(name, account) && data["via"] == via {
			return true
		}
	}
	return false
}

// eventually polls cond for up to ten seconds and reports what is missing:
// an event reaches the log through the bus, after the LDAP answer.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Errorf("no %s", what)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// wantEvent waits for an event of a kind with a reason.
func (r *running) wantEvent(t *testing.T, kind, reason string) {
	t.Helper()
	eventually(t, kind+" "+reason+" event", func() bool { return hasEvent(bindEvents(t, r.logs.String()), kind, reason) })
}

// wantBind waits for a bind_ok event of an account with data.via.
func (r *running) wantBind(t *testing.T, account, via string) {
	t.Helper()
	eventually(t, "bind_ok event of "+account+" with via = "+via, func() bool { return hasBind(bindEvents(t, r.logs.String()), account, via) })
}

// wantKind waits for an event of a kind about an account.
func (r *running) wantKind(t *testing.T, kind, account string) {
	t.Helper()
	eventually(t, kind+" event of "+account, func() bool {
		for _, e := range bindEvents(t, r.logs.String()) {
			if e["event"] == kind && e["account"] == account {
				return true
			}
		}
		return false
	})
}

// TestOwnPassword_BindForms is TESTING.md 71 and the code side of 72:
// every form of the name signs in with the own password, the upstream is
// not asked, and a wrong password answers like an unknown account.
func TestOwnPassword_BindForms(t *testing.T) {
	r, _ := startLocal(t, "", "")
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind: %v", err)
	}
	res := search(t, c, tUsersDN, "(sAMAccountName=alice.adams)")
	if len(res.Entries) != 1 {
		t.Fatalf("alice in the copy: %d entries", len(res.Entries))
	}
	virtualDN := res.Entries[0].DN
	before := r.dc.Calls().UserBinds()
	for _, name := range []string{"alice.adams@test.aldap", `TEST\alice.adams`, "alice.adams", virtualDN, "ALICE.ADAMS@TEST.ALDAP"} {
		if err := r.userBind(t, name, aliceOwn); err != nil {
			t.Errorf("%s with the own password: %v", name, err)
		}
		if err := r.userBind(t, name, "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("%s with the directory password: %v", name, err)
		}
	}
	wrong := r.userBind(t, "alice.adams@test.aldap", aliceOwn+"x")
	unknown := r.userBind(t, "nobody@test.aldap", aliceOwn)
	noPassword := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass")
	diagnostic := func(err error) string {
		var le *ldap.Error
		if errors.As(err, &le) && le.Err != nil {
			return le.Err.Error()
		}
		return ""
	}
	for name, err := range map[string]error{"wrong password": wrong, "unknown account": unknown, "account without a password": noPassword} {
		if ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("%s: %v", name, err)
		}
		if got, want := diagnostic(err), diagnostic(wrong); got != want {
			t.Errorf("%s answers %q, a wrong password %q", name, got, want)
		}
	}
	if got := r.dc.Calls().UserBinds(); got != before {
		t.Errorf("the upstream was asked for %d user binds", got-before)
	}
	// The session of a user who signed in with the own password searches.
	u := r.ldaps(t)
	if err := u.Bind("alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatal(err)
	}
	if res := search(t, u, tUsersDN, "(sAMAccountName=alice.adams)", "mail"); len(res.Entries) != 1 {
		t.Errorf("search after the bind: %d entries", len(res.Entries))
	}
	r.wantBind(t, "alice.adams", "local")
	for _, reason := range []string{"invalid_password", "unknown_account", "no_local_password"} {
		r.wantEvent(t, "bind_fail", reason)
	}
}

// TestOwnPassword_WithoutUpstream is the bind part of TESTING.md 63 and
// the Stage 22 criterion: a stopped upstream does not stop the sign-in
// with an own password, also after a restart of the core.
func TestOwnPassword_WithoutUpstream(t *testing.T) {
	r, _ := startLocal(t, "", "")
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.dc.Kill()
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password with the upstream stopped: %v", err)
	}
	r.d.stop()
	r.d.state.close()
	r2 := restart(t, r)
	ctl := r2.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	if err := r2.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password after a restart without the upstream: %v", err)
	}
	if err := r2.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("directory password after a restart: %v", err)
	}
	// The list of users is read from the copy.
	users, err := ctl.Users(context.Background())
	if err != nil || len(users) == 0 {
		t.Fatalf("users without the upstream: %d, %v", len(users), err)
	}
}

// TestOwnPassword_AccessState is TESTING.md 66 with the own-password side
// of 64 and 65: a lockout of the directory does not touch the own
// password (unless respect_lockout is set); an account that expired or
// was disabled in the directory is refused although its own password is
// right.
func TestOwnPassword_AccessState(t *testing.T) {
	r, _ := startLocal(t, "", "")
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.setOwnPassword(t, "bob.brown", bobOwn)
	r.setOwnPassword(t, "dan.davis", danOwn)
	office := func(cn string) string { return "CN=" + cn + ",OU=Office,DC=test,DC=aldap" }
	r.setDirAttr(t, office("Alice Adams"), "lockoutTime", "134000000000000000")
	r.setDirAttr(t, office("Bob Brown"), "accountExpires", "130000000000000000") // 2012
	r.setDirAttr(t, office("Dan Davis"), "userAccountControl", "514")
	r.syncCopy(t)
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("locked out in the directory, own password: %v", err)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", bobOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("expired in the directory, own password: %v", err)
	}
	if err := r.userBind(t, "dan.davis@test.aldap", danOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("disabled in the directory, own password: %v", err)
	}
	r.wantEvent(t, "bind_fail", "expired")
	u, err := r.controller().User(context.Background(), "bob.brown")
	if err != nil || u.Access != api.AccessExpired || !u.OwnPassword || u.Expires == nil {
		t.Fatalf("user view of an expired account: %+v, %v", u, err)
	}
	// respect_lockout = true makes the lockout of the directory count,
	// from the next sync on: the copy reads lockoutTime only then.
	r.reloadWith(t, func(s string) string { return s + "\n[directory]\nrespect_lockout = true\n" })
	r.syncCopy(t)
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("respect_lockout: %v", err)
	}
	r.wantEvent(t, "bind_fail", "locked_in_ad")
}

// storeKeysOf lists every key of the buckets own passwords use.
func storeKeysOf(t *testing.T, st *store.Store) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, b := range []string{store.BucketPasswords, store.BucketLinks, store.BucketTOTP, store.BucketSettings} {
		keys, err := st.Keys(b)
		if err != nil {
			t.Fatal(err)
		}
		out[b] = keys
	}
	return out
}

// TestDirectoryPasswordNeverStored is TESTING.md 74 and 75: in the
// transition period an account without an own password is checked in the
// upstream and nothing of its password is kept; an account with an own
// password signs in with it only; after the date the directory password
// is refused.
func TestDirectoryPasswordNeverStored(t *testing.T) {
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	r, ctl := startLocal(t, "", "transition_until = \""+until+"\"\nconsole = \"edit\"\n")
	ctx := context.Background()
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	st := r.d.state.vault.st
	keysBefore := storeKeysOf(t, st)
	recordBefore, err := st.Get(store.BucketPasswords, r.ownAccount(t, "alice.adams").Key)
	if err != nil {
		t.Fatal(err)
	}

	// bob has no own password: the directory checks him.
	binds := r.dc.Calls().UserBinds()
	if err := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); err != nil {
		t.Fatalf("directory password in the transition period: %v", err)
	}
	if got := r.dc.Calls().UserBinds(); got != binds+1 {
		t.Fatalf("upstream user binds: %d, want 1", got-binds)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", "not-the-password"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("wrong directory password: %v", err)
	}
	// alice has an own password: the directory is not asked for her.
	binds = r.dc.Calls().UserBinds()
	if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("directory password of an account with an own password: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password in the transition period: %v", err)
	}
	if got := r.dc.Calls().UserBinds(); got != binds {
		t.Fatalf("the upstream was asked for an account with an own password: %d binds", got-binds)
	}

	// Nothing was written for the directory password: no new record, the
	// existing one untouched.
	if after := storeKeysOf(t, st); fmt.Sprint(after) != fmt.Sprint(keysBefore) {
		t.Fatalf("store keys changed:\nbefore %v\nafter  %v", keysBefore, after)
	}
	if u, err := ctl.User(ctx, "bob.brown"); err != nil || u.OwnPassword {
		t.Fatalf("bob after a directory sign-in: %+v, %v", u, err)
	}
	if recordAfter, _ := st.Get(store.BucketPasswords, r.ownAccount(t, "alice.adams").Key); !bytes.Equal(recordAfter, recordBefore) {
		t.Fatal("the password record of alice changed")
	}
	r.wantBind(t, "bob.brown", "directory")
	r.wantBind(t, "alice.adams", "local")

	// After the date (here: an end kept in the store, which wins over the
	// configuration while console = "edit") the directory password is
	// refused without asking the upstream.
	if err := r.d.state.vault.pw.SetTransition("app", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	binds = r.dc.Calls().UserBinds()
	if err := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("directory password after the transition period: %v", err)
	}
	if got := r.dc.Calls().UserBinds(); got != binds {
		t.Fatalf("the upstream was asked after the transition period: %d binds", got-binds)
	}
	r.wantEvent(t, "bind_fail", "no_local_password")
	if err := r.d.state.vault.pw.ResetTransition("app"); err != nil {
		t.Fatal(err)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); err != nil {
		t.Fatalf("directory password after the reset to the configured date: %v", err)
	}

	// Neither the files of the store nor the output hold the passwords.
	r.d.stop()
	r.d.state.close()
	for _, name := range []string{"vault.db", "replica.db"} {
		raw, err := os.ReadFile(filepath.Join(st.Dir(), name))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{"bob.brown-pass", "alice.adams-pass", "not-the-password", aliceOwn} {
			if bytes.Contains(raw, []byte(m)) {
				t.Errorf("%s holds %q", name, m)
			}
		}
	}
	for _, m := range []string{"bob.brown-pass", "alice.adams-pass", "not-the-password", aliceOwn} {
		if strings.Contains(r.logs.String(), m) {
			t.Errorf("the output holds %q", m)
		}
	}
}

// TestOwnPassword_TOTP is the bind side of TESTING.md 80: «password and
// code» is accepted, a wrong code and an account without 2FA are
// refused, and the same string is accepted again from the same address
// within totp_reuse_window.
func TestOwnPassword_TOTP(t *testing.T) {
	clk := privacyClock(t)
	r, ctl := startLocal(t, neighborCodes, "second_factor = \"totp\"\ntotp_reuse_window = \"8h\"\n")
	ctx := context.Background()
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.setOwnPassword(t, "bob.brown", bobOwn)
	pw := r.d.state.vault.pw
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	step := totp.Step(clk.now())
	// Enrolment uses the previous step, so the current one is free.
	if err := pw.EnrollTOTP(r.ownAccount(t, "alice.adams"), secret, totp.Code(secret, step-1), "alice.adams", vault.OriginSelf); err != nil {
		t.Fatal(err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("password without a code: %v", err)
	}
	wrong := "000000"
	for s := step - 1; s <= step+2; s++ {
		if totp.Code(secret, s) == wrong {
			wrong = "000001"
		}
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn+wrong); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("wrong code: %v", err)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", bobOwn+"123456"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("account without 2FA: %v", err)
	}
	good := aliceOwn + totp.Code(secret, totp.Step(clk.now())+1)
	if err := r.userBind(t, "alice.adams@test.aldap", good); err != nil {
		t.Fatalf("password and code: %v", err)
	}
	// The application reconnects with the string it was given.
	if err := r.userBind(t, "alice.adams@test.aldap", good); err != nil {
		t.Fatalf("the same string within the window: %v", err)
	}
	for _, reason := range []string{"totp_invalid", "totp_not_enrolled"} {
		r.wantEvent(t, "bind_fail", reason)
	}
	u, err := ctl.User(ctx, "alice.adams")
	if err != nil || !u.TOTP || !u.OwnPassword {
		t.Fatalf("user view: %+v, %v", u, err)
	}
	// An administrator disconnects the 2FA: the remembered string is
	// forgotten with it.
	if err := ctl.UserTOTPReset(ctx, "alice.adams", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", good); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("after the 2FA reset: %v", err)
	}
	if err := ctl.UserTOTPReset(ctx, "alice.adams", "admin"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("second reset: %v", err)
	}
	if u, _ := ctl.User(ctx, "alice.adams"); u.TOTP {
		t.Fatal("2FA still shown after the reset")
	}
	r.wantKind(t, "totp_enrolled", "alice.adams")
	r.wantKind(t, "totp_reset", "alice.adams")
}

// TestOwnPassword_PasswordModifyRefused is TESTING.md 82: the Password
// Modify operation is refused in vault mode too, and changes nothing.
func TestOwnPassword_PasswordModifyRefused(t *testing.T) {
	r, _ := startLocal(t, "", "")
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	c := r.ldaps(t)
	if err := c.Bind("alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatal(err)
	}
	const next = "S3CR3T-next-Passw0rd-82"
	_, err := c.PasswordModify(ldap.NewPasswordModifyRequest("", aliceOwn, next))
	if ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
		t.Fatalf("Password Modify: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", next); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("the refused password works: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("the password in force: %v", err)
	}
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"op_denied"`) })
	bindEvents(t, r.logs.String())
	if strings.Contains(r.logs.String(), next) {
		t.Error("the output holds the refused password")
	}
}

// TestOwnPassword_Users drives /v1/users through the controller: the
// list, one account, a link and its use, and the refusals.
func TestOwnPassword_Users(t *testing.T) {
	r, ctl := startLocal(t, "", "")
	ctx := context.Background()
	users, err := ctl.Users(ctx)
	if err != nil || len(users) < 2 {
		t.Fatalf("users: %d, %v", len(users), err)
	}
	for i := 1; i < len(users); i++ {
		if strings.ToLower(users[i-1].Account) > strings.ToLower(users[i].Account) {
			t.Fatalf("users not sorted: %s before %s", users[i-1].Account, users[i].Account)
		}
	}
	for _, name := range []string{"alice.adams", "alice.adams@test.aldap", `TEST\alice.adams`, "CN=Alice Adams,OU=Office,DC=test,DC=aldap"} {
		u, err := ctl.User(ctx, name)
		if err != nil || u.Account != "alice.adams" || u.OwnPassword || u.TOTP || u.Link != nil || u.Access != api.AccessOK ||
			len(u.Profiles) != 1 || u.Profiles[0] != "app" {
			t.Fatalf("user %q: %+v, %v", name, u, err)
		}
	}
	if _, err := ctl.User(ctx, "nobody"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("unknown account: %v", err)
	}
	if _, err := ctl.UserLink(ctx, "nobody", "admin"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("link for an unknown account: %v", err)
	}
	if err := ctl.UserTOTPReset(ctx, "nobody", "admin"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("2FA reset of an unknown account: %v", err)
	}

	first, err := ctl.UserLink(ctx, "alice.adams", "admin")
	if err != nil || first.Account != "alice.adams" || first.Purpose != vault.PurposePassword ||
		time.Until(first.Expires) < 29*time.Minute || time.Until(first.Expires) > 30*time.Minute {
		t.Fatalf("link: %+v, %v", first, err)
	}
	if u, _ := ctl.User(ctx, "alice.adams"); u.Link == nil || u.Link.By != "admin" || !u.Link.Expires.Equal(first.Expires) {
		t.Fatalf("user with a link: %+v", u)
	}
	// A new link revokes the old one.
	second, err := ctl.UserLink(ctx, "alice.adams", "admin")
	if err != nil || second.Code == first.Code {
		t.Fatalf("second link: %v", err)
	}
	a := r.ownAccount(t, "alice.adams")
	pw := r.d.state.vault.pw
	if err := pw.SetPasswordByLink(ctx, &a, first.Code, []byte(aliceOwn)); !errors.Is(err, vault.ErrLink) {
		t.Fatalf("replaced link: %v", err)
	}
	// The policy of the configuration applies; a refused password keeps
	// the link.
	var pe *vault.PolicyError
	if err := pw.SetPasswordByLink(ctx, &a, second.Code, []byte("Alice.Adams-Passw0rd-1")); !errors.As(err, &pe) {
		t.Fatalf("password with the account name: %v", err)
	}
	if err := pw.SetPasswordByLink(ctx, &a, second.Code, []byte(aliceOwn)); err != nil {
		t.Fatalf("link: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("bind with the password set by the link: %v", err)
	}
	if u, _ := ctl.User(ctx, "alice.adams"); !u.OwnPassword || u.Link != nil {
		t.Fatalf("user after the link was used: %+v", u)
	}
	for _, kind := range []string{"password_link_created", "password_link_revoked", "password_link_used", "password_set"} {
		r.wantKind(t, kind, "alice.adams")
	}

	// A reload applies [vault]: the policy and the lifetime of a link.
	r.reloadWith(t, func(s string) string { return s + "\n[vault.policy]\nmin_length = 40\n[vault.link]\nttl = \"5m\"\n" })
	ctl = r.controller()
	pw = r.d.state.vault.pw
	l, err := ctl.UserLink(ctx, "bob.brown", "admin")
	if err != nil || time.Until(l.Expires) > 5*time.Minute {
		t.Fatalf("link after the reload: %+v, %v", l, err)
	}
	b := r.ownAccount(t, "bob.brown")
	if err := pw.SetPasswordByLink(ctx, &b, l.Code, []byte(bobOwn)); !errors.As(err, &pe) || len(pe.Rules) != 1 || pe.Rules[0] != vault.RuleMinLength {
		t.Fatalf("policy after the reload: %v", err)
	}
	// The sweep removes a link whose time has passed.
	r.d.state.vault.sweep(time.Now().Add(time.Hour))
	if u, _ := ctl.User(ctx, "bob.brown"); u.Link != nil {
		t.Fatalf("link still shown: %+v", u.Link)
	}
}

// TestOwnPassword_UsersRefusals: /v1/users answers not_vault outside
// vault mode, store_locked while the store is locked, and makes no link
// for an account no auth = "local" profile serves.
func TestOwnPassword_UsersRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("proxy mode", func(t *testing.T) {
		k := newStoreKeys(t)
		r := startDaemon(t, k.fileTOML())
		ctl := r.controller()
		if _, err := ctl.Users(ctx); !errors.Is(err, api.ErrNotVault) {
			t.Fatalf("Users: %v", err)
		}
		if _, err := ctl.UserLink(ctx, "alice.adams", "admin"); !errors.Is(err, api.ErrNotVault) {
			t.Fatalf("UserLink: %v", err)
		}
	})
	t.Run("no local profile", func(t *testing.T) {
		vaultMode(t)
		k := newStoreKeys(t)
		r := startDaemonApp(t, k.fileTOML(), "cache.mode = \"replica\"\ncache.sync_interval = \"1h\"\n")
		ctl := r.controller()
		waitFor(t, func() bool { return copySynced(ctl, "app") })
		if u, err := ctl.User(ctx, "alice.adams"); err != nil || u.Account != "alice.adams" {
			t.Fatalf("User: %+v, %v", u, err)
		}
		if _, err := ctl.UserLink(ctx, "alice.adams", "admin"); !errors.Is(err, api.ErrBadRequest) {
			t.Fatalf("UserLink: %v", err)
		}
		// The profile checks passwords in the directory, as before.
		if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
			t.Fatalf("upstream profile in vault mode: %v", err)
		}
	})
	t.Run("store locked", func(t *testing.T) {
		vaultMode(t)
		k := newStoreKeys(t)
		srv := k.keyholder(t)
		srv.SetMode(khtest.Refuse)
		r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), localApp)
		ctl := r.controller()
		waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
		if _, err := ctl.Users(ctx); !errors.Is(err, api.ErrStoreLocked) {
			t.Fatalf("Users: %v", err)
		}
		if _, err := ctl.User(ctx, "alice.adams"); !errors.Is(err, api.ErrStoreLocked) {
			t.Fatalf("User: %v", err)
		}
		if _, err := ctl.UserLink(ctx, "alice.adams", "admin"); !errors.Is(err, api.ErrStoreLocked) {
			t.Fatalf("UserLink: %v", err)
		}
		if err := ctl.UserTOTPReset(ctx, "alice.adams", "admin"); !errors.Is(err, api.ErrStoreLocked) {
			t.Fatalf("UserTOTPReset: %v", err)
		}
		if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); ldapCode(err) != ldap.LDAPResultUnavailable {
			t.Fatalf("bind while locked: %v", err)
		}
	})
}

// TestNoSecretsInOutput_OwnPasswords (TESTING.md 41 for Stage 22): own
// passwords, the code of a link and a 2FA secret appear in no log line,
// event, API answer about users, configuration dump or store backup.
func TestNoSecretsInOutput_OwnPasswords(t *testing.T) {
	clk := privacyClock(t)
	r, ctl := startLocal(t, neighborCodes, "second_factor = \"totp\"\n")
	ctx := context.Background()
	pw := r.d.state.vault.pw
	l, err := ctl.UserLink(ctx, "alice.adams", "admin")
	if err != nil {
		t.Fatal(err)
	}
	a := r.ownAccount(t, "alice.adams")
	const refused, wrong = "S3CR3T-short", "S3CR3T-wrong-Passw0rd-41"
	_ = pw.SetPasswordByLink(ctx, &a, "0000-0000-0000", []byte(wrong))
	_ = pw.SetPasswordByLink(ctx, &a, l.Code, []byte(refused))
	if err := pw.SetPasswordByLink(ctx, &a, l.Code, []byte(aliceOwn)); err != nil {
		t.Fatal(err)
	}
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	step := totp.Step(clk.now())
	if err := pw.EnrollTOTP(a, secret, totp.Code(secret, step-1), "alice.adams", vault.OriginSelf); err != nil {
		t.Fatal(err)
	}
	good := aliceOwn + totp.Code(secret, step+1)
	_ = r.userBind(t, "alice.adams@test.aldap", good)
	_ = r.userBind(t, "alice.adams@test.aldap", wrong+"123456")
	_ = r.userBind(t, "alice.adams@test.aldap", wrong)
	_ = r.userBind(t, "nobody@test.aldap", wrong)
	_ = r.userBind(t, "bob.brown@test.aldap", wrong+"654321")
	second, err := ctl.UserLink(ctx, "bob.brown", "admin")
	if err != nil {
		t.Fatal(err)
	}
	r.d.state.vault.sweep(time.Now().Add(time.Hour))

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
	var backup bytes.Buffer
	if err := ctl.StoreBackup(ctx, &backup); err != nil {
		t.Fatal(err)
	}
	record, err := r.d.state.vault.st.Get(store.BucketPasswords, a.Key)
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Hash string `json:"hash"`
	}
	if err := json.Unmarshal(record, &rec); err != nil || rec.Hash == "" {
		t.Fatalf("password record: %v", err)
	}
	r.d.stop()
	out.WriteString(r.logs.String())

	canonical := func(code string) string { return strings.ReplaceAll(code, "-", "") }
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	markers := []string{aliceOwn, refused, wrong, good, l.Code, canonical(l.Code), second.Code, canonical(second.Code),
		string(secret), b32, strings.ToLower(b32), hex.EncodeToString(secret), rec.Hash, strings.SplitN(rec.Hash, "$", 6)[5]}
	for i, m := range markers {
		if bytes.Contains(out.Bytes(), []byte(m)) {
			t.Errorf("marker %d found in the output", i)
		}
		if bytes.Contains(backup.Bytes(), []byte(m)) {
			t.Errorf("marker %d found in the backup", i)
		}
	}
	if !strings.Contains(out.String(), `"event":"password_link_created"`) || !strings.Contains(out.String(), `"event":"bind_ok"`) {
		t.Error("the scenario did not run: no link and bind events in the output")
	}
}

// TestVaultSettings_AgreeWithVault: the bounds the configuration check
// accepts are the bounds internal/vault accepts, so a valid [vault] never
// fails at the start, and one step outside is refused by both.
func TestVaultSettings_AgreeWithVault(t *testing.T) {
	floors := func(v *config.Vault) {
		v.Hash = config.VaultHash{Memory: config.VaultMinMemory, Time: 2, Threads: 1, MaxParallel: 1}
		v.Policy.MinLength, v.Policy.MaxLength, v.Policy.History = 8, 8, 0
		v.Link = config.VaultLink{TTL: config.Duration(config.VaultMinLinkTTL), MaxAttempts: 1}
	}
	ceilings := func(v *config.Vault) {
		v.Hash = config.VaultHash{Memory: config.VaultMaxMemory, Time: 16, Threads: 16, MaxParallel: 64}
		v.Policy.MinLength, v.Policy.MaxLength, v.Policy.History = 128, 1024, 24
		v.Link = config.VaultLink{TTL: config.Duration(config.VaultMaxLinkTTL), MaxAttempts: 20}
	}
	tests := []struct {
		name string
		mod  func(*config.Vault)
		ok   bool
	}{
		{"defaults", func(*config.Vault) {}, true},
		{"floors", floors, true},
		{"ceilings", ceilings, true},
		{"memory below", func(v *config.Vault) { floors(v); v.Hash.Memory -= 1024 }, false},
		{"memory above", func(v *config.Vault) { ceilings(v); v.Hash.Memory += 1024 }, false},
		{"time below", func(v *config.Vault) { floors(v); v.Hash.Time-- }, false},
		{"time above", func(v *config.Vault) { ceilings(v); v.Hash.Time++ }, false},
		{"threads below", func(v *config.Vault) { floors(v); v.Hash.Threads-- }, false},
		{"threads above", func(v *config.Vault) { ceilings(v); v.Hash.Threads++ }, false},
		{"threads far above", func(v *config.Vault) { v.Hash.Threads = 257 }, false},
		{"max_parallel below", func(v *config.Vault) { floors(v); v.Hash.MaxParallel-- }, false},
		{"max_parallel above", func(v *config.Vault) { ceilings(v); v.Hash.MaxParallel++ }, false},
		{"min_length below", func(v *config.Vault) { floors(v); v.Policy.MinLength-- }, false},
		{"min_length above", func(v *config.Vault) { ceilings(v); v.Policy.MinLength++ }, false},
		{"max_length below min_length", func(v *config.Vault) { floors(v); v.Policy.MaxLength-- }, false},
		{"max_length above", func(v *config.Vault) { ceilings(v); v.Policy.MaxLength++ }, false},
		{"history below", func(v *config.Vault) { floors(v); v.Policy.History-- }, false},
		{"history above", func(v *config.Vault) { ceilings(v); v.Policy.History++ }, false},
		{"ttl below", func(v *config.Vault) { floors(v); v.Link.TTL -= config.Duration(time.Second) }, false},
		{"ttl above", func(v *config.Vault) { ceilings(v); v.Link.TTL += config.Duration(time.Second) }, false},
		{"max_attempts below", func(v *config.Vault) { floors(v); v.Link.MaxAttempts-- }, false},
		{"max_attempts above", func(v *config.Vault) { ceilings(v); v.Link.MaxAttempts++ }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := config.Default().Vault
			tc.mod(&v)
			if err := v.Validate(); (err == nil) != tc.ok {
				t.Fatalf("configuration check: %v, want ok=%v", err, tc.ok)
			}
			vc := vaultSettings(v)
			if err := vc.Validate(); (err == nil) != tc.ok {
				t.Fatalf("internal/vault: %v, want ok=%v", err, tc.ok)
			}
			if !tc.ok {
				return
			}
			p := v.Policy
			if !reflect.DeepEqual(vc.Policy, vault.Policy{MinLength: p.MinLength, MaxLength: p.MaxLength, RequireUpper: p.RequireUpper, RequireLower: p.RequireLower,
				RequireDigit: p.RequireDigit, RequireSymbol: p.RequireSymbol, ASCIIOnly: p.ASCIIOnly, DenyUsername: p.DenyUsername, History: p.History,
				DenyOrgWords: p.DenyOrgWords, DenyWords: p.DenyWords}) ||
				vc.LinkTTL != v.Link.TTL.D() || vc.LinkMaxAttempts != v.Link.MaxAttempts || vc.MaxParallel != v.Hash.MaxParallel ||
				int64(vc.Hash.Memory)*1024 != int64(v.Hash.Memory) || int(vc.Hash.Time) != v.Hash.Time || int(vc.Hash.Threads) != v.Hash.Threads {
				t.Fatalf("mapped settings %+v from %+v", vc, v)
			}
		})
	}
	if !reflect.DeepEqual(vaultSettings(config.Default().Vault).Policy, vault.DefaultPolicy()) {
		t.Fatal("the default policy of the configuration differs from internal/vault")
	}
	if config.VaultMaxBreached != vault.MaxBreachedFile {
		t.Fatal("the limit of the breached list differs between the configuration check and internal/vault")
	}
}
