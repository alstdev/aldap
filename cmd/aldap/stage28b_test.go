package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/migrate"
	"aldap/internal/ratelimit"
	"aldap/internal/testdir"
	"aldap/internal/vault"
)

const (
	// srcAlice is the entry of alice.adams on the server moved from.
	srcAlice = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"
	// aliceKept is the password of alice.adams there: it meets the rules.
	aliceKept = "Kept-From-0ld-Directory-28b"
	// bobKept is the password of bob.brown in the fixture: it breaks the
	// rules (no capital, no digit, the account name).
	bobKept = "bob.brown-pass"
	// bobNew is the own password bob.brown chooses on the user page.
	bobNew  = "Chosen-On-The-Page-28b"
	srcPWEn = "ALDAP_TEST_MIGRATION_PW"
)

// sourceFixture starts the server moved from: the fixture of AD, with
// alice.adams on a password that meets the rules.
func sourceFixture(t *testing.T) *testdir.Server {
	t.Helper()
	dc := testdir.StartFixture(t, testdir.WithoutEntryUUID())
	e := dc.Dir.Lookup(srcAlice)
	if e == nil {
		t.Fatal("no alice.adams in the fixture")
	}
	attrs := make([]testdir.Attribute, 0, len(e.Attrs))
	for _, a := range e.Attrs {
		if strings.EqualFold(a.Name, "userPassword") {
			a = testdir.Attribute{Name: a.Name, Values: []string{aliceKept}}
		}
		attrs = append(attrs, a)
	}
	if err := dc.Dir.Upsert(&testdir.Entry{DN: e.DN, Attrs: attrs}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(srcPWEn, "svc-aldap-pass")
	return dc
}

// migrationExtra is the [migration] of the server dc: every user and
// group goes into ou=people; passwords are kept until until.
func migrationExtra(t *testing.T, dc *testdir.Server, until time.Time) string {
	t.Helper()
	return fmt.Sprintf(`
[migration]
url = %q
kind = "ad"
tls_ca_file = %q
bind_dn = "CN=svc-aldap,CN=Users,DC=test,DC=aldap"
bind_password_env = %q
base_dn = "DC=test,DC=aldap"
keep_tree = false
target_ou = "ou=people,dc=example,dc=org"
capture_until = %q
`, dc.URL(), dc.CAFile(t), srcPWEn, until.UTC().Format(time.RFC3339))
}

// importFromSource checks the server of [migration] and imports it.
func importFromSource(t *testing.T, r *running) *migrate.Report {
	t.Helper()
	ctx := context.Background()
	im := r.d.state.vault.importer(r.d.migrationSource)
	if im == nil {
		t.Fatal("no importer")
	}
	check, err := im.Check(ctx, nil, migrate.Options{Format: migrate.FormatLDAP}, "test")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	res, err := im.Apply(ctx, nil, migrate.Options{Format: migrate.FormatLDAP}, "test", check.Confirm)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	return res.Report
}

// captureState is what the vault keeps for an account.
func captureState(t *testing.T, r *running, name string) (has, must bool) {
	t.Helper()
	key := ownKey(t, r, name)
	pw := r.d.state.vault.pw
	has, err := pw.HasOwn(key)
	if err != nil {
		t.Fatal(err)
	}
	must, err = pw.MustChange(key)
	if err != nil {
		t.Fatal(err)
	}
	return has, must
}

// TestStage28b_CaptureOverLDAP covers TESTING 120–125 for the binds of
// applications: the import from the server keeps its identifiers and
// the state "disabled"; until capture_until a right password of the
// server is kept as an argon2id hash and the next bind does not ask the
// server; a wrong one keeps nothing; one that breaks the rules is kept
// marked for a change and the bind works; the access state, lockdown
// and the account lock apply before any request to the server; nothing
// is ever written there.
func TestStage28b_CaptureOverLDAP(t *testing.T) {
	dc := sourceFixture(t)
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "objectClass"}, migrationExtra(t, dc, time.Now().Add(time.Hour))+`
[ratelimit.account]
max_failures = 3
window = "5m"
lock_duration = "1m"
[ratelimit.delay]
base = "1ms"
max = "4ms"
`)
	if r.d.migration == nil {
		t.Fatal("no server of [migration] in standalone")
	}
	rep := importFromSource(t, r)
	if rep.Users.Create < 5 {
		t.Fatalf("import: %+v", rep.Users)
	}
	dir := r.d.state.vault.dir
	for name, disabled := range map[string]bool{"alice.adams": false, "carol.clark": true} {
		list, _, err := dir.Users(directory.Query{Name: name})
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %v %v", name, list, err)
		}
		u, err := dir.User(list[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if u.Disabled != disabled || dir.SourceOf(u.ID) == "" {
			t.Errorf("%s: disabled %v, source %q", name, u.Disabled, dir.SourceOf(u.ID))
		}
	}
	// A second import finds the same entries by their identifiers on the
	// server.
	if again := importFromSource(t, r); again.Users.Create != 0 {
		t.Fatalf("a repeated import creates %d users", again.Users.Create)
	}

	calls := func() (binds, searches int64) {
		c := dc.Calls()
		return c.UserBinds(), c.Searches
	}
	// A wrong password: the server refuses it and nothing is kept.
	b0, _ := calls()
	if err := r.userBind(t, "alice.adams", aliceKept+"x"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("a wrong password: %v", err)
	}
	if b1, _ := calls(); b1 != b0+1 {
		t.Fatalf("%d binds on the server for a wrong password, want 1", b1-b0)
	}
	if has, _ := captureState(t, r, "alice.adams"); has {
		t.Fatal("a wrong password was kept")
	}
	// The right one is kept; the next bind does not ask the server, which
	// may be gone by then.
	if err := r.userBind(t, "alice.adams", aliceKept); err != nil {
		t.Fatalf("the password of the server: %v", err)
	}
	if has, must := captureState(t, r, "alice.adams"); !has || must {
		t.Fatalf("alice.adams: kept %v, must change %v", has, must)
	}
	// A password that breaks the rules is kept marked for a change; the
	// bind of the application works.
	if err := r.userBind(t, "bob.brown", bobKept); err != nil {
		t.Fatalf("a weak password of the server: %v", err)
	}
	if has, must := captureState(t, r, "bob.brown"); !has || !must {
		t.Fatalf("bob.brown: kept %v, must change %v", has, must)
	}
	b2, s2 := calls()
	for range 2 {
		if err := r.userBind(t, "alice.adams", aliceKept); err != nil {
			t.Fatalf("the kept password: %v", err)
		}
		if err := r.userBind(t, "bob.brown", bobKept); err != nil {
			t.Fatalf("the kept weak password: %v", err)
		}
	}
	if b3, s3 := calls(); b3 != b2 || s3 != s2 {
		t.Fatalf("binds with kept passwords asked the server: %d binds, %d searches", b3-b2, s3-s2)
	}

	// A disabled account, lockdown and a locked account are refused
	// before the server is asked.
	if err := r.userBind(t, "carol.clark", "carol.clark-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("a disabled account: %v", err)
	}
	r.d.state.limiter.SetLockdown(true, ratelimit.SourceAPI)
	if err := r.userBind(t, "dan.davis", "dan.davis-pass"); err == nil {
		t.Fatal("a bind during lockdown")
	}
	r.d.state.limiter.SetLockdown(false, ratelimit.SourceAPI)
	if b, s := calls(); b != b2 || s != s2 {
		t.Fatalf("a disabled account or lockdown asked the server: %d binds, %d searches", b-b2, s-s2)
	}
	for i := range 3 {
		if err := r.userBind(t, "eve.evans", fmt.Sprintf("wrong-%d", i)); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("wrong password %d: %v", i, err)
		}
	}
	b4, s4 := calls()
	if err := r.userBind(t, "eve.evans", "eve.evans-pass"); err == nil {
		t.Fatal("a locked account signed in")
	}
	if b5, s5 := calls(); b5 != b4 || s5 != s4 {
		t.Fatalf("a locked account asked the server: %d binds, %d searches", b5-b4, s5-s4)
	}
	for _, name := range []string{"carol.clark", "dan.davis", "eve.evans"} {
		if has, _ := captureState(t, r, name); has {
			t.Errorf("%s: a password was kept", name)
		}
	}

	// A server that is gone: an account without a password does not sign
	// in, one with a kept password does.
	dc.Kill()
	if err := r.userBind(t, "frank.foster", "frank.foster-pass"); err == nil {
		t.Fatal("a bind while the server is gone")
	}
	if err := r.userBind(t, "alice.adams", aliceKept); err != nil {
		t.Fatalf("a kept password while the server is gone: %v", err)
	}
	if has, _ := captureState(t, r, "frank.foster"); has {
		t.Fatal("frank.foster: a password was kept")
	}

	if c := dc.Calls(); c.Others != 0 {
		t.Fatalf("%d requests other than bind and search reached the server", c.Others)
	}
	logs := r.logs.String()
	captured := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, `"event":"`+events.PasswordCaptured+`"`) {
			captured++
			if !strings.Contains(line, `"via":"ldap"`) || !strings.Contains(line, `"profile":"app"`) {
				t.Errorf("password_captured: %s", line)
			}
		}
	}
	if captured != 2 {
		t.Errorf("%d password_captured events, want 2", captured)
	}
	for _, secret := range []string{aliceKept, bobKept, "svc-aldap-pass", "dan.davis-pass", "eve.evans-pass", "frank.foster-pass"} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds a password: %q", secret)
		}
	}
	if dump := storeDump(t, r.d.state.vault.st); strings.Contains(dump, aliceKept) || strings.Contains(dump, bobKept) {
		t.Fatal("the store holds a password as it was typed")
	}
	checkAllEvents(t, logs)
}

// TestStage28b_CaptureEnds covers TESTING 124: after capture_until an
// account without an own password does not sign in, and the server is
// not asked.
func TestStage28b_CaptureEnds(t *testing.T) {
	dc := sourceFixture(t)
	r := startOwnAppWith(t, []string{"uid", "cn"}, migrationExtra(t, dc, time.Now().Add(-time.Minute)))
	importFromSource(t, r)
	before := dc.Calls()
	if err := r.userBind(t, "alice.adams", aliceKept); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("after capture_until: %v", err)
	}
	if after := dc.Calls(); after.UserBinds() != before.UserBinds() || after.Searches != before.Searches {
		t.Fatal("after capture_until the server was asked")
	}
	if has, _ := captureState(t, r, "alice.adams"); has {
		t.Fatal("a password was kept after capture_until")
	}
}

// TestStage28b_CaptureOnUserPage covers TESTING 122 and 123 on the user
// page: the password of the server signs in and is kept; one that breaks
// the rules opens only the step that sets a new one, with the reason,
// and the applications keep working until it is set.
func TestStage28b_CaptureOnUserPage(t *testing.T) {
	dc := sourceFixture(t)
	tokenFile := filepath.Join(t.TempDir(), "page-token")
	if err := os.WriteFile(tokenFile, []byte(tPageToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := startOwnPanelWith(t, migrationExtra(t, dc, time.Now().Add(time.Hour))+fmt.Sprintf(`
[[web.client]]
name = "page"
role = "portal"
token_file = %q
`, tokenFile))
	importFromSource(t, p.r)
	u := openUserPage(t, p.r, p.core, tPageToken)

	wrong := u.submit(u.get("/sign-in"), url.Values{"username": {"alice.adams"}, "password": {aliceKept + "x"}})
	if wrong.status != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d %q", wrong.status, wrong.location)
	}
	if has, _ := captureState(t, p.r, "alice.adams"); has {
		t.Fatal("a wrong password was kept")
	}
	if in := u.submit(u.get("/sign-in"), url.Values{"username": {"alice.adams"}, "password": {aliceKept}}); in.status != http.StatusSeeOther || in.location != "/" {
		t.Fatalf("the password of the server: %d %q\n%s", in.status, in.location, in.body)
	}
	if has, must := captureState(t, p.r, "alice.adams"); !has || must {
		t.Fatalf("alice.adams: kept %v, must change %v", has, must)
	}

	bob := openUserPage(t, p.r, p.core, tPageToken)
	in := bob.submit(bob.get("/sign-in"), url.Values{"username": {"bob.brown"}, "password": {bobKept}})
	if in.status != http.StatusSeeOther || in.location != "/new-password" {
		t.Fatalf("a weak password of the server: %d %q\n%s", in.status, in.location, in.body)
	}
	if has, must := captureState(t, p.r, "bob.brown"); !has || !must {
		t.Fatalf("bob.brown: kept %v, must change %v", has, must)
	}
	page := bob.get("/new-password")
	if page.status != http.StatusOK || !strings.Contains(page.body, "Your password does not meet the password rules.") {
		t.Fatalf("the page of the new password: %d\n%s", page.status, page.body)
	}
	if home := bob.get("/"); home.status == http.StatusOK {
		t.Fatal("the account page opened before the new password")
	}
	// A second sign-in with the kept password asks the server no more and
	// still opens only the new password.
	before := dc.Calls()
	again := openUserPage(t, p.r, p.core, tPageToken)
	if in := again.submit(again.get("/sign-in"), url.Values{"username": {"bob.brown"}, "password": {bobKept}}); in.location != "/new-password" {
		t.Fatalf("the kept weak password: %d %q", in.status, in.location)
	}
	if after := dc.Calls(); after.UserBinds() != before.UserBinds() {
		t.Fatal("a kept password asked the server")
	}
	saved := bob.submit(page, url.Values{"new-password": {bobNew}, "repeat-password": {bobNew}})
	if saved.status != http.StatusSeeOther || saved.location != "/sign-in?notice=saved" {
		t.Fatalf("the new password: %d %q\n%s", saved.status, saved.location, saved.body)
	}
	if has, must := captureState(t, p.r, "bob.brown"); !has || must {
		t.Fatalf("bob.brown after the change: kept %v, must change %v", has, must)
	}
	ctx := context.Background()
	if out, err := p.r.d.state.vault.pw.Check(ctx, ownKey(t, p.r, "bob.brown"), []byte(bobNew)); err != nil || out != vault.OK {
		t.Fatalf("the new password: %v %v", out, err)
	}
	// The step is closed once the password meets the rules.
	if in := bob.submit(bob.get("/sign-in"), url.Values{"username": {"bob.brown"}, "password": {bobNew}}); in.status != http.StatusSeeOther || in.location != "/" {
		t.Fatalf("the new password signs in: %d %q", in.status, in.location)
	}
	logs := p.r.logs.String()
	if !strings.Contains(logs, `"event":"`+events.PasswordCaptured+`"`) || !strings.Contains(logs, `"via":"web"`) {
		t.Error("no password_captured of the user page")
	}
	for _, secret := range []string{aliceKept, bobKept, bobNew, "svc-aldap-pass"} {
		if strings.Contains(logs, secret) || strings.Contains(p.logs.String(), secret) {
			t.Errorf("a log holds a password: %q", secret)
		}
	}
	if validateEvents(t, logs) == 0 {
		t.Error("no events")
	}
}
