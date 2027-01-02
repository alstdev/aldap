//go:build integration

package main

// The update from 0.19.3 (SPEC §50.6, docs/update-from-0.19.md). The store in
// testdata/update-0.19.3 was created and filled by the program 0.19.3 itself,
// through its command line, its admin panel and its user page, over the
// domain of directory.ldif; no code of a test wrote into it. The people, their
// passwords and both halves of the key are made up for this test.
//
// What was done there: Insigno passwords of alice.adams, carol.clark,
// dave.davis, eve.evans, frank.fox and mia.moore; the authenticator app of
// alice.adams on the user page and of eve.evans in the admin panel; a block of
// dave.davis; in the admin panel the end of the transition period of app and
// wiki, 12 characters for a password, 8 previous passwords, 5 words of the
// generator, links of 48 hours, the name of the organization, the contacts and
// the terms of use.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/testdir"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// The passwords and the keys of the authenticator apps the people had.
const (
	alice0193, dave0193, eve0193 = "Winter-Lake-81-Stone", "Winter-Lake-80-Stone", "Winter-Lake-79-Stone"

	aliceApp0193 = "PXKK43C7OGLRDTJCSXAKG2DYHS4D6QPU"
	eveApp0193   = "EESPGBTS4XDZ7HSW26G4GHJKYGWZFZFR"

	// end0193 is the end of both transition periods set in the admin panel.
	end0193 = "2099-12-31T23:59:59Z"
)

// run0193 is the present core on the store of 0.19.3.
type run0193 struct {
	*panelRun
	wiki, mail string // addresses of the two other applications
}

// file0193 is what the configuration file of that deployment had, in the parts
// the steps of the instruction change.
type file0193 struct {
	wikiEnd  string // transition_until of wiki
	mailBind string // [profile.mail.user_bind]
	panel    string // the tables of what the admin panel had too
	noPlaces bool   // without data_location
}

// followed0193 is the file after the steps, before0193 the one before them with
// the places of data only, without which nobody signs in at all.
var (
	followed0193 = file0193{wikiEnd: end0193, mailBind: "require_membership = true",
		panel: "[vault.policy]\nmin_length = 12\n[vault.link]\nttl = \"48h\"\n"}
	before0193 = file0193{wikiEnd: "2026-12-15T00:00:00Z",
		panel: "[vault.policy]\nmin_length = 10\n[vault.link]\nttl = \"24h\"\n"}
)

// start0193 updates: it starts this version on a copy of the store.
func start0193(t *testing.T, f file0193) *run0193 {
	t.Helper()
	dir := repoPath(t, "testdata", "update-0.19.3")
	k := &storeKeys{dir: filepath.Join(t.TempDir(), "store")}
	if err := os.Mkdir(k.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secrets := t.TempDir()
	k.half1, k.half2 = filepath.Join(secrets, "half1"), filepath.Join(secrets, "half2")
	for from, to := range map[string]string{"vault.db": filepath.Join(k.dir, "vault.db"), "replica.db": filepath.Join(k.dir, "replica.db"), "half1": k.half1, "half2": k.half2} {
		b, err := os.ReadFile(filepath.Join(dir, from))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clk := &webClock{t: time.Now().UTC().Truncate(time.Second)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	t.Setenv("ALDAP_SERVER_MODE", "vault")
	t.Setenv("ALDAP_VAULT_POLICY_BREACHED_CHECK", "off")
	wiki, mail := freePort(t), freePort(t)
	text, tokenFile, sec := webTOML(t, freePort(t))
	other := func(name, auth, extra string, port int) string {
		return fmt.Sprintf(`[profile.%[1]s]
data_location = "own"
listen = ["127.0.0.1:%[2]d"]
transport = "ldaps"
upstream = "ad"
virtual_base = "ou=%[1]s,dc=aldap"
rdn_attr = "sAMAccountName"
auth = %[3]q
%[4]s
[profile.%[1]s.attrs]
allow = ["userPrincipalName", "sAMAccountName", "displayName", "mail", "objectClass"]
`, name, port, auth, extra)
	}
	office, all := `bases = ["OU=Office,DC=test,DC=aldap"]`, `bases = ["OU=Office,DC=test,DC=aldap", "OU=Branch,DC=test,DC=aldap"]`
	extra := text + "admin_group = \"CN=Directors,CN=Users,DC=test,DC=aldap\"\noperator_group = \"CN=Helpdesk,CN=Users,DC=test,DC=aldap\"\n" +
		pageClient(t) + f.panel +
		other("wiki", "local", all+"\n"+replicaApp+"transition_until = \""+f.wikiEnd+"\"\n[profile.wiki.user_bind]\nallow = true", wiki) +
		other("mail", "upstream", office+"\n[profile.mail.user_bind]\nallow = true\n"+f.mailBind, mail) + k.fileTOML()
	if f.noPlaces {
		extra = strings.ReplaceAll(extra, "data_location = \"own\"\n", "")
	}
	r := startDaemonApp(t, extra, "auth = \"local\"\n"+replicaApp, testdir.WithLDIF(filepath.Join(dir, "directory.ldif")), testdir.WithADBindCodes(true))
	alice, err := totp.DecodeSecret(aliceApp0193)
	if err != nil {
		t.Fatal(err)
	}
	eve, err := totp.DecodeSecret(eveApp0193)
	if err != nil {
		t.Fatal(err)
	}
	p := &panelRun{r: r, secrets: map[string][]byte{"alice.adams": alice, "eve.evans": eve}}
	p.webRun = &webRun{b: &webBench{dc: r.dc, path: r.path, caDir: r.caDir, tokenFile: tokenFile, secret: sec, clk: clk, logs: r.logs}}
	p.serveWeb(t)
	waitFor(t, func() bool {
		admins, err := p.ctl.Admins()
		return copySynced(p.ctl, "app") && copySynced(p.ctl, "wiki") && err == nil && len(admins) > 0
	})
	return &run0193{panelRun: p, wiki: fmt.Sprintf("127.0.0.1:%d", wiki), mail: fmt.Sprintf("127.0.0.1:%d", mail)}
}

// bind signs a person in to an application.
func (r *run0193) bind(t *testing.T, app, name, pw string) error {
	t.Helper()
	addr := map[string]string{"app": r.r.ldapsAddr, "wiki": r.wiki, "mail": r.mail}[app]
	c, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithTLSConfig(r.r.tlsConfig(t)))
	if err != nil {
		t.Fatalf("dial %s: %v", app, err)
	}
	defer func() { _ = c.Close() }()
	c.SetTimeout(10 * time.Second)
	if !strings.ContainsAny(name, `@\`) {
		name = "cn=" + name + ",ou=users,ou=" + app + ",dc=aldap"
	}
	return c.Bind(name, pw)
}

// signs checks who signs in: want is "ok" or "refused".
func (r *run0193) signs(t *testing.T, app, name, pw, want string) {
	t.Helper()
	err := r.bind(t, app, name, pw)
	if got := map[bool]string{true: "ok", false: "refused"}[err == nil]; got != want || err != nil && ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("%s to %s: %v, want %s", name, app, err, want)
	}
}

// page signs in to the user page and reports whether a 2FA code comes next.
func (r *run0193) page(t *testing.T, name, pw string) (asked bool, sess webapi.PortalLogin) {
	t.Helper()
	status, raw := r.call(t, http.MethodPost, "/v1/web/portal/login", webCall{token: tPageToken, body: webapi.PortalLoginRequest{Username: name, Password: pw}})
	if status != http.StatusOK {
		t.Fatalf("user page, %s: %d %s", name, status, raw)
	}
	if err := json.Unmarshal(raw, &sess); err != nil {
		t.Fatalf("user page, %s: %q: %v", name, raw, err)
	}
	return sess.Step == webapi.StepTOTP, sess
}

// TestUpdate0193_Followed: after the steps of the instruction everybody who
// signed in to 0.19.3 signs in, and nobody else does (SPEC §50.6).
func TestUpdate0193_Followed(t *testing.T) {
	r := start0193(t, followed0193)
	for _, app := range []string{"app", "wiki"} {
		r.signs(t, app, "alice.adams", alice0193, "ok")
		r.signs(t, app, "bob.brown", "bob.brown-pass", "ok") // no Insigno password, the transition period
		r.signs(t, app, "mia.moore", eve0193, "ok")
		r.signs(t, app, "alice.adams", "alice.adams-pass", "refused") // the directory password of whoever has an Insigno one
		r.signs(t, app, "dave.davis", dave0193, "refused")            // blocked in 0.19.3
		r.signs(t, app, "heidi.hill", "heidi.hill-pass", "refused")   // disabled in the directory
	}
	r.signs(t, "mail", "bob.brown@test.aldap", "bob.brown-pass", "ok")
	r.signs(t, "mail", "dave.davis@test.aldap", "dave.davis-pass", "refused")

	blocks, err := r.ctl.Blocks()
	if err != nil || len(blocks) != 1 || blocks[0].Account != "dave.davis" || blocks[0].Reason != "left for a while" {
		t.Errorf("blocks: %+v, %v", blocks, err)
	}

	// Nobody waits for a decision about a name. The application app of this
	// test serves fewer subtrees than that of the deployment, and the five
	// people it lacks are told; wiki has those of before.
	if told := r.r.recordAlerts(); len(told) != 1 || told[0].Reason != api.RecordsCopyLoss || told[0].Object != "app" || told[0].Accounts != 5 {
		t.Errorf("alerts about records: %+v", told)
	}

	// The user page: a code where the person has an app, the one of the admin
	// panel included.
	if asked, _ := r.page(t, "carol.clark", alice0193); asked {
		t.Error("user page, carol.clark without an app: asked for a code")
	}
	for name, pw := range map[string]string{"alice.adams": alice0193, "eve.evans": eve0193} {
		asked, sess := r.page(t, name, pw)
		if !asked {
			t.Errorf("user page, %s: no code asked", name)
			continue
		}
		if status, raw := r.call(t, http.MethodPost, "/v1/web/portal/login/code", webCall{token: tPageToken, session: sess.Session, csrf: sess.CSRF,
			body: webapi.CodeRequest{Code: r.code(name)}}); status != http.StatusOK {
			t.Errorf("user page, code of %s: %d %s", name, status, raw)
		}
	}

	// The admin panel: the emergency administrator at once, the others after
	// a link, with the app they had.
	r.rescue(t)
	status, _ := r.signIn(t, "eve.evans", eve0193)
	r.refused(t, "admin panel with the Insigno password", "eve.evans", status, "no_console_password")
	app := string(r.secrets["eve.evans"])
	r.connect2FA(t, "eve.evans")
	if string(r.secrets["eve.evans"]) != app {
		t.Error("the link asked eve.evans to connect another app")
	}
	if status, l := r.signIn(t, "eve.evans", consolePass("eve.evans")); status != http.StatusOK || l.Role != "admin" {
		t.Errorf("admin panel after the link: %d %+v", status, l.SessionInfo)
	}
}

// TestUpdate0193_StoreGoesOn: the store of 0.19.3 takes new passwords, and the
// previous ones of its people still count.
func TestUpdate0193_StoreGoesOn(t *testing.T) {
	r := start0193(t, followed0193)
	_, sess := r.page(t, "carol.clark", alice0193)
	change := func(from, to string) (int, string) {
		status, raw := r.call(t, http.MethodPost, "/v1/web/portal/password/change", webCall{token: tPageToken, session: sess.Session, csrf: sess.CSRF,
			body: webapi.ChangePasswordRequest{Current: from, Password: to}})
		return status, string(raw)
	}
	const next = "Summer-Hill-42-Brook"
	if status, raw := change(alice0193, alice0193); status == http.StatusNoContent || !strings.Contains(raw, "history") {
		t.Errorf("the password in use again: %d %s", status, raw)
	}
	if status, raw := change(alice0193, next); status != http.StatusNoContent {
		t.Fatalf("a new password: %d %s", status, raw)
	}
	r.signs(t, "app", "carol.clark", next, "ok")
	r.signs(t, "app", "carol.clark", alice0193, "refused")
	_, sess = r.page(t, "carol.clark", next) // the change ended the session
	if status, raw := change(next, alice0193); status == http.StatusNoContent || !strings.Contains(raw, "history") {
		t.Errorf("the password of 0.19.3 again: %d %s", status, raw)
	}
}

// TestUpdate0193_NoPlaces: without data_location nobody signs in to an
// application, and the check names every recipient before the update. The
// helper that starts the core gives app and plain their places.
func TestUpdate0193_NoPlaces(t *testing.T) {
	f := followed0193
	f.noPlaces = true
	r := start0193(t, f)
	if err := r.bind(t, "wiki", "alice.adams", alice0193); err == nil {
		t.Error("wiki without a place: alice.adams signed in")
	}
	if err := r.bind(t, "mail", "bob.brown@test.aldap", "bob.brown-pass"); err == nil {
		t.Error("mail without a place: bob.brown signed in")
	}
	r.signs(t, "app", "alice.adams", alice0193, "ok")
	cfg, err := config.LoadFile(r.r.path, true)
	if err != nil {
		t.Fatal(err)
	}
	var res checkResult
	checkPlaces(cfg, false, &res)
	named := make([]string, 0, len(res.Errors))
	for _, e := range res.Errors {
		named = append(named, e.Path)
	}
	slices.Sort(named)
	if want := []string{"events.stdout.data_location", "profile.mail.data_location", "profile.wiki.data_location"}; !slices.Equal(named, want) {
		t.Errorf("the check names %v, want %v", named, want)
	}
}

// TestUpdate0193_Values: what the admin panel of 0.19.3 saved applies where the
// file says nothing, and the file decides where it does (SPEC §32.11, §50.6).
func TestUpdate0193_Values(t *testing.T) {
	r := start0193(t, followed0193)
	list, err := r.ctl.ConsoleValues()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range list {
		got[v.Key] = fmt.Sprintf("%s %t", v.Value, v.Applies)
	}
	want := map[string]string{
		"profile.app.transition_until": `"` + end0193 + `" true`, "profile.wiki.transition_until": `"` + end0193 + `" false`,
		"vault.generator.words": "5 true", "vault.policy.history": "8 true", "vault.policy.min_length": "12 false", "vault.link.ttl": `"48h0m0s" false`,
		"web.portal.org_name": `"Example Org (panel)" false`, "web.portal.support_contacts": `"Support: desk@example.org" false`,
		"web.portal.terms_url": `"https://example.org/terms" true`,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("values: %v", got)
	}

	// The check names only the keys whose two values differ.
	cfg, err := config.LoadFile(r.r.path, true)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", cfg.Server.IPCSocket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(list)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	var res checkResult
	checkTwice(cfg, false, &res)
	if len(res.Warnings) != 1 || !strings.HasSuffix(res.Warnings[0].Msg, ": web.portal.org_name, web.portal.support_contacts") {
		t.Errorf("check: %+v", res.Warnings)
	}
}

// TestUpdate0193_StepsLeftOut: what each step left out does, as the table of
// the instruction says; everything else stays as it was.
func TestUpdate0193_StepsLeftOut(t *testing.T) {
	r := start0193(t, before0193)
	r.signs(t, "app", "bob.brown", "bob.brown-pass", "ok") // the date is only in the admin panel
	r.signs(t, "wiki", "bob.brown", "bob.brown-pass", "refused")
	r.signs(t, "wiki", "alice.adams", alice0193, "ok")
	r.signs(t, "mail", "bob.brown@test.aldap", "bob.brown-pass", "ok")
	for _, name := range []string{"kim.king@test.aldap", `TEST\kim.king`} { // outside the bases of mail
		r.signs(t, "mail", name, "kim.king-pass", "refused")
	}
	if p, err := r.ctl.daemon().state.vault.pw.Policy(); err != nil || p.MinLength != 10 {
		t.Errorf("shortest password: %d, %v, want the one of the file", p.MinLength, err)
	}

	cfg, err := config.LoadFile(r.r.path, true)
	if err != nil {
		t.Fatal(err)
	}
	var res checkResult
	checkMembership(cfg, &res)
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Msg, "not written for mail, plain:") {
		t.Errorf("check of require_membership: %+v", res.Warnings)
	}
}

// TestUpdate0193_MembershipOff: with false written the people outside the
// application sign in as before.
func TestUpdate0193_MembershipOff(t *testing.T) {
	f := followed0193
	f.mailBind = "require_membership = false"
	r := start0193(t, f)
	for _, name := range []string{"kim.king@test.aldap", `TEST\kim.king`, "bob.brown@test.aldap"} {
		pw := "kim.king-pass"
		if strings.HasPrefix(name, "bob") {
			pw = "bob.brown-pass"
		}
		r.signs(t, "mail", name, pw, "ok")
	}
	r.signs(t, "mail", "dave.davis@test.aldap", "dave.davis-pass", "refused") // a block holds in every application
}
