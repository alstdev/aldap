package main

// Tests of stage 23b: the administrators from the directory and the calls
// of the panel, over the web listener of a running daemon.

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// consoleEdit continues [web.admin]: the console may change every group
// of settings (SPEC §32.11).
const consoleEdit = `console_edit = ["portal", "policy", "generator", "link", "privacy"]
`

// roleGroups continues [web.admin] with the three role groups of the
// fixture: Directors (alice.adams, frank.foster), Managers (bob.brown,
// dan.davis, hank.hill, olga.owens) and Staff (grace.green, the disabled
// carol.clark and others).
const roleGroups = `admin_group = "CN=Directors,CN=Users,DC=test,DC=aldap"
operator_group = "CN=Managers,CN=Users,DC=test,DC=aldap"
viewer_group = "CN=Staff,CN=Users,DC=test,DC=aldap"
`

// panelRun is a daemon with a store, [web], role groups and an emergency
// administrator. Unlike webRun it gives the test the daemon itself.
type panelRun struct {
	*webRun
	r   *running
	ctl *controller
	// secrets holds the 2FA secrets of the panel by account name.
	secrets map[string][]byte
	stopWeb func()
}

// startPanel starts the daemon in mode "proxy" or "vault". One clock
// drives the web API and the store, so every 2FA code is of a new step.
func startPanel(t *testing.T, mode, extra string) *panelRun {
	t.Helper()
	return startPanelApp(t, mode, extra, "")
}

// startPanelApp is startPanel with further keys of [profile.app].
func startPanelApp(t *testing.T, mode, extra, appExtra string) *panelRun {
	t.Helper()
	return startPanelGroups(t, mode, roleGroups, extra, appExtra)
}

// startPanelGroups is startPanelApp with the given role groups.
func startPanelGroups(t *testing.T, mode, groups, extra, appExtra string) *panelRun {
	t.Helper()
	app := replicaApp
	if mode == "vault" {
		app = localApp
	}
	return startPanelProfile(t, mode, groups, extra, app+appExtra)
}

// replicaApp is [profile.app] of a profile that checks the passwords of
// the directory from a directory copy.
const replicaApp = "cache.mode = \"replica\"\ncache.sync_interval = \"1h\"\n"

// startPanelProfile is startPanelGroups with the whole of [profile.app]. The
// tests of a second factor type several codes within one step: without a
// [totp] of their own they accept the neighboring ones.
func startPanelProfile(t *testing.T, mode, groups, extra, app string) *panelRun {
	t.Helper()
	if strings.Contains(app, "second_factor") && !strings.Contains(extra, "[totp]") {
		extra += neighborCodes
	}
	clk := &webClock{t: time.Now().UTC().Truncate(time.Second)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	text, tokenFile, sec := webTOML(t, freePort(t))
	k := newStoreKeys(t)
	if mode == "vault" {
		vaultMode(t)
	}
	r := startDaemonApp(t, text+groups+extra+k.fileTOML(), app)
	p := &panelRun{r: r, secrets: map[string][]byte{}}
	p.webRun = &webRun{b: &webBench{dc: r.dc, path: r.path, caDir: r.caDir, tokenFile: tokenFile, secret: sec, clk: clk, logs: r.logs}}
	p.serveWeb(t)
	// StoreStatus counts the stored selection, while the list may still
	// hold the one read before the first sync: wait for both.
	waitFor(t, func() bool {
		if !copySynced(p.ctl, "app") || p.ctl.StoreStatus().Admins == 0 {
			return false
		}
		admins, err := p.ctl.Admins()
		return err == nil && len(admins) > 0
	})
	return p
}

// serveWeb opens the web listener of the running daemon.
func (p *panelRun) serveWeb(t *testing.T) {
	t.Helper()
	p.r.d.opts.WebNow = p.b.clk.now
	p.ctl = p.r.controller()
	rt, err := startWeb(context.Background(), p.r.d, p.ctl)
	if err != nil {
		t.Fatalf("web: %v\n%s", err, p.r.logs.String())
	}
	var once sync.Once
	p.stopWeb = func() { once.Do(rt.stop) }
	t.Cleanup(p.stopWeb)
	p.b.web = "https://" + rt.addr
	p.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: p.r.tlsConfig(t)}}
	t.Cleanup(p.client.CloseIdleConnections)
}

// do calls the panel with a session and decodes a 2xx answer into out.
func (p *panelRun) do(t *testing.T, method, path string, sess webapi.Login, body, out any) (int, string) {
	t.Helper()
	status, raw := p.call(t, method, "/v1/web/admin/"+path, webCall{session: sess.Session, csrf: sess.CSRF, body: body})
	if out != nil && status/100 == 2 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: answer %q: %v", method, path, raw, err)
		}
	}
	return status, string(raw)
}

// want fails unless the call answered status (and, for a refusal, code).
func want(t *testing.T, what string, status int, raw string, wantStatus int, code string) {
	t.Helper()
	if status != wantStatus || (code != "" && !strings.Contains(raw, `"code":"`+code+`"`)) {
		t.Fatalf("%s: %d %s, want %d %s", what, status, raw, wantStatus, code)
	}
}

// rescue signs the emergency administrator in.
func (p *panelRun) rescue(t *testing.T) webapi.Login {
	t.Helper()
	status, l := p.login(t, tRescuePass, "")
	if status != http.StatusOK {
		t.Fatalf("emergency sign-in: %d", status)
	}
	return l
}

// code returns a 2FA code of the panel of a new step.
func (p *panelRun) code(name string) string {
	p.b.clk.add(totp.Period)
	sec := p.secrets[name]
	if sec == nil {
		return "000000"
	}
	return totp.Code(sec, totp.Step(p.b.clk.now()))
}

// consolePass is the console password connect2FA sets for an account in
// vault and standalone (SPEC §32.2). It meets the password policy: an
// upper-case letter and no name of the account.
func consolePass(name string) string {
	return fmt.Sprintf("Console-Key-2026-%08x", crc32.ChecksumIEEE([]byte(directorySAM(name))))
}

// connect2FA signs an administrator from the directory in with a console
// link: in vault and standalone the console password first, then, when
// the app is not connected yet, the secret the link opens and a code of
// it (SPEC §32.1, §32.2).
func (p *panelRun) connect2FA(t *testing.T, name string) {
	t.Helper()
	l, err := p.ctl.AdminLink(context.Background(), name, "test")
	if err != nil {
		t.Fatalf("link for %s: %v", name, err)
	}
	step := func(path string, body webapi.LinkRequest, wantStatus int, out any) {
		t.Helper()
		status, raw := p.call(t, http.MethodPost, "/v1/web/admin/link/"+path, webCall{body: body})
		if status != wantStatus {
			t.Fatalf("link/%s of %s: %d %s", path, name, status, raw)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("link/%s of %s: %q: %v", path, name, raw, err)
			}
		}
	}
	req := webapi.LinkRequest{Username: name, Link: l.Code}
	var steps webapi.LinkSteps
	step("check", req, http.StatusOK, &steps)
	if steps.Password {
		pw := req
		pw.Password = consolePass(name)
		if steps.Code {
			pw.Code = p.code(directorySAM(name))
		}
		var done webapi.LinkPasswordAnswer
		step("password", pw, http.StatusOK, &done)
		if done.Done {
			return
		}
	}
	var e webapi.Enrolment
	step("app/start", req, http.StatusOK, &e)
	if p.secrets[directorySAM(name)], err = totp.DecodeSecret(e.Secret); err != nil {
		t.Fatal(err)
	}
	confirm := req
	confirm.Code = p.code(directorySAM(name))
	step("app/confirm", confirm, http.StatusNoContent, nil)
}

// signIn signs an account of the directory in with a fresh code.
func (p *panelRun) signIn(t *testing.T, name, password string) (int, webapi.Login) {
	t.Helper()
	status, raw := p.call(t, http.MethodPost, "/v1/web/admin/login", webCall{
		body: webapi.LoginRequest{Kind: webapi.KindDirectory, Username: name, Password: password, Code: p.code(directorySAM(name)), Key: consoleKey.text}})
	var l webapi.Login
	if status == http.StatusOK {
		if err := json.Unmarshal(raw, &l); err != nil {
			t.Fatalf("sign-in answer %q: %v", raw, err)
		}
	}
	return status, l
}

// directorySAM cuts the realm off a name of the fixture.
func directorySAM(name string) string {
	if i := strings.IndexByte(name, '@'); i > 0 {
		return name[:i]
	}
	return name
}

// refused fails unless the last sign-in of name was refused with reason.
func (p *panelRun) refused(t *testing.T, what, name string, status int, reason string) {
	t.Helper()
	if status != http.StatusUnauthorized {
		t.Fatalf("%s: %d, want 401", what, status)
	}
	var last events.Record
	waitFor(t, func() bool {
		evs := p.events(events.WebLoginFail, func(e events.Record) bool { return e.Account == name })
		if len(evs) == 0 {
			return false
		}
		last = evs[len(evs)-1]
		return last.Reason == reason
	})
	if last.Reason != reason {
		t.Fatalf("%s: reason %q, want %q", what, last.Reason, reason)
	}
}

// events returns the events of a kind ("" = all) that match.
func (p *panelRun) events(kind string, match func(events.Record) bool) []events.Record {
	var out []events.Record
	for _, line := range strings.Split(p.r.logs.String(), "\n") {
		if !strings.HasPrefix(line, `{"schema":"aldap.event.v1"`) {
			continue
		}
		var rec events.Record
		if err := json.Unmarshal([]byte(line), &rec); err == nil && (kind == "" || rec.Event == kind) && (match == nil || match(rec)) {
			out = append(out, rec)
		}
	}
	return out
}

// actions lists the admin_action events as "action target by role".
func (p *panelRun) actions() []string {
	evs := p.events(events.AdminAction, nil)
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, fmt.Sprint(e.Data["action"], " ", e.Data["target"], " ", e.Data["by"], " ", e.Data["role"]))
	}
	return out
}

func (p *panelRun) wantAction(t *testing.T, line string) {
	t.Helper()
	waitFor(t, func() bool {
		for _, a := range p.actions() {
			if a == line {
				return true
			}
		}
		return false
	})
}

// TestStage23b_DirectoryAdmins_Proxy is TESTING.md 86 for an account of
// the directory in proxy mode, and 87 on the daemon: membership in a role
// group opens nothing without connected 2FA; the 2FA is connected with a
// link an administrator created; the password is checked by a bind to the
// directory; the role bounds the actions; a block ends the session.
func TestStage23b_DirectoryAdmins_Proxy(t *testing.T) {
	p := startPanel(t, "proxy", "console_edit = [\"link\"]\n")
	status, raw := p.call(t, http.MethodGet, "/v1/web/admin/info", webCall{})
	var info webapi.AdminInfo
	if err := json.Unmarshal(raw, &info); status != http.StatusOK || err != nil || info.Password != webapi.PasswordDirectory || len(info.Kinds) != 2 {
		t.Fatalf("info: %d %s", status, raw)
	}

	// A member of the admin group with the right password of the
	// directory and no connected 2FA: refused, and the password is not
	// even sent to the directory.
	binds := p.r.dc.Calls().UserBinds()
	status, _ = p.signIn(t, "frank.foster", "frank.foster-pass")
	p.refused(t, "without connected 2FA", "frank.foster", status, webapi.ReasonNotEnrolled)
	if got := p.r.dc.Calls().UserBinds(); got != binds {
		t.Fatalf("the password of an account without 2FA went to the directory (%d binds)", got-binds)
	}

	// The emergency administrator creates the link.
	em := p.rescue(t)
	var link api.UserLink
	status, body := p.do(t, http.MethodPost, "admins/alice.adams/link", em, nil, &link)
	want(t, "link for alice.adams", status, body, http.StatusOK, "")
	if link.Purpose != vault.PurposeConsole || link.Code == "" || link.Account != "alice.adams" {
		t.Fatalf("link: %+v", link)
	}
	p.wantAction(t, "admin_link_create alice.adams rescue admin")
	var admins []webapi.Admin
	status, body = p.do(t, http.MethodGet, "admins", em, nil, &admins)
	want(t, "admins", status, body, http.StatusOK, "")
	roles := map[string]webapi.Admin{}
	for _, a := range admins {
		roles[a.Account] = a
	}
	if a := roles["alice.adams"]; a.Role != config.RoleAdmin || a.TOTP || a.Link == nil || a.Link.Purpose != vault.PurposeConsole {
		t.Fatalf("alice.adams in the list: %+v", a)
	}
	// The disabled carol.clark of a role group is not in the selection
	// without [web.admin] include_disabled (SPEC §32.3).
	if _, carol := roles["carol.clark"]; roles["bob.brown"].Role != config.RoleOperator || roles["grace.green"].Role != config.RoleViewer || carol {
		t.Fatalf("roles: %+v", roles)
	}
	if strings.Contains(body, link.Code) {
		t.Fatal("the list of administrators carries the code of a link")
	}
	// A disabled account of a role group gets no link: it has no role.
	status, body = p.do(t, http.MethodPost, "admins/carol.clark/link", em, nil, nil)
	want(t, "link for a disabled account", status, body, http.StatusNotFound, "not_found")
	status, body = p.do(t, http.MethodPost, "admins/tina.tanner/link", em, nil, nil)
	want(t, "link for an account without a role", status, body, http.StatusNotFound, "not_found")

	// The link: a wrong code, the code with another name, then the
	// steps; in proxy the link takes no step for a console password. A
	// wrong 2FA code keeps the link, the right one uses it up.
	step := func(path string, body webapi.LinkRequest) (int, string) {
		status, raw := p.call(t, http.MethodPost, "/v1/web/admin/link/"+path, webCall{body: body})
		return status, string(raw)
	}
	status, body = step("check", webapi.LinkRequest{Username: "alice.adams", Link: "0000-0000-0000"})
	want(t, "wrong link", status, body, http.StatusForbidden, "invalid_link")
	status, body = step("app/start", webapi.LinkRequest{Username: "hank.hill", Link: link.Code})
	want(t, "the link of another account", status, body, http.StatusForbidden, "invalid_link")
	status, body = step("app/confirm", webapi.LinkRequest{Username: "hank.hill", Link: link.Code, Code: "123456"})
	want(t, "confirmation without the first step", status, body, http.StatusForbidden, "invalid_link")
	status, body = step("check", webapi.LinkRequest{Username: "alice.adams", Link: link.Code})
	want(t, "check", status, body, http.StatusOK, "")
	if !strings.Contains(body, `"password":false`) {
		t.Fatalf("a link in proxy asks for an admin panel password: %s", body)
	}
	status, body = step("password", webapi.LinkRequest{Username: "alice.adams", Link: link.Code, Password: consolePass("alice.adams")})
	want(t, "an admin panel password in proxy", status, body, http.StatusConflict, "link_step")
	status, body = step("app/confirm", webapi.LinkRequest{Username: "alice.adams", Link: link.Code, Code: "123456"})
	want(t, "confirmation before the app step", status, body, http.StatusConflict, "link_step")
	status, body = step("app/start", webapi.LinkRequest{Username: "alice.adams", Link: link.Code})
	want(t, "start", status, body, http.StatusOK, "")
	var e webapi.Enrolment
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Account != "alice.adams" || !strings.HasPrefix(e.URI, "otpauth://totp/") {
		t.Fatalf("enrolment: %s", body)
	}
	sec, err := totp.DecodeSecret(e.Secret)
	if err != nil {
		t.Fatal(err)
	}
	p.secrets["alice.adams"] = sec
	wrong := "000000"
	if totp.Code(sec, totp.Step(p.b.clk.now())) == wrong || totp.Code(sec, totp.Step(p.b.clk.now())+1) == wrong || totp.Code(sec, totp.Step(p.b.clk.now())-1) == wrong {
		wrong = "000001"
	}
	status, body = step("app/confirm", webapi.LinkRequest{Username: "alice.adams", Link: link.Code, Code: wrong})
	want(t, "wrong 2FA code", status, body, http.StatusForbidden, "invalid_code")
	status, body = step("app/confirm", webapi.LinkRequest{Username: "alice.adams", Link: link.Code, Code: p.code("alice.adams")})
	want(t, "confirm", status, body, http.StatusNoContent, "")
	status, body = step("app/start", webapi.LinkRequest{Username: "alice.adams", Link: link.Code})
	want(t, "the used link", status, body, http.StatusForbidden, "invalid_link")

	// Sign-in: the password of the directory, checked by one bind there.
	binds = p.r.dc.Calls().UserBinds()
	status, alice := p.signIn(t, "alice.adams@test.aldap", "alice.adams-pass")
	if status != http.StatusOK || alice.Kind != webapi.KindDirectory || alice.Role != config.RoleAdmin || alice.Account != "alice.adams" {
		t.Fatalf("sign-in of alice.adams: %d %+v", status, alice.SessionInfo)
	}
	if got := p.r.dc.Calls().UserBinds() - binds; got != 1 {
		t.Fatalf("%d binds to the directory for one sign-in, want 1", got)
	}
	status, body = p.do(t, http.MethodGet, "overview", alice, nil, nil)
	want(t, "overview of an administrator from the directory", status, body, http.StatusOK, "")

	// TESTING.md 87: an operator and a viewer.
	p.connect2FA(t, "bob.brown")
	status, _ = p.signIn(t, "bob.brown", "alice.adams-pass")
	p.refused(t, "wrong password", "bob.brown", status, webapi.ReasonInvalid)
	status, bob := p.signIn(t, "bob.brown", "bob.brown-pass")
	if status != http.StatusOK || bob.Role != config.RoleOperator {
		t.Fatalf("sign-in of bob.brown: %d %+v", status, bob.SessionInfo)
	}
	p.connect2FA(t, "grace.green")
	status, grace := p.signIn(t, "grace.green", "grace.green-pass")
	if status != http.StatusOK || grace.Role != config.RoleViewer {
		t.Fatalf("sign-in of grace.green: %d %+v", status, grace.SessionInfo)
	}
	ttl := int64(3600)
	for _, c := range []struct {
		who          string
		sess         webapi.Login
		method, path string
		body         any
		status       int
	}{
		{"viewer", grace, http.MethodGet, "users", nil, http.StatusOK},
		{"viewer", grace, http.MethodGet, "admins", nil, http.StatusForbidden},
		{"operator", bob, http.MethodGet, "admins", nil, http.StatusForbidden},
		{"admin", alice, http.MethodGet, "admins", nil, http.StatusOK},
		{"viewer", grace, http.MethodPost, "users/kate.king/block", webapi.BlockRequest{Reason: "test"}, http.StatusForbidden},
		{"viewer", grace, http.MethodDelete, "locks/account/kate.king", nil, http.StatusForbidden},
		{"operator", bob, http.MethodPost, "admins/dan.davis/link", nil, http.StatusForbidden},
		{"operator", bob, http.MethodPut, "settings", webapi.SettingsRequest{LinkTTLS: &ttl}, http.StatusForbidden},
		{"operator", bob, http.MethodPost, "sync/app/held", webapi.HeldDecision{Decision: api.DecisionApprove}, http.StatusForbidden},
		{"operator", bob, http.MethodPost, "users/tina.tanner/block", webapi.BlockRequest{Reason: "test"}, http.StatusOK},
		{"operator", bob, http.MethodDelete, "users/tina.tanner/block", nil, http.StatusNoContent},
		{"admin", alice, http.MethodPut, "settings", webapi.SettingsRequest{LinkTTLS: &ttl}, http.StatusOK},
	} {
		code := ""
		if c.status == http.StatusForbidden {
			code = "forbidden"
		}
		status, body := p.do(t, c.method, c.path, c.sess, c.body, nil)
		want(t, c.who+" "+c.method+" "+c.path, status, body, c.status, code)
	}
	p.wantAction(t, "block tina.tanner bob.brown operator")
	p.wantAction(t, "settings_change vault.link.ttl alice.adams admin")

	// An account blocked here loses its session with the next call and
	// cannot sign in.
	status, body = p.do(t, http.MethodPost, "users/bob.brown/block", alice, webapi.BlockRequest{Reason: "left the company"}, nil)
	want(t, "block of bob.brown", status, body, http.StatusOK, "")
	status, body = p.do(t, http.MethodGet, "session", bob, nil, nil)
	want(t, "session of a blocked administrator", status, body, http.StatusUnauthorized, "session_required")
	status, _ = p.signIn(t, "bob.brown", "bob.brown-pass")
	p.refused(t, "blocked administrator", "bob.brown", status, webapi.ReasonNoAccess)

	// Without the directory its accounts cannot be checked; the failure
	// is not theirs, and the emergency administrator still signs in.
	p.r.dc.Stop()
	waitFor(t, func() bool { return !p.r.dc.Alive() })
	status, body = p.do(t, http.MethodPost, "logout", alice, nil, nil)
	want(t, "logout", status, body, http.StatusNoContent, "")
	status, _ = p.signIn(t, "alice.adams", "alice.adams-pass")
	p.refused(t, "directory down", "alice.adams", status, webapi.ReasonUnavailable)
	p.rescue(t)

	p.b.noWebSecrets(t, "alice.adams-pass", "bob.brown-pass", "grace.green-pass", "frank.foster-pass", link.Code, e.Secret,
		alice.Session, alice.CSRF, bob.Session, totp.EncodeSecret(p.secrets["bob.brown"]))
	schematest.Check(t, p.events("", nil)...)
}

// TestStage23b_DirectoryAdmins_Vault is TESTING.md 86 in vault mode: the
// console password opens the console, the own password and the password
// of the directory do not (SPEC §32.2); the 2FA a user connected for the
// applications does not open the console until a console link replaces
// it (SPEC §32.1); the sign-in needs no directory.
func TestStage23b_DirectoryAdmins_Vault(t *testing.T) {
	p := startPanel(t, "vault", "")
	ctx := context.Background()
	p.r.setOwnPassword(t, "alice.adams", aliceOwn)
	p.r.setOwnPassword(t, "dan.davis", danOwn)
	pw := p.r.d.state.vault.pw

	// dan.davis is an operator by the group, has an own password and the
	// 2FA of a user. None of it is the 2FA of the panel.
	userSec, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := pw.EnrollTOTP(p.r.ownAccount(t, "dan.davis"), userSec, totp.Code(userSec, totp.Step(p.b.clk.now())), "dan.davis", vault.OriginSelf); err != nil {
		t.Fatal(err)
	}
	p.secrets["dan.davis"] = userSec
	status, _ := p.signIn(t, "dan.davis", danOwn)
	p.refused(t, "the 2FA of a user at the admin panel", "dan.davis", status, webapi.ReasonNotEnrolled)
	// A link for a password does not connect the 2FA of the panel, and a
	// link for the 2FA of the panel sets no password.
	ul, err := p.ctl.UserLinkAs(ctx, "dan.davis", "test", config.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	status, raw := p.call(t, http.MethodPost, "/v1/web/admin/link/check", webCall{body: webapi.LinkRequest{Username: "dan.davis", Link: ul.Code}})
	want(t, "a password link at the admin panel", status, string(raw), http.StatusForbidden, "invalid_link")
	al, err := p.ctl.AdminLink(ctx, "hank.hill", "test")
	if err != nil {
		t.Fatal(err)
	}
	hank := p.r.ownAccount(t, "hank.hill")
	if err := pw.SetPasswordByLink(ctx, &hank, al.Code, []byte(bobOwn)); err == nil {
		t.Fatal("a link for the 2FA of the admin panel set a password")
	}
	delete(p.secrets, "dan.davis")

	p.connect2FA(t, "alice.adams")
	status, _ = p.signIn(t, "alice.adams", "alice.adams-pass")
	p.refused(t, "the password of the directory in vault mode", "alice.adams", status, webapi.ReasonInvalid)
	status, _ = p.signIn(t, "alice.adams", aliceOwn)
	p.refused(t, "the own password at the admin panel", "alice.adams", status, webapi.ReasonInvalid)
	status, alice := p.signIn(t, "alice.adams", consolePass("alice.adams"))
	if status != http.StatusOK || alice.Role != config.RoleAdmin || alice.Kind != webapi.KindDirectory {
		t.Fatalf("sign-in with the admin panel password: %d %+v", status, alice.SessionInfo)
	}
	// The app a console link connects replaces the one the user
	// connected: its codes no longer work.
	p.connect2FA(t, "dan.davis")
	panelSec := p.secrets["dan.davis"]
	p.secrets["dan.davis"] = userSec
	status, _ = p.signIn(t, "dan.davis", consolePass("dan.davis"))
	p.refused(t, "a code of the replaced user 2FA", "dan.davis", status, webapi.ReasonTOTPInvalid)
	p.secrets["dan.davis"] = panelSec
	status, dan := p.signIn(t, "dan.davis", consolePass("dan.davis"))
	if status != http.StatusOK || dan.Role != config.RoleOperator {
		t.Fatalf("sign-in of dan.davis: %d %+v", status, dan.SessionInfo)
	}
	// A sensitive action after a while asks for a fresh code of the panel.
	p.pass(t, config.Default().Web.Admin.StepUpAfter.D()+time.Second, &dan, &alice)
	status, body := p.do(t, http.MethodPost, "users/tina.tanner/block", dan, webapi.BlockRequest{Reason: "test"}, nil)
	want(t, "sensitive action without a fresh code", status, body, http.StatusForbidden, "step_up_required")
	status, body = p.do(t, http.MethodPost, "step-up", dan, webapi.StepUpRequest{Code: totp.Code(userSec, totp.Step(p.b.clk.now()))}, nil)
	want(t, "step-up with a code of the user 2FA", status, body, http.StatusForbidden, "invalid_code")
	status, body = p.do(t, http.MethodPost, "step-up", dan, webapi.StepUpRequest{Code: p.code("dan.davis")}, nil)
	want(t, "step-up", status, body, http.StatusOK, "")
	status, body = p.do(t, http.MethodPost, "users/tina.tanner/block", dan, webapi.BlockRequest{Reason: "test"}, nil)
	want(t, "sensitive action after the step-up", status, body, http.StatusOK, "")
	// An administrator with an app connected with a link but without a
	// console password (as after an upgrade) has nothing to sign in with.
	frankSec, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := pw.EnrollTOTP(p.r.ownAccount(t, "frank.foster"), frankSec, totp.Code(frankSec, totp.Step(p.b.clk.now())), "test", vault.OriginLink); err != nil {
		t.Fatal(err)
	}
	p.secrets["frank.foster"] = frankSec
	status, _ = p.signIn(t, "frank.foster", "frank.foster-pass")
	p.refused(t, "no admin panel password", "frank.foster", status, webapi.ReasonNoConsolePassword)

	// Without the directory: the selection and the passwords are here.
	p.r.dc.Stop()
	waitFor(t, func() bool { return !p.r.dc.Alive() })
	status, body = p.do(t, http.MethodPost, "logout", alice, nil, nil)
	want(t, "logout", status, body, http.StatusNoContent, "")
	if status, l := p.signIn(t, "alice.adams", consolePass("alice.adams")); status != http.StatusOK || l.Role != config.RoleAdmin {
		t.Fatalf("sign-in without the directory: %d", status)
	}
	p.b.noWebSecrets(t, aliceOwn, danOwn, consolePass("alice.adams"), consolePass("dan.davis"), "alice.adams-pass", "frank.foster-pass", ul.Code, al.Code,
		totp.EncodeSecret(userSec), totp.EncodeSecret(panelSec), totp.EncodeSecret(frankSec),
		totp.EncodeSecret(p.secrets["alice.adams"]), dan.Session, alice.Session)
	schematest.Check(t, p.events("", nil)...)
}

// TestStage23b_SettingsSurviveRestart is TESTING.md 89: what the panel
// changes is kept in the store, is in force after a restart, and
// settings_changed names the keys without their values.
func TestStage23b_SettingsSurviveRestart(t *testing.T) {
	p := startPanelApp(t, "vault", consoleEdit, "console = \"edit\"\n")
	ctx := context.Background()
	em := p.rescue(t)
	var st webapi.Settings
	status, body := p.do(t, http.MethodGet, "settings", em, nil, &st)
	want(t, "settings", status, body, http.StatusOK, "")
	if st.Mode != "vault" || st.Policy == nil || st.Policy.Effective.MinLength != vault.RecommendedMinLength || st.Link.StoredS != nil ||
		st.Link.EffectiveS != st.Link.ConfiguredS || len(st.Policy.Warnings) != 1 || st.Policy.Warnings[0] != "breached_check" {
		t.Fatalf("settings before a change: %s", body)
	}
	minLen, ttl, tooShort := 30, int64(2*3600), int64(1)
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen}, LinkTTLS: &tooShort}, nil)
	want(t, "link lifetime out of bounds", status, body, http.StatusBadRequest, "bad_request")
	if got, _ := p.r.d.state.vault.pw.PolicyOverride(); !got.Empty() {
		t.Fatalf("a refused change stored a part of it: %+v", got)
	}
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen}, LinkTTLS: &ttl}, &st)
	want(t, "change", status, body, http.StatusOK, "")
	if st.Policy.Effective.MinLength != minLen || st.Policy.Configured.MinLength != vault.RecommendedMinLength || st.Link.EffectiveS != ttl || st.Link.StoredS == nil {
		t.Fatalf("settings after the change: %s", body)
	}
	waitFor(t, func() bool { return len(p.events(events.SettingsChanged, nil)) > 0 })
	ev := p.events(events.SettingsChanged, nil)[0]
	if fmt.Sprint(ev.Data["keys"]) != "[vault.policy.min_length vault.link.ttl]" || ev.Data["by"] != tRescueUser || len(ev.Data) != 2 || ev.ClientIP != tBrowserAddr {
		t.Fatalf("settings_changed: %+v", ev)
	}
	p.wantAction(t, "settings_change vault.policy.min_length,vault.link.ttl rescue admin")
	// The same values again change nothing and report nothing.
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen}, LinkTTLS: &ttl}, nil)
	want(t, "the same values", status, body, http.StatusOK, "")
	until := p.b.clk.now().Add(48 * time.Hour).Truncate(time.Second)
	var app webapi.App
	status, body = p.do(t, http.MethodPut, "apps/app/transition", em, webapi.TransitionRequest{Until: &until}, &app)
	want(t, "transition", status, body, http.StatusOK, "")
	if app.Transition == nil || !app.Transition.Overridden || !app.Transition.Active || app.Transition.Until == nil || !app.Transition.Until.Equal(until) {
		t.Fatalf("transition: %s", body)
	}
	if n := len(p.events(events.SettingsChanged, nil)); n != 1 {
		t.Fatalf("%d settings_changed events, want 1", n)
	}
	schematest.Check(t, p.events("", nil)...)

	p.stopWeb()
	p.r.d.stop()
	p.r.d.state.close()
	p.r = restart(t, p.r)
	p.b.logs = p.r.logs
	p.serveWeb(t)
	waitFor(t, func() bool { return copySynced(p.ctl, "app") })
	em = p.rescue(t)
	status, body = p.do(t, http.MethodGet, "settings", em, nil, &st)
	want(t, "settings after the restart", status, body, http.StatusOK, "")
	if st.Policy.Effective.MinLength != minLen || st.Policy.Stored.MinLength == nil || st.Link.EffectiveS != ttl {
		t.Fatalf("settings after the restart: %s", body)
	}
	var apps []webapi.App
	status, body = p.do(t, http.MethodGet, "apps", em, nil, &apps)
	want(t, "apps", status, body, http.StatusOK, "")
	for _, a := range apps {
		if a.Name == "app" && (a.Transition == nil || a.Transition.Stored == nil || !a.Transition.Stored.Equal(until)) {
			t.Fatalf("transition after the restart: %s", body)
		}
	}
	// The stored values are in force: a new link lives two hours and a
	// password shorter than the stored minimum is refused.
	var link api.UserLink
	status, body = p.do(t, http.MethodPost, "users/kate.king/link", em, nil, &link)
	want(t, "link", status, body, http.StatusOK, "")
	if d := link.Expires.Sub(p.b.clk.now()); d < 2*time.Hour-time.Minute || d > 2*time.Hour+time.Minute {
		t.Fatalf("the link lives %s, want 2h", d)
	}
	kate := p.r.ownAccount(t, "kate.king")
	if err := p.r.d.state.vault.pw.SetPasswordByLink(ctx, &kate, link.Code, []byte(aliceOwn)); err == nil {
		t.Fatal("a password shorter than the stored minimum was accepted")
	}

	// An empty set goes back to the configuration.
	st = webapi.Settings{}
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{}, &st)
	want(t, "reset", status, body, http.StatusOK, "")
	if st.Policy.Effective.MinLength != vault.RecommendedMinLength || st.Policy.Stored.MinLength != nil || st.Link.StoredS != nil || st.Link.EffectiveS != st.Link.ConfiguredS {
		t.Fatalf("settings after the reset: %s", body)
	}
	status, body = p.do(t, http.MethodDelete, "apps/app/transition", em, nil, &app)
	want(t, "transition reset", status, body, http.StatusOK, "")
	if app.Transition == nil || app.Transition.Overridden {
		t.Fatalf("transition after the reset: %s", body)
	}
	p.wantAction(t, "transition_reset app rescue admin")
	p.b.noWebSecrets(t, link.Code)
	schematest.Check(t, p.events("", nil)...)
}

// TestStage23b_PanelCalls walks the pages and the actions of the panel in
// vault mode. It is also TESTING.md 90 for these calls: no answer carries
// a password hash or a 2FA secret, and the code of a link is only in the
// answer that creates it.
func TestStage23b_PanelCalls(t *testing.T) {
	p := startPanel(t, "vault", "")
	r := p.r
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.setOwnPassword(t, "bob.brown", bobOwn)
	pw := r.d.state.vault.pw
	userSec, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := pw.EnrollTOTP(r.ownAccount(t, "bob.brown"), userSec, totp.Code(userSec, totp.Step(p.b.clk.now())), "bob.brown", vault.OriginSelf); err != nil {
		t.Fatal(err)
	}
	p.connect2FA(t, "frank.foster")
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("bind of alice.adams: %v", err)
	}
	if err := r.userBind(t, "kate.king@test.aldap", "wrong-password"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("failed bind: %v", err)
	}
	r.setDirAttr(t, "CN=Mia Moore,OU=Office,DC=test,DC=aldap", "accountExpires", "130000000000000000") // 2012
	r.syncCopy(t)
	// mia.moore of the viewers leaves the selection with its next sync.
	r.d.state.vault.adminKick <- struct{}{}
	waitFor(t, func() bool {
		admins, err := p.ctl.Admins()
		if err != nil {
			return false
		}
		for _, a := range admins {
			if a.Account == "mia.moore" {
				return false
			}
		}
		return true
	})
	lim := r.d.state.limiter
	lim.Lock(ratelimit.TargetAccount, "kate.king", time.Now().Add(time.Hour), ratelimit.SourceAPI, "test", false)
	lim.Lock(ratelimit.TargetIP, "203.0.113.50", time.Now().Add(time.Hour), ratelimit.SourceAPI, "test", false)
	total := len(r.d.copyAccounts())
	em := p.rescue(t)
	var seen []string // every answer that must carry no secret
	get := func(path string, out any) string {
		t.Helper()
		status, body := p.do(t, http.MethodGet, path, em, nil, out)
		want(t, "GET "+path, status, body, http.StatusOK, "")
		seen = append(seen, body)
		return body
	}
	refuse := func(method, path string, body any, status int, code string) {
		t.Helper()
		got, raw := p.do(t, method, path, em, body, nil)
		want(t, method+" "+path, got, raw, status, code)
	}

	var ov webapi.Overview
	get("overview", &ov)
	if ov.Mode != "vault" || ov.Version != version || len(ov.Upstreams) != 1 || len(ov.Upstreams[0].Servers) != 1 || len(ov.Replicas) == 0 ||
		ov.Store.State != api.StoreUnlocked || len(ov.Apps) != 2 || ov.Locks != 2 || ov.Blocks != 0 || len(ov.Events) == 0 || len(ov.Warnings) == 0 {
		t.Fatalf("overview: %+v", ov)
	}
	if ov.LockAccounts != 1 || ov.LockAddresses != 1 || ov.Users != total || ov.WithPassword == nil || *ov.WithPassword == 0 || *ov.WithPassword >= total ||
		ov.GuardPercent != r.d.cfg.Directory.GuardPercent {
		t.Fatalf("overview counts: %+v", ov)
	}
	if srv := ov.Upstreams[0].Servers[0]; srv.State != "up" || srv.Since == nil || srv.LatencyMS == nil {
		t.Fatalf("overview server: %+v", srv)
	}
	logins := 0
	for _, a := range ov.Apps {
		logins += a.LoginsToday
	}
	if logins == 0 {
		t.Fatalf("overview: no sign-in of today counted: %+v", ov.Apps)
	}

	// The list of users: pages, the search and the filters.
	var page, page2 webapi.UserPage
	get("users?per_page=5", &page)
	get("users?per_page=5&page=2", &page2)
	if page.Total != total || len(page.Users) != 5 || page.Page != 1 || page.PerPage != 5 || len(page2.Users) != 5 || page2.Users[0].Key == page.Users[0].Key {
		t.Fatalf("pages: %+v / %+v (total %d)", page, page2, total)
	}
	// The counts of the filters do not depend on the chosen filter or page.
	// The disabled carol.clark has no traces of activity: neither the copy
	// nor the list keeps her (SPEC §32.3).
	if c := page.Counts; c[webapi.FilterAll] != total || c[webapi.FilterLocked] != 1 || c[webapi.FilterBlocked] != 0 ||
		c[webapi.FilterNoPassword] == 0 || c[webapi.FilterNoPassword] >= total || c[webapi.FilterDisabled] != 0 || c[webapi.FilterInactive] != 0 || len(c) != 6 {
		t.Fatalf("counts: %+v (total %d)", c, total)
	}
	// Only the own directory has moved users.
	if status, body := p.do(t, http.MethodGet, "users?filter=moved_no_password", em, nil, nil); status != http.StatusNotFound || !strings.Contains(body, "not_standalone") {
		t.Fatalf("moved users in vault: %d %s", status, body)
	}
	get("users?page=1000", &page)
	if page.Total != total || len(page.Users) != 0 {
		t.Fatalf("a page past the end: %+v", page)
	}
	get("users?q=ALICE", &page)
	if page.Total != 1 || page.Users[0].Account != "alice.adams" || !page.Users[0].OwnPassword || page.Users[0].LastLogin == nil || page.Users[0].Locked {
		t.Fatalf("search: %+v", page)
	}
	if page.Users[0].PasswordSet == nil || page.Counts[webapi.FilterAll] != 1 || page.Counts[webapi.FilterLocked] != 0 {
		t.Fatalf("search: password_set %v, counts %+v", page.Users[0].PasswordSet, page.Counts)
	}
	get("users?filter=no_password&per_page=200", &page)
	if page.Total == 0 || page.Total >= total {
		t.Fatalf("no_password: %d of %d", page.Total, total)
	}
	for _, u := range page.Users {
		if u.OwnPassword {
			t.Fatalf("no_password lists %s", u.Account)
		}
	}
	// The expired mia.moore and the disabled carol.clark have no traces
	// of activity: the list does not have them (SPEC §32.3).
	get("users?per_page=200", &page)
	for _, u := range page.Users {
		if u.Account == "mia.moore" || u.Account == "carol.clark" || u.Access != api.AccessOK {
			t.Fatalf("the list has %s (%s)", u.Account, u.Access)
		}
	}
	if get("users?filter=disabled", &page); page.Total != 0 {
		t.Fatalf("disabled: %+v", page)
	}
	get("users?filter=locked", &page)
	if page.Total != 1 || page.Users[0].Account != "kate.king" || !page.Users[0].Locked || page.Users[0].LockedUntil == nil {
		t.Fatalf("locked: %+v", page)
	}
	get("users?filter=blocked", &page)
	if page.Total != 0 {
		t.Fatalf("blocked: %+v", page)
	}
	refuse(http.MethodGet, "users?filter=nope", nil, http.StatusBadRequest, "bad_request")
	refuse(http.MethodGet, "users?per_page=1000", nil, http.StatusBadRequest, "bad_request")

	// The card, the block and its effect on LDAP.
	var card webapi.UserCard
	get("users/kate.king", &card)
	if card.Account != "kate.king" || !card.Locked || len(card.Locks) != 1 || len(card.History) == 0 || card.Block != nil {
		t.Fatalf("card: %+v", card)
	}
	if card.Checked == nil || card.LastFailure == nil || card.PasswordSet != nil {
		t.Fatalf("card: checked %v, last failure %v, password set %v", card.Checked, card.LastFailure, card.PasswordSet)
	}
	get("users/"+url.PathEscape("CN=Bob Brown,OU=Office,DC=test,DC=aldap"), &card)
	if card.Account != "bob.brown" || !card.TOTP || !card.OwnPassword {
		t.Fatalf("card by DN: %+v", card.UserRow)
	}
	if card.PasswordSet == nil || card.PasswordSet.After(p.b.clk.now()) {
		t.Fatalf("card by DN: password set %v", card.PasswordSet)
	}
	refuse(http.MethodGet, "users/nobody", nil, http.StatusNotFound, "not_found")
	refuse(http.MethodPost, "users/bob.brown/block", webapi.BlockRequest{}, http.StatusBadRequest, "bad_request")
	past := p.b.clk.now().Add(-time.Hour)
	refuse(http.MethodPost, "users/bob.brown/block", webapi.BlockRequest{Reason: "test", Until: &past}, http.StatusBadRequest, "bad_request")
	var block api.Block
	status, body := p.do(t, http.MethodPost, "users/bob.brown/block", em, webapi.BlockRequest{Reason: "left the company"}, &block)
	want(t, "block", status, body, http.StatusOK, "")
	if block.Account != "bob.brown" || block.Source != dirstate.SourcePanel || block.By != tRescueUser || block.Reason != "left the company" {
		t.Fatalf("block: %+v", block)
	}
	refuse(http.MethodPost, "users/bob.brown/block", webapi.BlockRequest{Reason: "again"}, http.StatusConflict, "exists")
	if err := r.userBind(t, "bob.brown@test.aldap", bobOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind of a blocked account: %v", err)
	}
	var blocks []api.Block
	get("blocks", &blocks)
	get("users?filter=blocked", &page)
	get("users/bob.brown", &card)
	if len(blocks) != 1 || page.Total != 1 || card.Block == nil || card.Block.Reason != "left the company" || !card.Blocked {
		t.Fatalf("after the block: %+v / %+v / %+v", blocks, page, card)
	}
	status, body = p.do(t, http.MethodDelete, "users/bob.brown/block", em, nil, nil)
	want(t, "unblock", status, body, http.StatusNoContent, "")
	refuse(http.MethodDelete, "users/bob.brown/block", nil, http.StatusNotFound, "not_found")
	if err := r.userBind(t, "bob.brown@test.aldap", bobOwn); err != nil {
		t.Fatalf("bind after the unblock: %v", err)
	}

	// Temporary locks.
	var locks []webapi.Lock
	get("locks", &locks)
	if len(locks) != 2 || locks[0].Target != webapi.TargetAccount || locks[0].Key != "kate.king" || locks[1].Target != webapi.TargetIP || locks[1].Reason != "test" {
		t.Fatalf("locks: %+v", locks)
	}
	refuse(http.MethodDelete, "locks/host/kate.king", nil, http.StatusBadRequest, "bad_request")
	refuse(http.MethodDelete, "locks/ip/kate.king", nil, http.StatusBadRequest, "bad_request")
	status, body = p.do(t, http.MethodDelete, "locks/ip/"+url.PathEscape("::ffff:203.0.113.50"), em, nil, nil)
	want(t, "unlock of an address", status, body, http.StatusNoContent, "")
	status, body = p.do(t, http.MethodDelete, "locks/account/"+url.PathEscape("KATE.KING@test.aldap"), em, nil, nil)
	want(t, "unlock", status, body, http.StatusNoContent, "")
	refuse(http.MethodDelete, "locks/account/kate.king", nil, http.StatusNotFound, "not_found")
	get("locks", &locks)
	if len(locks) != 0 {
		t.Fatalf("locks after the unlock: %+v", locks)
	}

	// The link for a password and the 2FA of a user.
	var link api.UserLink
	status, body = p.do(t, http.MethodPost, "users/kate.king/link", em, nil, &link)
	want(t, "link", status, body, http.StatusOK, "")
	if link.Code == "" || link.Purpose != vault.PurposePassword {
		t.Fatalf("link: %+v", link)
	}
	get("users/kate.king", &card)
	if card.Link == nil || card.Link.By != tRescueUser {
		t.Fatalf("card with a link: %+v", card.UserRow)
	}
	status, body = p.do(t, http.MethodDelete, "users/kate.king/link", em, nil, nil)
	want(t, "link revoke", status, body, http.StatusNoContent, "")
	refuse(http.MethodDelete, "users/kate.king/link", nil, http.StatusNotFound, "not_found")
	status, body = p.do(t, http.MethodDelete, "users/bob.brown/totp", em, nil, nil)
	want(t, "2FA reset", status, body, http.StatusNoContent, "")
	refuse(http.MethodDelete, "users/bob.brown/totp", nil, http.StatusNotFound, "not_found")

	// The profiles and the administrators.
	var apps []webapi.App
	get("apps", &apps)
	byName := map[string]webapi.App{}
	for _, a := range apps {
		byName[a.Name] = a
	}
	if a := byName["app"]; a.Auth != "local" || a.Transition == nil || a.NoPassword == nil || *a.NoPassword == 0 {
		t.Fatalf("profile app: %+v", a)
	}
	if a := byName["plain"]; a.Auth != "upstream" || a.Transition != nil || a.NoPassword != nil {
		t.Fatalf("profile plain: %+v", a)
	}
	until := p.b.clk.now().Add(time.Hour)
	refuse(http.MethodPut, "apps/plain/transition", webapi.TransitionRequest{Until: &until}, http.StatusBadRequest, "bad_request")
	refuse(http.MethodPut, "apps/nope/transition", webapi.TransitionRequest{Until: &until}, http.StatusNotFound, "not_found")
	refuse(http.MethodPut, "apps/app/transition", webapi.TransitionRequest{}, http.StatusBadRequest, "bad_request")
	var admins []webapi.Admin
	get("admins", &admins)
	frank := false
	for _, a := range admins {
		frank = frank || (a.Account == "frank.foster" && a.TOTP && a.Role == config.RoleAdmin)
	}
	if !frank || len(admins) < 6 {
		t.Fatalf("admins: %+v", admins)
	}
	refuse(http.MethodGet, "sync/app/held", nil, http.StatusNotFound, "not_held")
	refuse(http.MethodPost, "sync/app/held", webapi.HeldDecision{Decision: "maybe"}, http.StatusBadRequest, "bad_request")
	refuse(http.MethodPost, "sync/app/held", webapi.HeldDecision{Decision: api.DecisionReject}, http.StatusNotFound, "not_held")
	get("settings", nil)

	// The events: every change above was audited with who made it.
	for _, line := range []string{"block bob.brown rescue admin", "unblock bob.brown rescue admin", "unlock account:KATE.KING@test.aldap rescue admin", "unlock ip:::ffff:203.0.113.50 rescue admin",
		"link_create kate.king rescue admin", "link_revoke kate.king rescue admin", "totp_reset bob.brown rescue admin"} {
		p.wantAction(t, line)
	}
	var recs []events.Record
	get("events?types=admin_action&tail=true&limit=3", &recs)
	if len(recs) != 3 || recs[2].Data["action"] != webapi.ActionTOTPReset {
		t.Fatalf("events: %+v", recs)
	}
	for _, e := range recs {
		if e.Event != events.AdminAction || e.ClientIP != tBrowserAddr {
			t.Fatalf("event: %+v", e)
		}
	}
	var after []events.Record
	get(fmt.Sprintf("events?after=%d&limit=1", recs[0].Seq), &after)
	if len(after) != 1 || after[0].Seq <= recs[0].Seq {
		t.Fatalf("events after %d: %+v", recs[0].Seq, after)
	}
	refuse(http.MethodGet, "events?after=x", nil, http.StatusBadRequest, "bad_request")
	refuse(http.MethodGet, "events?tail=1", nil, http.StatusBadRequest, "bad_request")
	get("users?per_page=200", nil)

	// TESTING.md 90.
	hashes, err := storeValues(r.d.state.vault.st)
	if err != nil {
		t.Fatal(err)
	}
	secrets := append([]string{link.Code, aliceOwn, bobOwn, tRescuePass, totp.EncodeSecret(userSec), totp.EncodeSecret(p.secrets["frank.foster"]), "argon2"}, hashes...)
	for _, body := range seen {
		for _, s := range secrets {
			if strings.Contains(body, s) {
				t.Fatalf("an answer of the admin panel carries a secret:\n%s", body)
			}
		}
	}
	p.b.noWebSecrets(t, secrets[:len(secrets)-len(hashes)-1]...)
	schematest.Check(t, p.events("", nil)...)
}

// storeValues returns the password hashes kept in the store, as text.
func storeValues(st *store.Store) ([]string, error) {
	var out []string
	err := st.ForEach(store.BucketPasswords, func(_ string, v []byte) error {
		var rec struct {
			Hash string `json:"hash"`
		}
		if json.Unmarshal(v, &rec) == nil && rec.Hash != "" {
			out = append(out, rec.Hash)
		}
		return nil
	})
	return out, err
}

// TestStage23b_PanelCalls_Proxy: in proxy mode with a store the pages
// work, the blocks hold, and what needs own passwords is refused.
func TestStage23b_PanelCalls_Proxy(t *testing.T) {
	p := startPanel(t, "proxy", "")
	em := p.rescue(t)
	var page webapi.UserPage
	status, body := p.do(t, http.MethodGet, "users?per_page=200", em, nil, &page)
	want(t, "users", status, body, http.StatusOK, "")
	if page.Total == 0 {
		t.Fatal("no accounts of the directory copy")
	}
	if _, ok := page.Counts[webapi.FilterNoPassword]; ok || page.Counts[webapi.FilterAll] != page.Total {
		t.Fatalf("counts in proxy mode: %+v", page.Counts)
	}
	for _, u := range page.Users {
		if u.OwnPassword || u.TOTP || u.Link != nil {
			t.Fatalf("own-password state in proxy mode: %+v", u)
		}
	}
	var st webapi.Settings
	status, body = p.do(t, http.MethodGet, "settings", em, nil, &st)
	want(t, "settings", status, body, http.StatusOK, "")
	if st.Mode != "proxy" || st.Policy != nil {
		t.Fatalf("settings: %s", body)
	}
	var apps []webapi.App
	status, body = p.do(t, http.MethodGet, "apps", em, nil, &apps)
	want(t, "apps", status, body, http.StatusOK, "")
	for _, a := range apps {
		if a.Auth != "upstream" || a.Transition != nil || a.NoPassword != nil {
			t.Fatalf("profile in proxy mode: %+v", a)
		}
	}
	minLen := 20
	until := p.b.clk.now().Add(time.Hour)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "users?filter=no_password", nil},
		{http.MethodPost, "users/kate.king/link", nil},
		{http.MethodDelete, "users/kate.king/link", nil},
		{http.MethodDelete, "users/kate.king/totp", nil},
		{http.MethodPut, "apps/app/transition", webapi.TransitionRequest{Until: &until}},
		{http.MethodPut, "settings", webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen}}},
	} {
		status, body := p.do(t, c.method, c.path, em, c.body, nil)
		want(t, c.method+" "+c.path, status, body, http.StatusConflict, "not_vault")
	}
	// A block set in the panel refuses the bind to the application.
	if err := p.r.userBind(t, "kate.king@test.aldap", "kate.king-pass"); err != nil {
		t.Fatalf("bind before the block: %v", err)
	}
	status, body = p.do(t, http.MethodPost, "users/kate.king/block", em, webapi.BlockRequest{Reason: "test"}, nil)
	want(t, "block", status, body, http.StatusOK, "")
	if err := p.r.userBind(t, "kate.king@test.aldap", "kate.king-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind of a blocked account: %v", err)
	}
	status, body = p.do(t, http.MethodDelete, "users/kate.king/block", em, nil, nil)
	want(t, "unblock", status, body, http.StatusNoContent, "")
	if err := p.r.userBind(t, "kate.king@test.aldap", "kate.king-pass"); err != nil {
		t.Fatalf("bind after the unblock: %v", err)
	}
	p.b.noWebSecrets(t, "kate.king-pass")
	schematest.Check(t, p.events("", nil)...)
}

// TestStage23b_Panel_NoStore: proxy mode without [store]. The pages that
// need no store answer; nothing opens the store.
func TestStage23b_Panel_NoStore(t *testing.T) {
	opened := 0
	orig := openStore
	openStore = func(dir string) (*store.Store, error) {
		opened++
		return orig(dir)
	}
	t.Cleanup(func() { openStore = orig })
	b := newWebBench(t, "")
	r := b.start(t)
	status, l := r.login(t, tRescuePass, "")
	if status != http.StatusOK {
		t.Fatalf("sign-in: %d", status)
	}
	call := func(method, path string, body any) (int, string) {
		status, raw := r.call(t, method, "/v1/web/admin/"+path, webCall{session: l.Session, csrf: l.CSRF, body: body})
		return status, string(raw)
	}
	for _, path := range []string{"overview", "users", "locks", "events", "apps", "admins", "settings"} {
		status, body := call(http.MethodGet, path, nil)
		want(t, "GET "+path, status, body, http.StatusOK, "")
		switch path {
		case "overview":
			if !strings.Contains(body, `"state":"none"`) {
				t.Errorf("overview without a store: %s", body)
			}
		case "users":
			if !strings.Contains(body, `"total":0`) {
				t.Errorf("users without a directory copy: %s", body)
			}
		case "admins":
			if body != "[]\n" && body != "[]" {
				t.Errorf("admins without a store: %s", body)
			}
		}
	}
	ttl := int64(3600)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "blocks", nil},
		{http.MethodPost, "users/alice.adams/block", webapi.BlockRequest{Reason: "test"}},
		{http.MethodDelete, "users/alice.adams/block", nil},
		{http.MethodPost, "admins/alice.adams/link", nil},
		{http.MethodPut, "settings", webapi.SettingsRequest{LinkTTLS: &ttl}},
		// The draft of the console is kept in the store (TESTING.md 278).
		{http.MethodGet, "draft", nil},
		{http.MethodPut, "draft", api.DraftValue{Key: "ratelimit.ip.window", Value: `"20m"`}},
	} {
		status, body := call(c.method, c.path, c.body)
		want(t, c.method+" "+c.path, status, body, http.StatusConflict, "no_store")
	}
	// A console link needs the store too: the answer is that of a wrong
	// link.
	status, raw := r.call(t, http.MethodPost, "/v1/web/admin/link/check", webCall{body: webapi.LinkRequest{Username: "alice.adams", Link: "0000-0000-0000"}})
	want(t, "admin panel link without a store", status, string(raw), http.StatusForbidden, "invalid_link")
	if opened != 0 {
		t.Errorf("the admin panel opened the store %d times in proxy mode without [store]", opened)
	}
	b.noWebSecrets(t, l.Session, l.CSRF)
}
