package main

// Tests of SPEC §32.4 in a running daemon: the directory refuses the
// service account of ALDAP (TESTING.md 227, 243).

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// refuseService disables the service account in the test directory and
// has the upstream check again, as an administrator would; it waits for
// the refusal.
func (r *running) refuseService(t *testing.T) *upstream.Upstream {
	t.Helper()
	r.setDirAttr(t, tSvcDN, "userAccountControl", "514")
	up := r.d.upstreams["ad"]
	up.Resume()
	waitFor(t, up.Refused)
	return up
}

// wantUnavailable fails unless err is the LDAP answer unavailable.
func wantUnavailable(t *testing.T, what string, err error) {
	t.Helper()
	if ldapCode(err) != ldap.LDAPResultUnavailable {
		t.Fatalf("%s: %v, want unavailable", what, err)
	}
}

// TestStage31_ServiceRefusal_Proxy: in proxy mode a refusal of the
// service account stops every bind and search of people; the console
// lets in the emergency administrator only (TESTING.md 243).
func TestStage31_ServiceRefusal_Proxy(t *testing.T) {
	p := startPanel(t, "proxy", "")
	p.rescue(t)
	p.connect2FA(t, "alice.adams")
	if status, _ := p.signIn(t, "alice.adams", "alice.adams-pass"); status != http.StatusOK {
		t.Fatalf("sign-in before the refusal: %d", status)
	}

	up := p.r.refuseService(t)
	binds := p.r.dc.Calls().UserBinds()
	for _, name := range []string{"alice.adams@test.aldap", "alice.adams", `TEST\alice.adams`} {
		wantUnavailable(t, "bind "+name, p.r.userBind(t, name, "alice.adams-pass"))
	}
	c := p.r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind: %v", err)
	}
	_, err := c.Search(ldap.NewSearchRequest("ou=users,ou=app,dc=aldap", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", nil, nil))
	wantUnavailable(t, "search", err)
	if got := p.r.dc.Calls().UserBinds(); got != binds {
		t.Fatalf("passwords went to the directory while it refuses ALDAP: %d", got-binds)
	}
	waitFor(t, func() bool {
		return len(p.events(events.BindFail, func(e events.Record) bool { return e.Reason == string(upstream.ReasonServiceRefused) })) >= 3
	})

	status, _ := p.signIn(t, "alice.adams", "alice.adams-pass")
	p.refused(t, "a directory administrator while the directory refuses ALDAP", "alice.adams", status, webapi.ReasonUnavailable)
	em := p.rescue(t)
	if status, body := p.do(t, http.MethodGet, "overview", em, nil, nil); status != http.StatusOK {
		t.Fatalf("the emergency administrator: %d %s", status, body)
	}

	// The events and the status tell a refusal from a server that does
	// not answer, and never carry the DN or the password.
	down := p.events(events.UpstreamDown, func(e events.Record) bool { return e.Data["state"] == "refused" })
	susp := p.events(events.UpstreamServiceBindSuspended, nil)
	if len(down) == 0 || len(susp) != 1 || down[0].Data["class"] != "service_bind" || down[0].Data["ad_data"] != "533" {
		t.Fatalf("events: down %+v, suspended %+v", down, susp)
	}
	st := up.Status()
	if st[0].State != upstream.StateRefused || st[0].Cause == nil || st[0].Cause.ADData != "533" || !st[0].Suspended {
		t.Fatalf("status: %+v", st[0])
	}
	for _, line := range strings.Split(p.r.logs.String(), "\n") {
		if strings.Contains(line, "svc-aldap-pass") || (strings.Contains(line, "upstream_service_bind_suspended") && strings.Contains(strings.ToLower(line), "cn=svc-aldap")) {
			t.Fatalf("a secret or the DN in the log: %s", line)
		}
	}

	// «Check now» while the account is still disabled: the directory
	// refuses again, one bind of the service account; a second press
	// within checkGap binds nothing (TESTING.md 227).
	svcBinds := func() int64 { return p.r.dc.Calls().ServiceBinds }
	before := svcBinds()
	if status, body := p.do(t, http.MethodPost, "upstreams/check", em, nil, nil); status != http.StatusNoContent {
		t.Fatalf("check now: %d %s", status, body)
	}
	waitFor(t, func() bool { return svcBinds() > before })
	waitFor(t, func() bool { return up.Refused() && up.Status()[0].Suspended })
	after := svcBinds()
	if status, _ := p.do(t, http.MethodPost, "upstreams/check", em, nil, nil); status != http.StatusNoContent {
		t.Fatalf("check now again: %d", status)
	}
	time.Sleep(200 * time.Millisecond)
	if got := svcBinds(); got != after {
		t.Fatalf("a second check within %s bound the service account %d more times", checkGap, got-after)
	}
	if err := p.ctl.CheckUpstream("nowhere"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("check of an unknown directory: %v", err)
	}
	if acts := p.actions(); !slices.Contains(acts, "upstream_check  rescue admin") {
		t.Fatalf("admin actions: %v", acts)
	}

	// Checked again once the account works: access returns.
	p.r.setDirAttr(t, tSvcDN, "userAccountControl", "512")
	p.ctl.daemon().state.checked.Delete("ad") // the gap of the presses above
	if status, body := p.do(t, http.MethodPost, "upstreams/check", em, nil, nil); status != http.StatusNoContent {
		t.Fatalf("check now after the fix: %d %s", status, body)
	}
	waitFor(t, func() bool { return !up.Refused() })
	if err := p.r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatalf("bind after the check: %v", err)
	}
	if status, _ := p.signIn(t, "alice.adams", "alice.adams-pass"); status != http.StatusOK {
		t.Fatalf("sign-in after the check: %d", status)
	}
}

// TestStage31_ServiceRefusal_Vault: in vault mode the default stop refuses
// own passwords, the user page and the console as well; a changed
// configuration lets the directory be asked again (TESTING.md 243).
func TestStage31_ServiceRefusal_Vault(t *testing.T) {
	p := startPage(t, "")
	p.r.setOwnPassword(t, "alice.adams", aliceOwn)
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	p.connect2FA(t, "alice.adams")
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password before the refusal: %v", err)
	}

	p.r.refuseService(t)
	wantUnavailable(t, "own password", p.r.userBind(t, "alice.adams@test.aldap", aliceOwn))
	wantUnavailable(t, "password of the directory", p.r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"))
	// The user page: the same answer for every name, before the name is
	// looked up (a wrong password and an unknown name included), not
	// counted.
	for _, try := range []struct{ name, password string }{{"kate.king", kateOwn}, {"kate.king", "Wrong-Pass-2026"}, {"nobody.here", "Wrong-Pass-2026"}} {
		status, body, _ := p.pageLogin(t, try.name, try.password)
		want(t, "user page "+try.name, status, body, http.StatusServiceUnavailable, webapi.ReasonServiceRefused)
		p.wantEvent(t, events.WebLoginFail, try.name, func(e events.Record) bool { return e.Reason == webapi.ReasonServiceRefused })
	}
	// The console: a wrong console password gets the common refusal and
	// counts; a right password and code learn that the sign-in stopped
	// (mockup admin-sign-in-stopped), and no session opens.
	status, _ := p.signIn(t, "alice.adams", "Wrong-Console-2026")
	p.refused(t, "a wrong admin panel password", "alice.adams", status, webapi.ReasonInvalid)
	status, raw := p.call(t, http.MethodPost, "/v1/web/admin/login", webCall{
		body: webapi.LoginRequest{Kind: webapi.KindDirectory, Username: "alice.adams", Password: consolePass("alice.adams"), Code: p.code("alice.adams"), Key: consoleKey.text}})
	want(t, "a directory administrator", status, string(raw), http.StatusServiceUnavailable, webapi.ReasonServiceRefused)
	p.wantEvent(t, events.WebLoginFail, "alice.adams", func(e events.Record) bool { return e.Reason == webapi.ReasonServiceRefused })
	p.rescue(t)

	// A reload (a changed secret or configuration) asks the directory
	// again; it still refuses until the account works.
	p.r.reloadWith(t, func(s string) string { return s })
	waitFor(t, p.r.d.upstreams["ad"].Refused)
	wantUnavailable(t, "own password after a reload", p.r.userBind(t, "alice.adams@test.aldap", aliceOwn))
	p.r.setDirAttr(t, tSvcDN, "userAccountControl", "512")
	p.r.reloadWith(t, func(s string) string { return s })
	waitFor(t, func() bool { return p.r.d.upstreams["ad"].Healthy() })
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password after the account works: %v", err)
	}
}

// TestStage31_ServiceRefusal_UseCopy: on_service_refusal = "use_copy" in
// [directory] keeps the user page, the console and the profiles working
// from the copy; a profile overrides it in both directions (TESTING.md
// 243).
func TestStage31_ServiceRefusal_UseCopy(t *testing.T) {
	t.Setenv("ALDAP_DIRECTORY_ON_SERVICE_REFUSAL", "use_copy")
	p := startPage(t, "")
	p.r.setOwnPassword(t, "alice.adams", aliceOwn)
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	p.connect2FA(t, "alice.adams")
	if !strings.Contains(p.r.logs.String(), "use_copy: while the directory refuses the service account") {
		t.Error("no warning about use_copy")
	}

	p.r.refuseService(t)
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("own password from the copy: %v", err)
	}
	p.pageSignIn(t, "kate.king", kateOwn)
	if status, _ := p.signIn(t, "alice.adams", consolePass("alice.adams")); status != http.StatusOK {
		t.Fatalf("console from the copy: %d", status)
	}
	// An account without an own password is refused as on any day after
	// the transition period: the copy holds no password of the directory.
	if err := p.r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("an account without an own password: %v", err)
	}

	// The profile says stop: its binds are refused, the rest keeps the copy.
	p.r.reloadWith(t, func(s string) string {
		return strings.Replace(s, localApp, localApp+"on_service_refusal = \"stop\"\n", 1)
	})
	waitFor(t, p.r.d.upstreams["ad"].Refused)
	wantUnavailable(t, "a profile that stops", p.r.userBind(t, "alice.adams@test.aldap", aliceOwn))

	// Stop for the core, use_copy for the profile: the profile works.
	if err := os.Setenv("ALDAP_DIRECTORY_ON_SERVICE_REFUSAL", "stop"); err != nil {
		t.Fatal(err)
	}
	p.r.reloadWith(t, func(s string) string {
		return strings.Replace(s, "on_service_refusal = \"stop\"\n", "on_service_refusal = \"use_copy\"\n", 1)
	})
	waitFor(t, p.r.d.upstreams["ad"].Refused)
	if err := p.r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatalf("a profile with use_copy: %v", err)
	}
}

// TestCacheFingerprint_OnServiceRefusal: switching on_service_refusal
// keeps the copy of the profile, which is what use_copy works from; any
// key the copy depends on still changes the fingerprint.
func TestCacheFingerprint_OnServiceRefusal(t *testing.T) {
	p := config.DefaultProfile()
	p.Auth = "local"
	u := config.DefaultUpstream()
	base := cacheFingerprint(p, u)
	q := *p
	q.OnServiceRefusal = config.OnServiceRefusalUseCopy
	if cacheFingerprint(&q, u) != base {
		t.Error("on_service_refusal changes the fingerprint of the copy")
	}
	q.Filter = "(objectClass=person)"
	if cacheFingerprint(&q, u) == base {
		t.Error("the filter does not change the fingerprint of the copy")
	}
}
