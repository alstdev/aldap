package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// testSecretValue is a value of a secret that must never reach a page.
const testSecretValue = "fixture-secret-never-shown"

// samplePermitConfig is the configuration in force the fake shows with the
// permission of the server.
func samplePermitConfig() core.ConfigView {
	return core.ConfigView{
		Keys: []core.ConfigKey{
			{Key: "server.mode", Value: `"vault"`, Origin: core.OriginFile},
			{Key: "server.trusted_proxies", Value: `["192.0.2.10/32"]`, Origin: core.OriginEnvironment},
			{Key: "upstream.corp.bind_password", Secret: true, Value: testSecretValue, Origin: core.OriginFile},
			{Key: "upstream.corp.bind_password_file", Value: `"/run/secrets/corp_bind"`, Origin: core.OriginFile},
			{Key: "profile.chat.honeytokens[0].dn", Value: `"cn=trap,dc=example,dc=org"`},
		},
		Errors:   []core.ConfigIssue{{Path: "profile.chat.listen", Msg: "port in use"}},
		Warnings: []core.ConfigIssue{{Path: "server.tls", Msg: "the certificate expires in 10 days"}},
	}
}

// TestPermit_Locked is TESTING.md 266: without the permission of the
// server the page of the configuration shows nothing of it, does not call
// the core for it and offers a request signed by the browser.
func TestPermit_Locked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.permit.config = samplePermitConfig()
	e.signIn()
	r := e.get(pathConfig)
	if r.Code != http.StatusOK {
		t.Fatalf("config page: %d", r.Code)
	}
	e.has(r, "config.title", "permit.need.title", "permit.need.text", "permit.need.ask")
	e.hasNot(r, "config.check.title", "permit.need.no_store", "permit.need.rejected", "permit.extend")
	for _, want := range []string{`action="/permit" data-sign="request" data-sign-digest="session"`, `name="back" value="/settings/config"`,
		`name="challenge" value=""`, `name="signature" value=""`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	for _, leak := range []string{"server.mode", "trusted_proxies", "bind_password", "honeytokens", "192.0.2.10", "/run/secrets", testSecretValue} {
		if strings.Contains(r.body, leak) {
			t.Errorf("the page without the permission shows %s", leak)
		}
	}
	if n := e.core.called("config"); n != 0 {
		t.Errorf("%d calls of the configuration without the permission", n)
	}

	// The settings page leads to it.
	if r := e.get(pathSettings); !strings.Contains(r.body, `href="/settings/config"`) {
		t.Error("the settings page does not lead to the configuration")
	}

	e.core.permit.noStore = true
	e.has(e.get(pathConfig), "permit.need.no_store")

	e.core.permit.state = core.PermitRejected
	e.has(e.get(pathConfig), "permit.need.rejected", "permit.need.ask")
}

// TestPermit_Request: the form sends the challenge and the signature to
// the core and returns to the page, which shows the code of the request,
// the command that approves it on the server and no second form; a
// refusal of the core is said on the page it came from.
func TestPermit_Request(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	r := e.act(pathPermit, url.Values{"back": {pathConfig}, "challenge": {"challenge-1"}, "signature": {testActionSignature}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathConfig {
		t.Fatalf("request: %d %q", r.Code, r.Header().Get("Location"))
	}
	if !slicesHas(e.core.calls, "permit-request session challenge-1 "+testActionSignature) {
		t.Errorf("calls: %v", e.core.calls)
	}
	r = e.get(pathConfig)
	e.has(r, "permit.pending.title", "permit.pending.text", "permit.pending.copy", "permit.pending.check")
	e.hasNot(r, "permit.need.ask")
	for _, want := range []string{"ABCD-2345", "aldapctl request approve " + testRequestCode, `data-copy="permit-command"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	// Every page shows the request that waits.
	for _, pg := range panelPages {
		if r := e.get(pg.path); !strings.Contains(r.body, "ABCD-2345") {
			t.Errorf("%s does not show the request", pg.path)
		}
	}
}

// TestPermit_Refusals: a request without the signature of the browser,
// one too many and one of another role are refused by the core; the page
// says why. A form without the token of the session and an address to
// return to outside the console are refused by the panel.
func TestPermit_Refusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		form       url.Values
		set        func(*fakeCore)
		location   string
		text       string
		wantStatus int
	}{
		{name: "unsigned", form: url.Values{"back": {pathConfig}}, location: pathConfig + "?permit=unsigned", text: "permit.error.unsigned"},
		{name: "other signature", form: url.Values{"back": {pathConfig}, "challenge": {"challenge-1"}, "signature": {"forged"}},
			location: pathConfig + "?permit=unsigned", text: "permit.error.unsigned"},
		{name: "too many", form: url.Values{"back": {pathEvents}, "challenge": {"challenge-1"}, "signature": {testActionSignature}},
			set: func(f *fakeCore) { f.permit.many = true }, location: pathEvents + "?permit=many", text: "permit.error.too_many"},
		{name: "foreign back", form: url.Values{"back": {"//attacker.example.org/x"}, "challenge": {"challenge-1"}, "signature": {testActionSignature}},
			location: pathHome},
		{name: "no token", form: url.Values{"csrf": {"wrong"}, "back": {pathConfig}}, wantStatus: http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			if tc.set != nil {
				tc.set(e.core)
			}
			e.signIn()
			r := e.act(pathPermit, tc.form)
			if tc.wantStatus != 0 {
				if r.Code != tc.wantStatus || e.core.called("permit-request") != 0 {
					t.Fatalf("%d, %d calls", r.Code, e.core.called("permit-request"))
				}
				return
			}
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != tc.location {
				t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
			}
			if tc.text != "" {
				p := e.get(tc.location)
				e.has(p, tc.text)
				e.hasNot(p, "permit.pending.title")
			}
		})
	}
}

// TestPermit_Roles: only the role admin has a permission; the others see
// no trace of it and the page of the configuration is refused.
func TestPermit_Roles(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := newEnv(t)
		e.core.role = role
		e.signIn()
		if r := e.get(pathConfig); r.Code != http.StatusForbidden {
			t.Errorf("%s: config page %d", role, r.Code)
		}
		r := e.get(pathSettings)
		if strings.Contains(r.body, `href="/settings/config"`) || strings.Contains(r.body, `action="/permit"`) {
			t.Errorf("%s: the settings page offers the permission", role)
		}
		e.hasNot(r, "config.link")
		r = e.act(pathPermit, url.Values{"back": {pathHome}, "challenge": {"challenge-1"}, "signature": {testActionSignature}})
		if r.Header().Get("Location") != pathHome+"?permit=denied" {
			t.Errorf("%s: request %d %q", role, r.Code, r.Header().Get("Location"))
		}
		if e.core.called("config") != 0 {
			t.Errorf("%s: the configuration was asked for", role)
		}
	}
}

// TestPermit_Active is TESTING.md 266 and 270: with the permission the
// page shows every key with its origin and the check of the
// configuration, never the value of a secret; the header counts the
// permission down and offers to extend it.
func TestPermit_Active(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: samplePermitConfig()}
	e.signIn()
	r := e.get(pathConfig)
	if r.Code != http.StatusOK {
		t.Fatalf("config page: %d", r.Code)
	}
	e.has(r, "config.check.title", "config.check.errors", "config.check.warnings", "apps.settings.set",
		"apps.origin.file", "apps.origin.environment", "apps.origin.default", "permit.extend")
	e.hasNot(r, "permit.need.title", "config.check.clean")
	for _, want := range []string{"<code>server</code>", "<code>upstream</code>", "<code>profile</code>", "server.trusted_proxies",
		"profile.chat.honeytokens[0].dn", "/run/secrets/corp_bind", "profile.chat.listen: port in use",
		`role="timer" data-left="1800"`, `data-sign="request" data-sign-digest="session"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(r.body, testSecretValue) {
		t.Error("the page shows the value of a secret")
	}
	// The header of every page counts the permission down.
	if r := e.get(pathEvents); !strings.Contains(r.body, `role="timer" data-left="1800"`) {
		t.Error("another page does not show the permission")
	}

	// A request for more time shows its code next to the permission and
	// no second form.
	e.core.permit.code, e.core.permit.expires = testRequestCode, testNow.Add(10*time.Minute)
	r = e.get(pathConfig)
	if !strings.Contains(r.body, "ABCD-2345") || strings.Contains(r.body, `data-sign="request"`) {
		t.Error("a request for more time: no code or a second form")
	}

	// Nothing to fix: the check says so.
	e.core.permit.config.Errors, e.core.permit.config.Warnings = nil, nil
	e.has(e.get(pathConfig), "config.check.clean")
}

// TestPermit_EndedBetweenCalls: the permission that ends between the
// check of the session and the call of the configuration leaves the page
// locked, without data.
func TestPermit_EndedBetweenCalls(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.permit = fakePermit{state: core.PermitActive, until: testNow.Add(time.Minute), config: samplePermitConfig()}
	e.signIn()
	e.core.failWith("config", &core.Error{Status: http.StatusForbidden, Code: "permit_required", Message: "permission"})
	r := e.get(pathConfig)
	if r.Code != http.StatusOK {
		t.Fatalf("config page: %d", r.Code)
	}
	e.has(r, "permit.need.title")
	if strings.Contains(r.body, "server.mode") {
		t.Error("the page shows the configuration")
	}
}

// TestApp_SecretRows: a secret on the page of an application shows that
// it is set, never a value.
func TestApp_SecretRows(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	e.core.extraSettings = []core.AppSetting{{Key: "client_bind.password", Value: testSecretValue, Origin: core.OriginFile, Secret: true, Level3: true}}
	r := e.get(appHref(e.core.apps[0].Name))
	if r.Code != http.StatusOK {
		t.Fatalf("app page: %d", r.Code)
	}
	if strings.Contains(r.body, testSecretValue) || !strings.Contains(r.body, "client_bind.password") {
		t.Error("the secret row shows a value or is missing")
	}
	e.has(r, "apps.settings.set")
}

func slicesHas(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
