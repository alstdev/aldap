package webapi

import (
	"net/http"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
	"aldap/internal/totp"
)

const proxyIP = "192.0.2.10"

// TestStage38d_ConnectAppAddress: the steps that connect 2FA in the window
// are taken from the address of the sign-in only (SPEC §36.6); elsewhere
// they change nothing and the session goes on where it was opened.
func TestStage38d_ConnectAppAddress(t *testing.T) {
	t.Parallel()
	e, page := codesEnv(t)
	page.window = true
	_, l := e.codeLogin("wendy", wendyDir, "")
	if l.Step != StepConnectApp {
		t.Fatalf("step %q", l.Step)
	}
	moved := func(step string, body any) {
		t.Helper()
		if r := e.pageFrom(l, roamingIP, "POST", "login/totp/"+step, body); r.status != http.StatusConflict || r.code() != EndAddressChanged {
			t.Errorf("%s from another address: %d %s", step, r.status, r.body)
		}
	}
	moved("start", struct{}{})
	if page.users["k-wendy"].pending != nil {
		t.Fatal("another address got a secret")
	}
	if r := e.page(l, "POST", "login/totp/start", struct{}{}); r.status != http.StatusOK {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	code := CodeRequest{Code: e.codeOf(page.users["k-wendy"].pending)}
	moved("confirm", code)
	if page.users["k-wendy"].enrolled {
		t.Fatal("another address connected 2FA")
	}
	if r := e.page(l, "POST", "login/totp/confirm", code); r.status != http.StatusNoContent || !page.users["k-wendy"].enrolled {
		t.Errorf("confirm: %d %s", r.status, r.body)
	}
}

// TestStage38d_RoleEndsSessions: a session of the user page opened before
// the account got a role in the console ends with its next call, also while
// it waits for the code; a session opened with the role goes on.
func TestStage38d_RoleEndsSessions(t *testing.T) {
	t.Parallel()
	e, page := pageEnv(t)
	old := e.userCode(e.signIn("victor", victorPass))
	waiting := e.signIn("victor", victorPass)
	other := e.signIn("uma", umaPass)
	if !e.alive(old) || waiting.Step != StepTOTP {
		t.Fatalf("before the role: %+v", waiting)
	}
	page.mu.Lock()
	page.users["k-victor"].console = true
	page.mu.Unlock()
	e.clk.add(totp.Period)
	if r := e.page(waiting, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)}); r.status != http.StatusUnauthorized {
		t.Errorf("the code of a sign-in begun before the role: %d %s", r.status, r.body)
	}
	fresh := e.userCode(e.signIn("victor", victorPass))
	for path, l := range map[string]PortalLogin{"account": old, "session": old} {
		if r := e.page(l, "GET", path, nil); r.status != http.StatusUnauthorized || r.code() != "session_required" {
			t.Errorf("%s after the role: %d %s", path, r.status, r.body)
		}
	}
	if !e.alive(fresh) || !e.alive(other) {
		t.Error("a session opened with the role, or one of another account, ended")
	}
}

// proxyForm sends the sign-in form of the page through a proxy that names
// itself.
func (e *env) proxyForm(name, password string) resp {
	e.t.Helper()
	return e.do(req{method: "POST", path: portalPrefix + "login", token: portalToken, addr: proxyIP, proxied: true,
		body: PortalLoginRequest{Username: name, Password: password}})
}

// TestStage38d_ProxyOpensNothing is TESTING.md 506: with the address of a
// proxy people sign in and share its limit, which ratelimit.allow_cidrs
// does not lift; the address opens no window of self-enrolment and is not
// the network of anybody.
func TestStage38d_ProxyOpensNothing(t *testing.T) {
	t.Parallel()
	allow := func(_ *config.Web, rl *config.Ratelimit, _ *Options) { rl.AllowCIDRs = []string{proxyIP + "/32"} }
	e, page := codesEnv(t, withLimits(100, 3), allow)
	page.window = true
	if r := e.proxyForm("wendy", wendyDir); r.status == http.StatusOK && page.addr.IsValid() {
		t.Errorf("the window was asked about %s", page.addr)
	}
	if r := e.proxyForm("uma", umaPass); r.status != http.StatusOK {
		t.Fatalf("a right password: %d %s", r.status, r.body)
	}
	if e.s.networks.has("k-uma", proxyIP, e.clk.now()) {
		t.Error("the address of the proxy became the network of a person")
	}
	for _, name := range []string{"one", "two", "three"} {
		e.proxyForm(name, "Not-The-Password-7")
	}
	if r := e.proxyForm("uma", umaPass); r.status == http.StatusOK {
		t.Error("the address of the proxy has no limit")
	}
	if !e.opens("uma", umaPass, browserIP, browserKey{}) {
		t.Error("the lock of the proxy closed another address")
	}
}

// TestStage38d_ProxyAddresses is TESTING.md 506: the warning of the console
// names the container and the address, lasts while such forms arrive and
// ends when people's addresses come.
func TestStage38d_ProxyAddresses(t *testing.T) {
	t.Parallel()
	e, _ := pageEnv(t)
	seen := func(want ...ProxyAddress) {
		t.Helper()
		got := e.s.ProxyAddresses()
		if len(got) != len(want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		for i := range want {
			if got[i].App != want[i].App || got[i].Address != want[i].Address || !got[i].Since.Equal(want[i].Since) {
				t.Errorf("got %+v, want %+v", got[i], want[i])
			}
		}
	}
	e.guess("uma", browserIP, browserKey{})
	if r := e.do(req{method: "GET", path: portalPrefix + "info", token: portalToken, addr: proxyIP, proxied: true}); r.status != http.StatusOK {
		t.Fatalf("info: %d", r.status)
	}
	seen() // the check of a proxy itself opens pages only
	first := ProxyAddress{App: AppPortal, Address: proxyIP, Since: e.clk.now()}
	e.proxyForm("uma", umaPass)
	seen(first)
	e.clk.add(proxyQuiet - time.Second)
	e.guess("uma", browserIP, browserKey{})
	seen(first) // another proxy of the page is right
	e.proxyForm("uma", umaPass)
	e.clk.add(48 * time.Hour)
	seen(first) // nobody signed in meanwhile
	e.guess("uma", browserIP, browserKey{})
	seen()
	// A container that is gone from the configuration is not named.
	e.proxyForm("uma", umaPass)
	w := e.web
	w.Clients = w.Clients[:1]
	if err := e.s.Configure(w, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	seen()
}
