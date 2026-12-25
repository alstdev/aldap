package main

// Tests of stage 25a: the user page of the web container in front of a
// running daemon. The pages are driven as a browser without scripts
// drives them: forms and redirects only.

import (
	"context"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/web"
	webcore "aldap/internal/web/core"
	"aldap/internal/web/portal"
	"aldap/internal/webapi"
)

// Origin of the user page in these tests.
const tPageOrigin = "https://password.example.org"

// userPage is the user page of the web container with the cookie jar of
// one browser.
type userPage struct {
	t       *testing.T
	srv     http.Handler
	logs    *strings.Builder
	cookies map[string]string
}

// openUserPage builds the user page as `aldap-web portal` does, with the
// web listener of the daemon as its core.
func openUserPage(t *testing.T, r *running, coreURL, token string) *userPage {
	t.Helper()
	ca, err := os.ReadFile(filepath.Join(r.caDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := webcore.New(webcore.Options{URL: coreURL, CA: ca, Token: token, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	return userPageOf(t, client, coreURL)
}

// userPageOf builds the user page over a core.
func userPageOf(t *testing.T, client portal.Core, coreURL string) *userPage {
	t.Helper()
	u := &userPage{t: t, logs: &strings.Builder{}, cookies: map[string]string{}}
	log := slog.New(slog.NewTextHandler(u.logs, nil))
	h, err := portal.New(portal.Options{Core: client, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	cfg := web.Default()
	cfg.CoreURL, cfg.CoreCAFile, cfg.TokenFile = coreURL, "/run/secrets/core-ca.pem", "/run/secrets/web-token"
	cfg.TLS = web.TLS{Cert: "/run/secrets/tls.crt", Key: "/run/secrets/tls.key"}
	cfg.AllowedHosts, cfg.BaseURL = []string{"password.example.org"}, tPageOrigin
	srv, err := web.NewServer(web.Options{Config: cfg, App: h, Fail: h.Fail, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	u.srv = srv.Handler()
	return u
}

// pageAnswer is an answer of the user page.
type pageAnswer struct {
	status   int
	location string
	body     string
}

// do sends a request of the browser and keeps its cookies.
func (u *userPage) do(method, target string, form url.Values) pageAnswer {
	u.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequestWithContext(context.Background(), method, tPageOrigin+target, body)
	r.RemoteAddr = tBrowserAddr + ":40000"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", tPageOrigin)
	}
	for name, value := range u.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	w := httptest.NewRecorder()
	u.srv.ServeHTTP(w, r)
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(u.cookies, ck.Name)
		} else {
			u.cookies[ck.Name] = ck.Value
		}
	}
	return pageAnswer{status: w.Code, location: w.Header().Get("Location"), body: w.Body.String()}
}

var (
	reForm   = regexp.MustCompile(`(?s)<form class="single-form" method="post" action="([^"]+)"[^>]*>(.*?)</form>`)
	reHidden = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
)

// submit fills the form of a page as a person does: the hidden fields
// keep the values the page wrote (decoded as a browser decodes them),
// the visible ones are typed.
func (u *userPage) submit(page pageAnswer, typed url.Values) pageAnswer {
	u.t.Helper()
	m := reForm.FindStringSubmatch(page.body)
	if m == nil {
		u.t.Fatalf("the page has no form:\n%s", page.body)
	}
	form := url.Values{}
	for _, h := range reHidden.FindAllStringSubmatch(m[2], -1) {
		form.Set(h[1], html.UnescapeString(h[2]))
	}
	for name, values := range typed {
		if !strings.Contains(m[2], `name="`+name+`"`) {
			u.t.Fatalf("the form has no field %s:\n%s", name, m[2])
		}
		form[name] = values
	}
	return u.do(http.MethodPost, m[1], form)
}

func (u *userPage) get(target string) pageAnswer { return u.do(http.MethodGet, target, nil) }

// plain returns a page without what differs between two requests of the
// same kind: the token of the forms and the name that was typed.
func (u *userPage) plain(body string) string {
	body = strings.ReplaceAll(body, u.cookies["__Host-aldap-portal-form"], "")
	return regexp.MustCompile(`(name="(?:username|code)"[^>]*) value="[^"]*"`).ReplaceAllString(body, "$1")
}

// TestStage25a_LinkToAppSignIn is TESTING.md 95: the link of an
// administrator, the new password on the user page, the sign-in of an
// application with it. No step needs a script: the code is typed.
func TestStage25a_LinkToAppSignIn(t *testing.T) {
	p := startPage(t, "")
	ctx := context.Background()
	link, err := p.ctl.UserLinkAs(ctx, "grace.green", "test", config.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.r.userBind(t, "grace.green@test.aldap", graceOwn); err == nil {
		t.Fatal("the application signs in before the password is set")
	}
	u := openUserPage(t, p.r, p.b.web, tPageToken)

	first := u.get("/set-password")
	if first.status != http.StatusOK || !strings.Contains(first.body, "Example Org") || !strings.Contains(first.body, "IT support: Help desk") {
		t.Fatalf("the page of the link: %d\n%s", first.status, first.body)
	}
	second := u.submit(first, url.Values{"username": {"grace.green"}, "code": {link.Code}})
	if second.status != http.StatusOK || !strings.Contains(second.body, `name="new-password"`) || !strings.Contains(second.body, "Step 2 of 2") {
		t.Fatalf("step 1: %d\n%s", second.status, second.body)
	}
	// A password the policy refuses keeps the link and marks the rule.
	refused := u.submit(second, url.Values{"new-password": {"short"}, "repeat-password": {"short"}})
	if refused.status != http.StatusUnprocessableEntity || !strings.Contains(refused.body, `data-rule="min_length" data-limit="15" data-state="bad"`) {
		t.Fatalf("a refused password: %d\n%s", refused.status, refused.body)
	}
	saved := u.submit(refused, url.Values{"new-password": {graceOwn}, "repeat-password": {graceOwn}})
	if saved.status != http.StatusSeeOther || saved.location != "/sign-in?notice=saved" {
		t.Fatalf("step 2: %d %q\n%s", saved.status, saved.location, saved.body)
	}

	// The application signs in with the new password, and only with it.
	if err := p.r.userBind(t, "grace.green@test.aldap", graceOwn); err != nil {
		t.Fatalf("LDAP bind with the password set on the page: %v", err)
	}
	if err := p.r.userBind(t, "grace.green@test.aldap", "grace.green-pass"); err == nil {
		t.Fatal("the password of the directory still signs the application in")
	}

	// A second click on «Save the password» changes nothing.
	again := u.submit(refused, url.Values{"new-password": {kateNew}, "repeat-password": {kateNew}})
	if again.status != http.StatusUnauthorized || !strings.Contains(again.body, "has already been used") {
		t.Fatalf("the form sent twice: %d\n%s", again.status, again.body)
	}
	if err := p.r.userBind(t, "grace.green@test.aldap", kateNew); err == nil {
		t.Fatal("the second form changed the password")
	}

	// The person signs in on the page and sees the account.
	signIn := u.get(saved.location)
	if signIn.status != http.StatusOK || !strings.Contains(signIn.body, "The password is saved.") {
		t.Fatalf("the sign-in page: %d\n%s", signIn.status, signIn.body)
	}
	in := u.submit(signIn, url.Values{"username": {"grace.green"}, "password": {graceOwn}})
	if in.status != http.StatusSeeOther || in.location != "/" {
		t.Fatalf("sign-in: %d %q\n%s", in.status, in.location, in.body)
	}
	account := u.get("/")
	if account.status != http.StatusOK || !strings.Contains(account.body, `<span class="mono muted">grace.green</span>`) || !strings.Contains(account.body, "Changed just now") {
		t.Fatalf("the account page: %d\n%s", account.status, account.body)
	}
	out := u.submit(account, nil)
	if out.status != http.StatusSeeOther || out.location != "/sign-in?notice=out" {
		t.Fatalf("sign-out: %d %q", out.status, out.location)
	}
	if after := u.get("/"); after.status != http.StatusSeeOther || after.location != "/sign-in" {
		t.Fatalf("the account page after the sign-out: %d %q", after.status, after.location)
	}

	// Neither the web container nor the daemon wrote a secret down.
	for name, secret := range map[string]string{"link": link.Code, "password": graceOwn, "refused password": kateNew, "token": tPageToken} {
		if strings.Contains(u.logs.String(), secret) {
			t.Errorf("the log of the web container holds the %s", name)
		}
	}
	p.b.noWebSecrets(t, link.Code, graceOwn, kateNew, tPageToken)
}

// TestStage25a_SameAnswers is TESTING.md 94 on the pages: an account
// that exists and one that does not get the same page, and an account
// without access can neither sign in nor set a password. The equal time
// of the answers is the work of the core (TestStage23c_UserPage and the
// tests of internal/webapi).
func TestStage25a_SameAnswers(t *testing.T) {
	p := startPage(t, "")
	ctx := context.Background()
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	p.r.setOwnPassword(t, "grace.green", graceOwn)
	link, err := p.ctl.UserLinkAs(ctx, "grace.green", "test", config.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ctl.UserBlock(ctx, "grace.green", webapi.BlockRequest{Reason: "test"}, "test", "admin"); err != nil {
		t.Fatal(err)
	}
	u := openUserPage(t, p.r, p.b.web, tPageToken)

	var page string
	for _, tc := range []struct{ what, name, password string }{
		{"a wrong password", "kate.king", "S3CR3T-not-the-Passw0rd-1"},
		{"an account that does not exist", "nobody.at.all", kateOwn},
		{"a disabled account", "carol.clark", "carol.clark-pass"},
		{"a blocked account with its password", "grace.green", graceOwn},
	} {
		r := u.submit(u.get("/sign-in"), url.Values{"username": {tc.name}, "password": {tc.password}})
		if r.status != http.StatusUnauthorized || u.cookies["__Host-aldap-portal-session"] != "" {
			t.Fatalf("%s: %d\n%s", tc.what, r.status, r.body)
		}
		if strings.Contains(r.body, tc.password) {
			t.Errorf("%s: the page holds the password", tc.what)
		}
		if page == "" {
			page = u.plain(r.body)
		} else if u.plain(r.body) != page {
			t.Errorf("%s: the page differs from the page of a wrong password", tc.what)
		}
	}

	page = ""
	for _, tc := range []struct{ what, name, code string }{
		{"a wrong code", "kate.king", "0000-0000-0000"},
		{"an account that does not exist", "nobody.at.all", link.Code},
		{"the link of another account", "kate.king", link.Code},
		{"the link of a blocked account", "grace.green", link.Code},
	} {
		r := u.submit(u.get("/set-password"), url.Values{"username": {tc.name}, "code": {tc.code}})
		if r.status != http.StatusUnauthorized || strings.Contains(r.body, `name="new-password"`) {
			t.Fatalf("%s: %d\n%s", tc.what, r.status, r.body)
		}
		if page == "" {
			page = u.plain(r.body)
		} else if u.plain(r.body) != page {
			t.Errorf("%s: the page differs from the page of a wrong code", tc.what)
		}
	}
	// The second step refuses the blocked account too, whatever the first
	// one said: the password stays as it was.
	r := u.do(http.MethodPost, "/set-password/new", url.Values{"csrf": {u.cookies["__Host-aldap-portal-form"]}, "username": {"grace.green"},
		"code": {link.Code}, "new-password": {kateNew}, "repeat-password": {kateNew}})
	if r.status != http.StatusUnauthorized {
		t.Fatalf("a new password of a blocked account: %d\n%s", r.status, r.body)
	}
	if err := p.r.userBind(t, "kate.king@test.aldap", kateOwn); err != nil {
		t.Fatalf("an account that was not touched: %v", err)
	}
}

// TestStage25a_Proxy is the user page half of TESTING.md 97: in proxy
// mode the core has no user page, and the pages of the web container
// say that the service is not available instead of offering a form.
func TestStage25a_Proxy(t *testing.T) {
	p := startPanel(t, "proxy", "")
	u := openUserPage(t, p.r, p.b.web, tWebToken)
	for _, target := range []string{"/sign-in", "/set-password"} {
		r := u.get(target)
		if r.status != http.StatusOK || strings.Contains(r.body, `<form class="single-form"`) || !strings.Contains(r.body, "cannot reach the service") {
			t.Fatalf("%s: %d\n%s", target, r.status, r.body)
		}
	}
	form := u.cookies["__Host-aldap-portal-form"]
	for target, fields := range map[string]url.Values{
		"/sign-in":          {"username": {"alice.adams"}, "password": {"alice.adams-pass"}},
		"/set-password":     {"username": {"alice.adams"}, "code": {"0000-0000-0000"}},
		"/set-password/new": {"username": {"alice.adams"}, "code": {"0000-0000-0000"}, "new-password": {kateNew}, "repeat-password": {kateNew}},
	} {
		fields.Set("csrf", form)
		if r := u.do(http.MethodPost, target, fields); r.status != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d\n%s", target, r.status, r.body)
		}
	}
	if r := u.get("/"); r.status != http.StatusSeeOther || r.location != "/sign-in" {
		t.Fatalf("the account page: %d %q", r.status, r.location)
	}
	if strings.Contains(u.logs.String(), "alice.adams-pass") || strings.Contains(u.logs.String(), tWebToken) {
		t.Fatal("the log of the web container holds a secret")
	}
}
