//go:build browser

package portal

// This file: the link to «Change password» with the name after # in a
// real browser (SPEC §31.10, TESTING.md 255), driven by webtest.Browser.
// Run it with `make browser`.

import (
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web"
	"aldap/internal/web/webtest"
)

// browserSite serves the user page of the fake core over TLS at
// https://password.example.org:<port>; the browser resolves that name to
// the loopback address and trusts only the key of this server.
func browserSite(t *testing.T) (e *env, base string, log *webtest.RequestLog, spki string) {
	t.Helper()
	e = newEnv(t)
	ln, port := webtest.Listen(t)
	cfg := testConfig()
	cfg.AllowedHosts, cfg.BaseURL = []string{testHost + ":" + port}, testOrigin+":"+port
	srv, err := web.NewServer(web.Options{Config: cfg, App: e.h, Fail: e.h.Fail})
	if err != nil {
		t.Fatal(err)
	}
	log = &webtest.RequestLog{}
	spki = webtest.ServeTLS(t, ln, testHost, log.Wrap(srv.Handler()))
	return e, cfg.BaseURL, log, spki
}

// TestBrowser_LoginLink: the link to «Change password» with the name of
// the account after #login= in Chromium (TESTING.md 255).
func TestBrowser_LoginLink(t *testing.T) {
	e, base, log, spki := browserSite(t)
	e.set(func() { e.core.account.TOTP = true })
	b := webtest.StartBrowser(t, testHost, spki)
	href := `location.href`

	// Without a session: the sign-in with the name in its field, the
	// address without what followed #; after the password and the code,
	// «Change password».
	b.Open(base + "/password#login=" + url.PathEscape(testUser))
	if got := b.Eval(href); got != base+"/sign-in?next=password" {
		t.Fatalf("address after the link: %q", got)
	}
	if got := b.Field("username"); got != testUser {
		t.Fatalf("name field: %q", got)
	}
	if got := b.Eval(`document.activeElement ? document.activeElement.name : ''`); got != "password" {
		t.Errorf("focus: %q, want the password field", got)
	}
	b.Fill("password", testPassword)
	b.Submit("password")
	if got := b.Eval(href); got != base+"/sign-in/code?next=password" {
		t.Fatalf("after the password: %q", got)
	}
	b.Fill("otp", testCode)
	b.Submit("otp")
	if got := b.Eval(href); got != base+"/password" {
		t.Fatalf("after the code: %q", got)
	}
	if got := b.Eval(`document.querySelector('h1').textContent`); got != e.text("portal.change.title") {
		t.Errorf("page: %q", got)
	}
	if got := b.Eval(`document.querySelector('[name="current"]').autocomplete + ' ' + document.querySelector('[name="new-password"]').autocomplete`); got != "current-password new-password" {
		t.Errorf("autocomplete of «Change password»: %q", got)
	}

	// A signed-in person: the page itself; the name leaves the address.
	b.Open(base + "/password#login=" + url.PathEscape(testUser))
	if got := b.Eval(href); got != base+"/password" {
		t.Errorf("signed in: %q", got)
	}
	// Sign out on the account page.
	b.Open(base + "/")
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[action="/sign-out"] button').click();return ''})()`)
	})

	// The name in other forms the sign-in accepts, encoded for the
	// address; markup stays text; nothing but the name is taken.
	for _, c := range []struct{ hash, name string }{
		{"login=" + url.QueryEscape("j.smith@example.org"), "j.smith@example.org"},
		{"login=" + url.QueryEscape(`EXAMPLE\j.smith`), `EXAMPLE\j.smith`},
		{"login=%D0%BE.%D0%BA%D0%BE%D0%B2%D0%B0%D0%BB%D1%8C", "о.коваль"},
		{"login=" + url.PathEscape(`<img src=x id=injected>`), `<img src=x id=injected>`},
		{"password=S3CR3T-from-link&login=" + testUser + "&otp=123456&code=123456", testUser},
		{"login=" + strings.Repeat("a", 257), ""},
		{"login=a%0Ab", ""},
		{"login=a%00b", ""},
	} {
		b.Open(base + "/password#" + c.hash)
		if got := b.Field("username"); got != c.name {
			t.Errorf("%q: name field %q, want %q", c.hash, got, c.name)
		}
		if got := b.Field("password"); got != "" {
			t.Errorf("%q: the password field was filled", c.hash)
		}
		if got := b.Eval(href); got != base+"/sign-in?next=password" {
			t.Errorf("%q: address %q", c.hash, got)
		}
		if got := b.Eval(`String(document.getElementById('injected') !== null)`); got != "false" {
			t.Errorf("%q: markup of the name became an element", c.hash)
		}
	}
	if got := b.Eval(`document.querySelector('[name="username"]').autocomplete + ' ' + document.querySelector('[name="password"]').autocomplete`); got != "username current-password" {
		t.Errorf("autocomplete of the sign-in: %q", got)
	}

	// The password link page takes no name.
	b.Open(base + "/set-password#login=" + testUser)
	if got := b.Field("username"); got != "" {
		t.Errorf("password link page: name field %q", got)
	}

	// Without scripts the field stays empty and the name is typed.
	b.Scripts(false)
	b.Open(base + "/password#login=" + testUser)
	if got := b.Field("username"); got != "" {
		t.Errorf("without scripts: name field %q", got)
	}
	b.Scripts(true)

	// What followed # never reached the server: neither in an address
	// nor in a Referer.
	for _, r := range log.All() {
		if strings.Contains(r, "login") || strings.Contains(r, "j.smith") || strings.Contains(r, "S3CR3T") || strings.Contains(r, "%D0%BE") {
			t.Errorf("the server saw the link: %s", r)
		}
	}
	if len(log.All()) == 0 {
		t.Fatal("the server saw no request")
	}
}
