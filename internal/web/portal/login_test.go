package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/webtest"
)

// TestLoginLink_Next: «Change password» without a session leads to the
// sign-in and, after it (and the 2FA code), back to «Change password»;
// the sign-in and the code carry only the value "password", never an
// address (SPEC §31.10).
func TestLoginLink_Next(t *testing.T) {
	t.Parallel()
	for _, totp := range []bool{false, true} {
		e := newEnv(t)
		e.set(func() { e.core.account.TOTP = totp })
		r := e.get(pathChange)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?next=password" {
			t.Fatalf("without a session: %d %q", r.Code, r.Header().Get("Location"))
		}
		page := e.get(r.Header().Get("Location")).body
		if !strings.Contains(page, `<input type="hidden" name="next" value="password">`) || !strings.Contains(page, `data-login-hash`) {
			t.Fatal("the sign-in page does not carry next")
		}
		// A refused sign-in keeps it.
		if r := e.post(pathSignIn, url.Values{"username": {testUser}, "password": {"Wrong-Password-000"}, "next": {"password"}}); !strings.Contains(r.body, `name="next" value="password"`) {
			t.Fatalf("a refused sign-in lost next: %d", r.Code)
		}
		r = e.post(pathSignIn, url.Values{"username": {testUser}, "password": {testPassword}, "next": {"password"}})
		if totp {
			if r.Header().Get("Location") != "/sign-in/code?next=password" {
				t.Fatalf("sign-in with 2FA: %q", r.Header().Get("Location"))
			}
			if page := e.get(r.Header().Get("Location")).body; !strings.Contains(page, `<input type="hidden" name="next" value="password">`) {
				t.Fatal("the code page does not carry next")
			}
			// A wrong code keeps it.
			if r := e.act(pathCode, url.Values{"otp": {"000000"}, "next": {"password"}}); !strings.Contains(r.body, `name="next" value="password"`) {
				t.Fatalf("a refused code lost next: %d", r.Code)
			}
			r = e.act(pathCode, url.Values{"otp": {testCode}, "next": {"password"}})
		}
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathChange {
			t.Fatalf("2FA %v: %d %q", totp, r.Code, r.Header().Get("Location"))
		}
		if r := e.get(pathChange); r.Code != http.StatusOK {
			t.Fatalf("change page: %d", r.Code)
		}
	}
}

// TestLoginLink_NextValues: any value of next other than "password" is
// ignored: the sign-in leads home and writes no field.
func TestLoginLink_NextValues(t *testing.T) {
	t.Parallel()
	for _, next := range []string{"", "https://evil.example.org/", "/password", "//evil.example.org", "Password", "password "} {
		e := newEnv(t)
		if page := e.get(pathSignIn + "?next=" + url.QueryEscape(next)).body; strings.Contains(page, `name="next"`) {
			t.Errorf("%q: the page carries next", next)
		}
		r := e.post(pathSignIn, url.Values{"username": {testUser}, "password": {testPassword}, "next": {next}})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
			t.Errorf("%q: %d %q", next, r.Code, r.Header().Get("Location"))
		}
	}
	// The other steps keep their page: a session that must set a password
	// goes there.
	if got := afterStep("set_password", nextPassword); got != pathNew {
		t.Errorf("set_password: %q", got)
	}
}

// TestScript_LoginHash: the name after #login= goes into the name field
// of the sign-in page as its value and leaves the address; nothing else
// of the link is taken, a wrong name leaves the field empty, and the
// password link page takes no name (SPEC §31.10).
func TestScript_LoginHash(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	signIn := e.get(pathSignIn + "?next=password").body
	read := []webtest.Step{{"get", "#u", "value"}, {"get", "#p", "value"}, {"location"}}
	long := strings.Repeat("a", 256)
	for _, c := range []struct{ hash, name string }{
		{"#login=j.smith%40example.org", "j.smith@example.org"},
		{"#login=EXAMPLE%5Cj.smith", `EXAMPLE\j.smith`},
		{"#login=%D0%BE.%D0%BA%D0%BE%D0%B2%D0%B0%D0%BB%D1%8C", "о.коваль"},
		{"#login=a%2Bb", "a+b"},
		{"#login=" + url.PathEscape("<b>x</b>"), "<b>x</b>"},
		{"#password=S3CR3T-pw&login=j.smith&code=123456", "j.smith"},
		{"#login=j.smith&login=other", "j.smith"},
		{"#login=" + long, long},
		{"#login=" + long + "a", ""},
		{"#login=" + strings.Repeat("%D0%B0", 129), ""},
		{"#login=a%0Ab", ""},
		{"#login=a%7Fb", ""},
		{"#login=a%C2%85b", ""},
		{"#login=%E0%A4%A", ""},
		{"#login=", ""},
	} {
		got := e.run(webtest.ScriptCase{HTML: signIn, URL: "/sign-in?next=password" + c.hash, Steps: read})
		same(t, got, []any{c.name, "", "/sign-in?next=password"})
	}

	// Without the key nothing is taken or removed.
	for _, hash := range []string{"#", "#user=j.smith", "#xlogin=j.smith", "#password=S3CR3T-pw"} {
		got := e.run(webtest.ScriptCase{HTML: signIn, URL: "/sign-in" + hash, Steps: read})
		if got[0] != "" || got[1] != "" {
			t.Errorf("%q: took %v", hash, got)
		}
	}

	// A name the person has typed, or the page wrote back after a
	// refusal, is kept; the link leaves the address all the same.
	refused := e.post(pathSignIn, url.Values{"username": {"typed.name"}, "password": {"Wrong-Password-000"}, "next": {"password"}}).body
	same(t, e.run(webtest.ScriptCase{HTML: refused, URL: "/sign-in#login=j.smith", Steps: read}), []any{"typed.name", "", "/sign-in"})

	// The password link page and the page of a signed-in person take no
	// name; the key leaves the address.
	link := e.get(pathLink).body
	same(t, e.run(webtest.ScriptCase{HTML: link, URL: "/set-password#login=j.smith", Steps: []webtest.Step{{"get", "#u", "value"}, {"location"}}}),
		[]any{"", "/set-password"})
}
