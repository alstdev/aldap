package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func cookiesOf(w *httptest.ResponseRecorder) map[string]*http.Cookie {
	out := map[string]*http.Cookie{}
	for _, ck := range w.Result().Cookies() {
		out[ck.Name] = ck
	}
	return out
}

// TestCookies_Attributes: every cookie has the __Host- prefix, Secure,
// HttpOnly, Path=/ and no Domain (SPEC §20.3).
func TestCookies_Attributes(t *testing.T) {
	t.Parallel()
	c := NewCookies("admin")
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	c.SetSession(w, "session-id", "csrf-token")
	form := c.FormToken(w, r)
	SetPref(w, CookieLang, "uk")
	SetPref(w, CookieTheme, "dark")
	got := cookiesOf(w)
	want := map[string]http.SameSite{
		"__Host-aldap-admin-session": http.SameSiteStrictMode,
		"__Host-aldap-admin-csrf":    http.SameSiteStrictMode,
		"__Host-aldap-admin-form":    http.SameSiteStrictMode,
		CookieLang:                   http.SameSiteLaxMode,
		CookieTheme:                  http.SameSiteLaxMode,
	}
	if len(got) != len(want) {
		t.Fatalf("cookies: %v", got)
	}
	for name, site := range want {
		ck := got[name]
		if ck == nil {
			t.Fatalf("no cookie %s", name)
		}
		if !strings.HasPrefix(name, "__Host-") || !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" || ck.SameSite != site {
			t.Errorf("%s: %+v", name, ck)
		}
		pref := name == CookieLang || name == CookieTheme
		if pref != (ck.MaxAge > 0) {
			t.Errorf("%s: MaxAge %d", name, ck.MaxAge)
		}
	}
	if len(form) < 43 || got["__Host-aldap-admin-form"].Value != form {
		t.Fatalf("form token %q", form)
	}
	if c.SessionName() != "__Host-aldap-admin-session" {
		t.Fatal(c.SessionName())
	}
}

func TestCookies_SessionAndTokens(t *testing.T) {
	t.Parallel()
	c := NewCookies("admin")
	with := func(pairs ...string) *http.Request {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", nil)
		for i := 0; i < len(pairs); i += 2 {
			r.AddCookie(&http.Cookie{Name: pairs[i], Value: pairs[i+1]})
		}
		return r
	}
	const s, k, f = "__Host-aldap-admin-session", "__Host-aldap-admin-csrf", "__Host-aldap-admin-form"
	if id, tok := c.Session(with(s, "abc", k, "def")); id != "abc" || tok != "def" {
		t.Fatalf("%q %q", id, tok)
	}
	for name, r := range map[string]*http.Request{
		"no token":         with(s, "abc"),
		"no session":       with(k, "def"),
		"foreign alphabet": with(s, "abc.x", k, "def"),
		"too long":         with(s, strings.Repeat("a", 200), k, "def"),
		"other role":       with("__Host-aldap-portal-session", "abc", "__Host-aldap-portal-csrf", "def"),
	} {
		if id, tok := c.Session(r); id != "" || tok != "" {
			t.Errorf("%s: %q %q", name, id, tok)
		}
	}
	token := strings.Repeat("t", 43)
	r := with(f, token, k, "def")
	if !c.CheckFormToken(r, token) || c.CheckFormToken(r, token[:42]) || c.CheckFormToken(r, "") || c.CheckFormToken(with(), "") {
		t.Fatal("form token check")
	}
	if !c.CheckSessionToken(r, "def") || c.CheckSessionToken(r, "dee") || c.CheckSessionToken(with(), "") {
		t.Fatal("session token check")
	}
	// A token of the browser is reused; a short or foreign one is replaced.
	w := httptest.NewRecorder()
	if got := c.FormToken(w, r); got != token || len(w.Result().Cookies()) != 0 {
		t.Fatalf("reuse: %q", got)
	}
	w = httptest.NewRecorder()
	if got := c.FormToken(w, with(f, "short")); got == "short" || len(w.Result().Cookies()) != 1 {
		t.Fatalf("replace: %q", got)
	}
	a, b := c.FormToken(httptest.NewRecorder(), with()), c.FormToken(httptest.NewRecorder(), with())
	if a == b {
		t.Fatal("two new tokens are equal")
	}
	w = httptest.NewRecorder()
	c.ClearSession(w)
	for name, ck := range cookiesOf(w) {
		if ck.MaxAge >= 0 || ck.Value != "" {
			t.Errorf("%s is not removed: %+v", name, ck)
		}
	}
	if Pref(with(CookieLang, "uk"), CookieLang) != "uk" || Pref(with(CookieLang, "<x>"), CookieLang) != "" {
		t.Fatal("Pref")
	}
}
