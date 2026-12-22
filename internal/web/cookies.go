package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
)

// Names of the cookies that keep the language and the theme.
const (
	CookieLang  = "__Host-aldap-lang"
	CookieTheme = "__Host-aldap-theme"
	// prefMaxAge keeps a preference for a year.
	prefMaxAge = 365 * 24 * 60 * 60
)

// maxTokenLen bounds a cookie value that is passed on.
const maxTokenLen = 128

// Cookies reads and writes the cookies of one role (admin or portal).
// Every cookie has the __Host- prefix, Secure and HttpOnly: a script
// never reads it and another host never sets it (SPEC §20.3).
type Cookies struct {
	session, csrf, form string
}

// NewCookies names the cookies of a role.
func NewCookies(role string) Cookies {
	p := "__Host-aldap-" + role + "-"
	return Cookies{session: p + "session", csrf: p + "csrf", form: p + "form"}
}

// SessionName is the name of the session cookie.
func (c Cookies) SessionName() string { return c.session }

// Session returns the session of the request and its token; empty
// strings when the browser has none.
func (c Cookies) Session(r *http.Request) (id, csrf string) {
	id, csrf = token(r, c.session), token(r, c.csrf)
	if id == "" || csrf == "" {
		return "", ""
	}
	return id, csrf
}

// SetSession stores a new session. The cookies end with the browser
// session; the core ends the session itself by its own clock.
func (c Cookies) SetSession(w http.ResponseWriter, id, csrf string) {
	setCookie(w, c.session, id, 0, false)
	setCookie(w, c.csrf, csrf, 0, false)
}

// SetSessionID replaces the session cookie after the core extended the
// session (SPEC §33.7, §36.6); the CSRF token stays, so open forms keep
// working.
func (c Cookies) SetSessionID(w http.ResponseWriter, id string) {
	setCookie(w, c.session, id, 0, false)
}

// ClearSession removes the session from the browser.
func (c Cookies) ClearSession(w http.ResponseWriter) {
	setCookie(w, c.session, "", -1, false)
	setCookie(w, c.csrf, "", -1, false)
}

// FormToken returns the token of the forms that work without a session
// (sign-in, language and theme), creating it when the browser has none.
// The form repeats it in a hidden field: another site can neither read
// the cookie nor set one with the __Host- prefix.
func (c Cookies) FormToken(w http.ResponseWriter, r *http.Request) string {
	if t := token(r, c.form); len(t) >= 43 {
		return t
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	t := base64.RawURLEncoding.EncodeToString(b)
	setCookie(w, c.form, t, 0, false)
	return t
}

// CheckFormToken compares the hidden field of a form with the cookie.
func (c Cookies) CheckFormToken(r *http.Request, presented string) bool {
	return equalToken(token(r, c.form), presented)
}

// CheckSessionToken compares the hidden field of a form with the token
// of the session; the core checks the same token again.
func (c Cookies) CheckSessionToken(r *http.Request, presented string) bool {
	return equalToken(token(r, c.csrf), presented)
}

func equalToken(want, got string) bool {
	return want != "" && len(want) == len(got) && subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// Pref reads a preference cookie (CookieLang, CookieTheme).
func Pref(r *http.Request, name string) string { return token(r, name) }

// SetPref stores a preference. SameSite is Lax, so a link from another
// site opens the page in the chosen language and theme.
func SetPref(w http.ResponseWriter, name, value string) {
	setCookie(w, name, value, prefMaxAge, true)
}

// token returns a cookie value made only of the characters of a
// base64url token; anything else counts as absent.
func token(r *http.Request, name string) string {
	ck, err := r.Cookie(name)
	if err != nil || ck.Value == "" || len(ck.Value) > maxTokenLen {
		return ""
	}
	for i := 0; i < len(ck.Value); i++ {
		b := ck.Value[i]
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '-' && b != '_' {
			return ""
		}
	}
	return ck.Value
}

// setCookie writes a cookie with SameSite=Strict, or Lax for a
// preference. It takes the place of a cookie of the same name the answer
// has already: a page that extends the session may end it later.
func setCookie(w http.ResponseWriter, name, value string, maxAge int, lax bool) {
	ck := &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if lax {
		ck.SameSite = http.SameSiteLaxMode
	}
	if set := w.Header()["Set-Cookie"]; len(set) != 0 {
		w.Header()["Set-Cookie"] = slices.DeleteFunc(set, func(v string) bool { return strings.HasPrefix(v, name+"=") })
	}
	http.SetCookie(w, ck)
}
