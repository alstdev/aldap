package main

// Tests of stage 25c: the pages of a signed-in person in front of a
// running daemon (an authenticator application, the code of a sign-in,
// a change of the password) and the address of the user page in a
// password link.

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/totp"
	"aldap/internal/web/webtest"
)

// submitTo sends the form of a page that leads to action, with its
// hidden fields and the typed ones.
func (u *userPage) submitTo(page pageAnswer, action string, typed url.Values) pageAnswer {
	u.t.Helper()
	m := regexp.MustCompile(`(?s)<form [^>]*action="` + regexp.QuoteMeta(action) + `"[^>]*>(.*?)</form>`).FindStringSubmatch(page.body)
	if m == nil {
		u.t.Fatalf("the page has no form for %s:\n%s", action, page.body)
	}
	form := url.Values{}
	for _, h := range reHidden.FindAllStringSubmatch(m[1], -1) {
		form.Set(h[1], h[2])
	}
	for name, values := range typed {
		if !strings.Contains(m[1], `name="`+name+`"`) {
			u.t.Fatalf("the form has no field %s:\n%s", name, m[1])
		}
		form[name] = values
	}
	return u.do(http.MethodPost, action, form)
}

var reShownKey = regexp.MustCompile(`<span class="mono key-secret">([A-Z2-7 ]+)</span>`)

// TestStage25c_AppCodeAndPassword: a person connects an authenticator
// application on the user page, signs in with its code, changes the
// password, and an application signs in with the new one. The pages come
// from the web container over the running core.
func TestStage25c_AppCodeAndPassword(t *testing.T) {
	p := startPage(t, "")
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	u := openUserPage(t, p.r, p.b.web, tPageToken)
	signIn := func(password string) pageAnswer {
		t.Helper()
		return u.submit(u.get("/sign-in"), url.Values{"username": {"kate.king"}, "password": {password}})
	}
	if in := signIn(kateOwn); in.status != http.StatusSeeOther || in.location != "/" {
		t.Fatalf("sign-in: %d %q\n%s", in.status, in.location, in.body)
	}
	account := u.get("/")
	if account.status != http.StatusOK || !strings.Contains(account.body, "Not connected") || !strings.Contains(account.body, `href="/password"`) {
		t.Fatalf("the account page: %d\n%s", account.status, account.body)
	}

	// The secret is shown once: as a QR code, as an address and as a key.
	start := u.submitTo(account, "/app", nil)
	key := reShownKey.FindStringSubmatch(start.body)
	if start.status != http.StatusOK || key == nil {
		t.Fatalf("the page of the secret: %d\n%s", start.status, start.body)
	}
	for _, want := range []string{
		`<img class="qr" src="data:image/png;base64,`, `<span class="mono key-account">Example Org:kate.king</span>`,
		`href="otpauth://totp/Example%20Org:kate.king?`, "issuer=Example&#43;Org",
	} {
		if !strings.Contains(start.body, want) {
			t.Errorf("the page of the secret lacks %q", want)
		}
	}
	if strings.Contains(start.body, "ALDAP") {
		t.Error("the page names the product")
	}
	secretText := strings.ReplaceAll(key[1], " ", "")
	sec, err := totp.DecodeSecret(secretText)
	if err != nil {
		t.Fatalf("the key of the page: %v", err)
	}
	code := func() string {
		p.b.clk.add(totp.Period)
		return totp.Code(sec, totp.Step(p.b.clk.now()))
	}
	if again := u.get("/app"); again.status != http.StatusSeeOther || again.location != "/" {
		t.Fatalf("the address of the page shows something: %d %q", again.status, again.location)
	}

	// A wrong password does not connect the application and does not
	// show the secret again; the right one with a code does.
	refused := u.submit(start, url.Values{"password": {kateNew}, "otp": {code()}})
	if refused.status != http.StatusUnauthorized || strings.Contains(refused.body, key[1]) || strings.Contains(refused.body, "data:image") {
		t.Fatalf("a wrong password: %d\n%s", refused.status, refused.body)
	}
	connected := u.submit(refused, url.Values{"password": {kateOwn}, "otp": {code()}})
	if connected.status != http.StatusSeeOther || connected.location != "/?notice=connected" {
		t.Fatalf("connecting: %d %q\n%s", connected.status, connected.location, connected.body)
	}
	account = u.get(connected.location)
	if !strings.Contains(account.body, "The authenticator app is connected.") || strings.Contains(account.body, `action="/app"`) {
		t.Fatalf("the account page after connecting:\n%s", account.body)
	}
	if out := u.submit(account, nil); out.status != http.StatusSeeOther {
		t.Fatalf("sign-out: %d", out.status)
	}

	// The next sign-in asks for the code; the account opens only with it.
	if in := signIn(kateOwn); in.status != http.StatusSeeOther || in.location != "/sign-in/code" {
		t.Fatalf("sign-in with an app: %d %q\n%s", in.status, in.location, in.body)
	}
	// Every page replaces the cookie; the part it starts with stays the
	// same while the session does (SPEC §36.6).
	const cookie = "__Host-aldap-portal-session"
	session := func() string { return u.cookies[cookie][:min(22, len(u.cookies[cookie]))] }
	first := session()
	if closed := u.get("/"); closed.status != http.StatusSeeOther || closed.location != "/sign-in/code" {
		t.Fatalf("the account before the code: %d %q", closed.status, closed.location)
	}
	codePage := u.get("/sign-in/code")
	if codePage.status != http.StatusOK || !strings.Contains(codePage.body, "IT support: Help desk") {
		t.Fatalf("the page of the code: %d\n%s", codePage.status, codePage.body)
	}
	wrong := "000000"
	if now := totp.Step(p.b.clk.now()); totp.Code(sec, now) == wrong || totp.Code(sec, now+1) == wrong || totp.Code(sec, now-1) == wrong {
		wrong = "000001"
	}
	bad := u.submit(codePage, url.Values{"otp": {wrong}})
	if bad.status != http.StatusUnauthorized || first == "" || session() != first {
		t.Fatalf("a wrong code: %d\n%s", bad.status, bad.body)
	}
	before := maps.Clone(u.cookies)
	in := u.submit(bad, url.Values{"otp": {code()}})
	if in.status != http.StatusSeeOther || in.location != "/" {
		t.Fatalf("the code: %d %q\n%s", in.status, in.location, in.body)
	}
	if second := session(); second == "" || second == first {
		t.Fatal("the session of the first step opens the account")
	}
	after := u.cookies
	u.cookies = before
	if r := u.get("/"); r.status != http.StatusSeeOther || !strings.HasPrefix(r.location, "/sign-in") {
		t.Fatalf("the last cookie of the first step after the code: %d %q", r.status, r.location)
	}
	u.cookies = after

	// A change of the password asks for the current one and a code.
	change := u.get("/password")
	if change.status != http.StatusOK || !strings.Contains(change.body, `name="otp"`) || !strings.Contains(change.body, `data-rule="min_length"`) {
		t.Fatalf("the page of the change: %d\n%s", change.status, change.body)
	}
	fields := func(current, otp, password string) url.Values {
		return url.Values{"current": {current}, "otp": {otp}, "new-password": {password}, "repeat-password": {password}}
	}
	refusals := make([]string, 0, 2)
	for what, f := range map[string]url.Values{
		"a wrong current password": fields(graceOwn, code(), kateNew),
		"a wrong code":             fields(kateOwn, wrong, kateNew),
	} {
		r := u.submit(change, f)
		if r.status != http.StatusUnauthorized {
			t.Fatalf("%s: %d\n%s", what, r.status, r.body)
		}
		refusals = append(refusals, r.body)
	}
	if refusals[0] != refusals[1] {
		t.Error("a wrong password and a wrong code read differently")
	}
	short := u.submit(change, fields(kateOwn, code(), "short"))
	if short.status != http.StatusUnprocessableEntity || !strings.Contains(short.body, `data-rule="min_length" data-limit="15" data-state="bad"`) {
		t.Fatalf("a password the policy refuses: %d\n%s", short.status, short.body)
	}
	saved := u.submit(short, fields(kateOwn, code(), kateNew))
	if saved.status != http.StatusSeeOther || saved.location != "/sign-in?notice=saved" || u.cookies["__Host-aldap-portal-session"] != "" {
		t.Fatalf("saving: %d %q\n%s", saved.status, saved.location, saved.body)
	}
	if after := u.get("/"); after.status != http.StatusSeeOther || after.location != "/sign-in" {
		t.Fatalf("the account after the change: %d %q", after.status, after.location)
	}
	// The new password signs in, with a code; the old one signs no
	// application in. (A sign-in on the page with the old password would
	// be the fifth refusal of this test, and the core would lock the
	// account for a while.)
	if in := signIn(kateNew); in.status != http.StatusSeeOther || in.location != "/sign-in/code" {
		t.Fatalf("the new password: %d %q", in.status, in.location)
	}
	// The profile of the test asks applications for the password alone.
	if err := p.r.userBind(t, "kate.king@test.aldap", kateNew); err != nil {
		t.Fatalf("LDAP bind with the new password: %v", err)
	}
	if err := p.r.userBind(t, "kate.king@test.aldap", kateOwn); err == nil {
		t.Fatal("the old password still signs the application in")
	}

	// «Sign in with another account» ends the half-open session.
	another := u.submitTo(u.get("/sign-in/code"), "/sign-out", nil)
	if another.status != http.StatusSeeOther || another.location != "/sign-in" || u.cookies["__Host-aldap-portal-session"] != "" {
		t.Fatalf("another account: %d %q", another.status, another.location)
	}

	// Neither the web container nor the daemon wrote a secret down.
	secrets := map[string]string{"password": kateOwn, "new password": kateNew, "key": secretText, "key in groups": key[1], "token": tPageToken}
	for name, secret := range secrets {
		if strings.Contains(u.logs.String(), secret) {
			t.Errorf("the log of the web container holds the %s", name)
		}
	}
	p.b.noWebSecrets(t, kateOwn, kateNew, secretText, key[1], tPageToken)
}

// TestStage25c_LinkAddress: with the address of the user page in the
// configuration a created link is a full address; a person opens it, the
// script takes the code from it, and the new password signs an
// application in. Without the key the answer holds the code alone.
func TestStage25c_LinkAddress(t *testing.T) {
	p := startPageWith(t, "", "base_url = \"https://password.example.org\"\n")
	var link api.UserLink
	status, body := p.do(t, http.MethodPost, "users/grace.green/link", p.rescue(t), nil, &link)
	want(t, "link", status, body, http.StatusOK, "")
	if link.Code == "" || link.URL != tPageOrigin+"/set-password#"+link.Code {
		t.Fatalf("the address of the link: %q", link.URL)
	}
	// The address is given by the management API too.
	second, err := p.ctl.UserLinkAs(context.Background(), "kate.king", "test", config.RoleAdmin)
	if err != nil || second.URL != tPageOrigin+"/set-password#"+second.Code {
		t.Fatalf("the management API: %q, %v", second.URL, err)
	}

	u := openUserPage(t, p.r, p.b.web, tPageToken)
	target, err := url.Parse(link.URL)
	if err != nil {
		t.Fatal(err)
	}
	// A browser sends the address without the part after "#".
	first := u.get(target.Path)
	if first.status != http.StatusOK {
		t.Fatalf("the page of the link: %d", first.status)
	}
	got := webtest.RunScript(t, u.script(), []webtest.ScriptCase{{HTML: first.body, URL: target.Path + "#" + target.Fragment,
		Steps: []webtest.Step{{"get", "#c", "value"}, {"location"}}}})[0]
	if got[0] != link.Code || got[1] != "/set-password" {
		t.Fatalf("the code of the link: field %q, address %q", got[0], got[1])
	}
	next := u.submit(first, url.Values{"username": {"grace.green"}, "code": {got[0].(string)}})
	saved := u.submit(next, url.Values{"new-password": {graceOwn}, "repeat-password": {graceOwn}})
	if saved.status != http.StatusSeeOther || saved.location != "/sign-in?notice=saved" {
		t.Fatalf("the new password: %d %q\n%s", saved.status, saved.location, saved.body)
	}
	if err := p.r.userBind(t, "grace.green@test.aldap", graceOwn); err != nil {
		t.Fatalf("LDAP bind with the password set by the link: %v", err)
	}
	// The address holds the code, so it is a secret like the code.
	p.b.noWebSecrets(t, link.Code, second.Code, link.URL, graceOwn)

	// Without the key: the code alone.
	plain := startPage(t, "")
	l, err := plain.ctl.UserLinkAs(context.Background(), "grace.green", "test", config.RoleAdmin)
	if err != nil || l.Code == "" || l.URL != "" {
		t.Fatalf("a link without the address of the page: %+v, %v", l.URL, err)
	}
}

func TestPortalLinkURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ base, code, want string }{
		{"", "7KQ4-M2XD-9TPA", ""},
		{"https://users.example.org", "7KQ4-M2XD-9TPA", "https://users.example.org/set-password#7KQ4-M2XD-9TPA"},
		{"https://users.example.org:8443", "7KQ4-M2XD-9TPA", "https://users.example.org:8443/set-password#7KQ4-M2XD-9TPA"},
	} {
		if got := portalLinkURL(tc.base, tc.code); got != tc.want {
			t.Errorf("%q: %q", tc.base, got)
		}
	}
}

// TestUserIssuer: the entry of a user in the authenticator application
// is named by the organization and never by the product.
func TestUserIssuer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ org, issuer, uri string }{
		{"Example Org", "Example Org", "otpauth://totp/Example%20Org:j.smith?"},
		{"  Example:  Org\n", "Example Org", "otpauth://totp/Example%20Org:j.smith?"},
		{"", "", "otpauth://totp/j.smith?"},
		{" : ", "", "otpauth://totp/j.smith?"},
	} {
		issuer := userIssuer(tc.org)
		uri := totp.KeyURI(issuer, "j.smith", "JBSWY3DPEHPK3PXP")
		if issuer != tc.issuer || !strings.HasPrefix(uri, tc.uri) || strings.Contains(uri, "ALDAP") {
			t.Errorf("%q: issuer %q, address %q", tc.org, issuer, uri)
		}
		if (issuer == "") == strings.Contains(uri, "issuer=") {
			t.Errorf("%q: the issuer parameter of %q", tc.org, uri)
		}
	}
}
