package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// userAPI is a stand-in for the /v1/users endpoints.
type userAPI struct {
	srv   *httptest.Server
	mu    sync.Mutex
	reqs  []recorded
	empty bool
}

const (
	userAlice = `{"account":"alice.adams","key":"0000000000000000000000000000000a","dn":"CN=Alice Adams,OU=Office,DC=example,DC=org","upn":"alice.adams@example.org","profiles":["app","mail"],"access":"ok","blocked":false,"own_password":true,"totp":true,"link":{"purpose":"password","by":"ipc","created":"2026-10-23T11:45:00Z","expires":"2026-10-23T12:15:00Z"}}`
	userCarol = `{"account":"carol.clark","key":"0000000000000000000000000000000c","dn":"CN=Carol Clark,OU=Office,DC=example,DC=org","profiles":["app"],"access":"disabled","expires":"2026-12-31T00:00:00Z","blocked":true,"own_password":false,"totp":false,"totp_link":{"purpose":"totp","by":"ipc","created":"2026-10-23T11:45:00Z","expires":"2026-10-23T12:16:00Z"}}`
)

// The administrators of the console: alice signs in with a console
// password and an app connected with a link; carol has an app connected
// on the user page only and a valid console link.
const (
	adminAlice = `{"account":"alice.adams","key":"0000000000000000000000000000000a","role":"admin","access":"ok","blocked":false,"totp":true,"totp_origin":"link","console_password":"2026-10-01T09:00:00Z","console_password_applies":true,"last_console":"2026-12-14T09:12:00Z"}`
	lostDan    = `{"account":"dan.davis","key":"0000000000000000000000000000000d","role":"operator","group":"CN=Managers,DC=example,DC=org","state":"active","since":"2026-12-02T10:00:00Z","checked":"2026-12-02T10:05:00Z","deletes":"2027-01-01T10:00:00Z"}`
	adminCarol = `{"account":"carol.clark","key":"0000000000000000000000000000000c","role":"viewer","access":"disabled","blocked":true,"totp":true,"totp_origin":"self","console_password_applies":true,"link":{"purpose":"console","by":"alice.adams","created":"2026-10-23T11:45:00Z","expires":"2026-10-23T12:15:00Z"}}`
)

// The passwords of applications of alice: a generated one for mail, used,
// and her own for vpn, never used, which the profile no longer takes.
const appPasswordsAlice = `[{"profile":"mail","title":"Mail","kind":"generated","set":"2026-12-01T10:00:00Z","last":"2026-12-14T09:12:00Z","unused":false},` +
	`{"profile":"vpn","title":"vpn","kind":"own","set":"2026-12-02T10:00:00Z","unused":true}]`

func newUserAPI(t *testing.T) *userAPI {
	t.Helper()
	a := &userAPI{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.reqs = append(a.reqs, recorded{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), string(body)})
		empty := a.empty
		a.mu.Unlock()
		if strings.Contains(r.URL.Path, "nobody") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"account \"nobody\": not found","code":"not_found"}`)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/users":
			if empty {
				_, _ = io.WriteString(w, `[]`)
				return
			}
			_, _ = io.WriteString(w, "["+userAlice+","+userCarol+"]")
		case "GET /v1/users/alice.adams":
			_, _ = io.WriteString(w, userAlice)
		case "GET /v1/users/carol.clark":
			_, _ = io.WriteString(w, userCarol)
		case `POST /v1/users/TEST\alice.adams/link`:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"account":"alice.adams","code":"0123-4567-89AB","purpose":"password","expires":"2026-10-23T12:30:00Z"}`)
		case "POST /v1/users/carol.clark/link":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"account":"carol.clark","code":"0123-4567-89AB","purpose":"password","expires":"2026-10-23T12:30:00Z","url":"https://password.example.org/set-password#0123-4567-89AB"}`)
		case "GET /v1/admins":
			if empty {
				_, _ = io.WriteString(w, `[]`)
				return
			}
			_, _ = io.WriteString(w, `[`+adminAlice+`,`+adminCarol+`]`)
		case "GET /v1/admins/lost":
			if empty {
				_, _ = io.WriteString(w, `[]`)
				return
			}
			_, _ = io.WriteString(w, `[`+lostDan+`]`)
		case "POST /v1/users/alice.adams/totp-link":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"account":"alice.adams","code":"0123-4567-89AB","purpose":"totp","expires":"2026-10-23T12:30:00Z","url":"https://password.example.org/connect-app#0123-4567-89AB"}`)
		case "DELETE /v1/users/alice.adams/totp", "DELETE /v1/users/alice.adams/password", "DELETE /v1/users/alice.adams/link", "DELETE /v1/users/alice.adams/totp-link":
			w.WriteHeader(http.StatusNoContent)
		case "GET /v1/users/alice.adams/app-passwords":
			_, _ = io.WriteString(w, appPasswordsAlice)
		case "GET /v1/users/carol.clark/app-passwords":
			_, _ = io.WriteString(w, `[]`)
		case "DELETE /v1/users/alice.adams/app-passwords/mail", "DELETE /v1/users/alice.adams/app-passwords/web mail/eu":
			w.WriteHeader(http.StatusNoContent)
		case "DELETE /v1/users/alice.adams/app-passwords/wiki":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"password of the application \"wiki\" of \"alice.adams\": not found","code":"not_found"}`)
		case "DELETE /v1/users/alice.adams/app-passwords":
			_, _ = io.WriteString(w, `{"revoked":2}`)
		case "POST /v1/users/alice.adams/require-change":
			w.WriteHeader(http.StatusNoContent)
		case "POST /v1/users/carol.clark/require-change":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"admin panel password of \"carol.clark\": not found","code":"not_found"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *userAPI) run(t *testing.T, args ...string) cliResult {
	t.Helper()
	return runApp(t, "", false, append([]string{"--url", a.srv.URL, "--token-file", tokenFile(t)}, args...)...)
}

func TestUserCommands_ListShow(t *testing.T) {
	a := newUserAPI(t)
	r := a.run(t, "user", "list")
	if r.code != 0 {
		t.Fatalf("list: %+v", r)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "ACCOUNT") {
		t.Fatalf("list: %q", r.stdout)
	}
	if f := strings.Fields(lines[1]); len(f) != 7 || f[0] != "alice.adams" || f[1] != "ok" || f[2] != "no" || f[3] != "yes" || f[4] != "yes" || !strings.HasPrefix(f[5], "2026-10-23") || f[6] != "app,mail" {
		t.Fatalf("alice: %q", lines[1])
	}
	if f := strings.Fields(lines[2]); len(f) != 7 || f[0] != "carol.clark" || f[1] != "disabled" || f[2] != "yes" || f[3] != "no" || f[5] != "-" {
		t.Fatalf("carol: %q", lines[2])
	}
	if r := a.run(t, "user", "list", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"own_password": true`) {
		t.Fatalf("list --json: %+v", r)
	}
	r = a.run(t, "user", "show", "alice.adams")
	for _, want := range []string{"alice.adams@example.org", "CN=Alice Adams,OU=Office,DC=example,DC=org", "app, mail", "valid until", "created by ipc"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("show: %q is missing in %q", want, r.stdout)
		}
	}
	r = a.run(t, "user", "show", "carol.clark")
	if r.code != 0 || !strings.Contains(r.stdout, "2FA link") || !strings.Contains(r.stdout, "12:16") || !strings.Contains(r.stdout, "disabled") || !strings.Contains(r.stdout, "expires") || !strings.Contains(r.stdout, "2026-12-31") {
		t.Fatalf("show carol: %+v", r)
	}
	if r := a.run(t, "user", "show", "carol.clark", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"access": "disabled"`) {
		t.Fatalf("show --json: %+v", r)
	}
	if r := a.run(t, "user", "show", "nobody"); r.code != 1 || !strings.Contains(r.stderr, "not found") {
		t.Fatalf("show of an unknown account: %+v", r)
	}
	if r := a.run(t, "user", "show"); r.code != 2 {
		t.Fatalf("show without an account: %+v", r)
	}
	a.mu.Lock()
	a.empty = true
	a.mu.Unlock()
	if r := a.run(t, "user", "list"); r.code != 0 || !strings.HasPrefix(r.stdout, "no accounts") {
		t.Fatalf("empty list: %+v", r)
	}
}

// TestUserCommands_LinkAndReset: both change something, so both ask; the
// code is printed once, on standard output only.
func TestUserCommands_LinkAndReset(t *testing.T) {
	a := newUserAPI(t)
	if r := a.run(t, "user", "link", `TEST\alice.adams`); r.code != 3 || strings.Contains(r.stdout+r.stderr, "0123-4567-89AB") {
		t.Fatalf("link without --yes: %+v", r)
	}
	r := a.run(t, "user", "link", `TEST\alice.adams`, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "code for alice.adams: 0123-4567-89AB\n") || !strings.Contains(r.stdout, "valid until") || strings.Contains(r.stderr, "0123") {
		t.Fatalf("link: %+v", r)
	}
	if strings.Contains(r.stdout, "link:") {
		t.Fatalf("a link without an address prints one: %+v", r)
	}
	// A daemon that knows the address of the user page gives the link
	// as a full address too.
	r = a.run(t, "user", "link", "carol.clark", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "code for carol.clark: 0123-4567-89AB\nlink: https://password.example.org/set-password#0123-4567-89AB\n") || strings.Contains(r.stderr, "0123") {
		t.Fatalf("link with an address: %+v", r)
	}
	if r := a.run(t, "user", "link", "nobody", "--yes"); r.code != 1 {
		t.Fatalf("link of an unknown account: %+v", r)
	}
	if r := a.run(t, "user", "totp-reset", "alice.adams"); r.code != 3 {
		t.Fatalf("reset without --yes: %+v", r)
	}
	if r := a.run(t, "user", "totp-reset", "alice.adams", "--yes"); r.code != 0 || r.stdout != "2FA of alice.adams disconnected\n" {
		t.Fatalf("reset: %+v", r)
	}
	if r := a.run(t, "user", "totp-reset", "nobody", "--yes"); r.code != 1 {
		t.Fatalf("reset of an unknown account: %+v", r)
	}
	if r := a.run(t, "user", "password-remove", "alice.adams"); r.code != 3 {
		t.Fatalf("removal without --yes: %+v", r)
	}
	if r := a.run(t, "user", "password-remove", "alice.adams", "--yes"); r.code != 0 || r.stdout != "Insigno password of alice.adams removed\n" {
		t.Fatalf("removal: %+v", r)
	}
	if r := a.run(t, "user", "password-remove", "nobody", "--yes"); r.code != 1 {
		t.Fatalf("removal for an unknown account: %+v", r)
	}
	if r := a.run(t, "user", "link-revoke", "alice.adams"); r.code != 3 {
		t.Fatalf("revoke without --yes: %+v", r)
	}
	if r := a.run(t, "user", "link-revoke", "alice.adams", "--yes"); r.code != 0 || r.stdout != "link code of alice.adams revoked\n" {
		t.Fatalf("revoke: %+v", r)
	}
	if r := a.run(t, "user", "link-revoke", "nobody", "--yes"); r.code != 1 {
		t.Fatalf("revoke of an unknown account: %+v", r)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var changed []string
	for _, q := range a.reqs {
		if q.method != http.MethodGet {
			changed = append(changed, q.method+" "+q.path)
		}
	}
	want := []string{`POST /v1/users/TEST%5Calice.adams/link`, "POST /v1/users/carol.clark/link", "POST /v1/users/nobody/link", "DELETE /v1/users/alice.adams/totp", "DELETE /v1/users/nobody/totp",
		"DELETE /v1/users/alice.adams/password", "DELETE /v1/users/nobody/password",
		"DELETE /v1/users/alice.adams/link", "DELETE /v1/users/nobody/link"}
	if strings.Join(changed, "|") != strings.Join(want, "|") {
		t.Fatalf("requests: %v", changed)
	}
}

// TestUserCommands_TOTPLink: the link for connecting 2FA is created and
// canceled after a confirmation; its code goes to standard output only.
func TestUserCommands_TOTPLink(t *testing.T) {
	a := newUserAPI(t)
	for _, cmd := range []string{"totp-link", "totp-link-revoke"} {
		if r := a.run(t, "user", cmd, "alice.adams"); r.code != 3 || strings.Contains(r.stdout+r.stderr, "0123-4567-89AB") {
			t.Fatalf("%s without --yes: %+v", cmd, r)
		}
		if r := a.run(t, "user", cmd, "nobody", "--yes"); r.code != 1 {
			t.Fatalf("%s of an unknown account: %+v", cmd, r)
		}
		if r := a.run(t, "user", cmd); r.code != 2 {
			t.Fatalf("%s without an account: %+v", cmd, r)
		}
	}
	r := a.run(t, "user", "totp-link", "alice.adams", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "code for alice.adams: 0123-4567-89AB\nlink: https://password.example.org/connect-app#0123-4567-89AB\n") || strings.Contains(r.stderr, "0123") {
		t.Fatalf("link: %+v", r)
	}
	if r := a.run(t, "user", "totp-link-revoke", "alice.adams", "--yes"); r.code != 0 || !strings.Contains(r.stdout, "alice.adams revoked") {
		t.Fatalf("revoke: %+v", r)
	}
}

// TestUserCommands_AppPasswords: the list says which application, how and
// when each password was set and last used; a revocation names one
// profile or --all, never neither or both, and asks first.
func TestUserCommands_AppPasswords(t *testing.T) {
	a := newUserAPI(t)
	r := a.run(t, "user", "app-passwords", "alice.adams")
	if r.code != 0 {
		t.Fatalf("app-passwords: %+v", r)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "PROFILE") || !strings.Contains(lines[0], "APPLICATION") || !strings.Contains(lines[0], "LAST SIGN-IN") || !strings.HasSuffix(lines[0], "UNUSED") {
		t.Fatalf("app-passwords: %q", r.stdout)
	}
	if f := strings.Fields(lines[1]); strings.Join(f, " ") != "mail Mail generated 2026-12-01T10:00:00Z 2026-12-14T09:12:00Z no" {
		t.Errorf("mail: %q", lines[1])
	}
	if f := strings.Fields(lines[2]); strings.Join(f, " ") != "vpn vpn own 2026-12-02T10:00:00Z - yes" {
		t.Errorf("vpn: %q", lines[2])
	}
	if !strings.HasPrefix(lines[3], "unused: the application no longer takes a password of its own") {
		t.Errorf("no note on unused: %q", lines[3])
	}
	if r := a.run(t, "user", "app-passwords", "alice.adams", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"unused": true`) || !strings.Contains(r.stdout, `"last": "2026-12-14T09:12:00Z"`) {
		t.Fatalf("app-passwords --json: %+v", r)
	}
	if r := a.run(t, "user", "app-passwords", "carol.clark"); r.code != 0 || r.stdout != "carol.clark has no passwords of applications\n" {
		t.Fatalf("empty list: %+v", r)
	}
	if r := a.run(t, "user", "app-passwords", "carol.clark", "--json"); r.code != 0 || strings.TrimSpace(r.stdout) != "[]" {
		t.Fatalf("empty list --json: %+v", r)
	}
	if r := a.run(t, "user", "app-passwords", "nobody"); r.code != 1 || !strings.Contains(r.stderr, "not found") {
		t.Fatalf("app-passwords of an unknown account: %+v", r)
	}

	for _, c := range []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"no_account", []string{"user", "app-passwords"}, exitUsage, "", "usage: aldapctl user app-passwords <account>"},
		{"list_all", []string{"user", "app-passwords", "alice.adams", "--all"}, exitUsage, "", "flag --all does not apply"},
		{"neither", []string{"user", "app-password-revoke", "alice.adams", "--yes"}, exitUsage, "", "give a profile or --all, one of them"},
		{"both", []string{"user", "app-password-revoke", "alice.adams", "mail", "--all", "--yes"}, exitUsage, "", "give a profile or --all, one of them"},
		{"blank", []string{"user", "app-password-revoke", "alice.adams", " ", "--yes"}, exitUsage, "", "the profile is empty"},
		{"too_many", []string{"user", "app-password-revoke", "alice.adams", "mail", "vpn", "--yes"}, exitUsage, "", "usage: aldapctl user app-password-revoke <account> [<profile>] [--all] [--yes]"},
		{"one_unconfirmed", []string{"user", "app-password-revoke", "alice.adams", "mail"}, exitAborted, "", "revoke the password of the application mail of alice.adams: not confirmed"},
		{"all_unconfirmed", []string{"user", "app-password-revoke", "alice.adams", "--all"}, exitAborted, "", "revoke the passwords of all applications of alice.adams: not confirmed"},
		{"one", []string{"user", "app-password-revoke", "alice.adams", "mail", "--yes"}, exitOK, "password of the application mail of alice.adams revoked\n", ""},
		{"all", []string{"user", "app-password-revoke", "alice.adams", "--all", "--yes"}, exitOK, "passwords of the applications of alice.adams revoked: 2\n", ""},
		{"not_found", []string{"user", "app-password-revoke", "alice.adams", "wiki", "--yes"}, exitError, "", `password of the application "wiki" of "alice.adams": not found (not_found, HTTP 404)`},
		{"escaped", []string{"user", "app-password-revoke", "alice.adams", "web mail/eu", "-y"}, exitOK, "password of the application web mail/eu of alice.adams revoked\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := a.run(t, c.args...)
			if r.code != c.code || r.stdout != c.stdout || !strings.Contains(r.stderr, c.stderr) {
				t.Errorf("%+v", r)
			}
		})
	}
	// On a terminal the question names what is revoked; n sends nothing.
	r = runApp(t, "n\n", true, "--url", a.srv.URL, "--token-file", tokenFile(t), "user", "app-password-revoke", "alice.adams", "--all")
	if r.code != exitAborted || !strings.Contains(r.stderr, "Revoke the passwords of all applications of alice.adams? [y/N]") {
		t.Fatalf("answered n: %+v", r)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	var changed []string
	for _, q := range a.reqs {
		if q.method != http.MethodGet {
			changed = append(changed, q.method+" "+q.path)
		}
	}
	want := []string{"DELETE /v1/users/alice.adams/app-passwords/mail", "DELETE /v1/users/alice.adams/app-passwords", "DELETE /v1/users/alice.adams/app-passwords/wiki",
		"DELETE /v1/users/alice.adams/app-passwords/web%20mail%2Feu"}
	if strings.Join(changed, "|") != strings.Join(want, "|") {
		t.Fatalf("requests: %v", changed)
	}
}

// TestAdmins_List: the administrators with their console sign-in; no
// key of an account and no secret is printed.
func TestAdmins_List(t *testing.T) {
	a := newUserAPI(t)
	r := a.run(t, "admins")
	if r.code != 0 {
		t.Fatalf("admins: %+v", r)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "ACCOUNT") || !strings.Contains(lines[0], "ADMIN PANEL PASSWORD") {
		t.Fatalf("admins: %q", r.stdout)
	}
	if f := strings.Fields(lines[1]); len(f) != 9 || f[0] != "alice.adams" || f[1] != "admin" || f[2] != "ok" || f[3] != "no" || f[4] != "set" || !strings.HasPrefix(f[5], "2026-10-01") || f[6] != "link" || f[7] != "-" ||
		!strings.HasPrefix(f[8], "2026-12-14") {
		t.Fatalf("alice: %q", lines[1])
	}
	if f := strings.Fields(lines[2]); len(f) != 8 || f[0] != "carol.clark" || f[3] != "yes" || f[4] != "no" || f[5] != "self" || !strings.HasPrefix(f[6], "2026-10-23") || f[7] != "-" {
		t.Fatalf("carol: %q", lines[2])
	}
	if strings.Contains(r.stdout, "0000000000") {
		t.Error("the list prints the key of an account")
	}
	if r := a.run(t, "admins", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"totp_origin": "self"`) {
		t.Fatalf("admins --json: %+v", r)
	}
	a.mu.Lock()
	a.empty = true
	a.mu.Unlock()
	if r := a.run(t, "admins"); r.code != 0 || !strings.HasPrefix(r.stdout, "no administrators") {
		t.Fatalf("empty list: %+v", r)
	}
}

// TestAdmins_Lost: the accounts that lost their role, with what the
// directory tells and when their data are deleted; no key is printed.
func TestAdmins_Lost(t *testing.T) {
	a := newUserAPI(t)
	r := a.run(t, "admins", "lost")
	if r.code != 0 {
		t.Fatalf("admins lost: %+v", r)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "ACCOUNT") || !strings.Contains(lines[0], "DATA DELETED") {
		t.Fatalf("admins lost: %q", r.stdout)
	}
	if !strings.Contains(lines[1], "dan.davis") || !strings.Contains(lines[1], "left the group") || !strings.Contains(lines[1], "2027-01-01") ||
		strings.Contains(r.stdout, "000000000") {
		t.Fatalf("dan: %q", lines[1])
	}
	if r := a.run(t, "admins", "lost", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"state": "active"`) {
		t.Fatalf("admins lost --json: %+v", r)
	}
	a.mu.Lock()
	a.empty = true
	a.mu.Unlock()
	if r := a.run(t, "admins", "lost"); r.code != 0 || !strings.HasPrefix(r.stdout, "no account lost") {
		t.Fatalf("empty list: %+v", r)
	}
}

// TestUserCommands_RequireChange: aldapctl user require-change asks for a
// new password of one kind, the application by its profile; a kind and a
// profile that do not go together never reach the API (SPEC §31.9).
func TestUserCommands_RequireChange(t *testing.T) {
	a := newUserAPI(t)
	for _, c := range []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"few", []string{"user", "require-change", "alice.adams", "--yes"}, exitUsage, "", "usage: aldapctl user require-change <account> <main|console|app> [<profile>]"},
		{"kind", []string{"user", "require-change", "alice.adams", "ldap", "--yes"}, exitUsage, "", "the kind of password is main, console or app"},
		{"app_without_profile", []string{"user", "require-change", "alice.adams", "app", "--yes"}, exitUsage, "", "app needs the profile of the application"},
		{"app_blank_profile", []string{"user", "require-change", "alice.adams", "app", " ", "--yes"}, exitUsage, "", "app needs the profile of the application"},
		{"main_with_profile", []string{"user", "require-change", "alice.adams", "main", "mail", "--yes"}, exitUsage, "", "a profile goes with app only"},
		{"unconfirmed", []string{"user", "require-change", "alice.adams", "main"}, exitAborted, "", "require a change of the main password of alice.adams; it stops working for anything but the change: not confirmed"},
		{"main", []string{"user", "require-change", "alice.adams", "main", "--yes"}, exitOK, "a change of the main password of alice.adams is required\n", ""},
		{"console", []string{"user", "require-change", "alice.adams", "console", "--yes"}, exitOK, "a change of the admin panel password of alice.adams is required\n", ""},
		{"app", []string{"user", "require-change", "alice.adams", "app", "mail", "--yes"}, exitOK,
			"a change of the password of the application mail of alice.adams is required\n", ""},
		{"not_found", []string{"user", "require-change", "carol.clark", "console", "--yes"}, exitError, "", `admin panel password of "carol.clark": not found (not_found, HTTP 404)`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := a.run(t, c.args...)
			if r.code != c.code || r.stdout != c.stdout || !strings.Contains(r.stderr, c.stderr) {
				t.Errorf("%+v", r)
			}
		})
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var sent []string
	for _, q := range a.reqs {
		if q.method != http.MethodGet {
			sent = append(sent, q.method+" "+q.path+" "+q.body)
		}
	}
	want := []string{
		`POST /v1/users/alice.adams/require-change {"kind":"main"}`,
		`POST /v1/users/alice.adams/require-change {"kind":"console"}`,
		`POST /v1/users/alice.adams/require-change {"kind":"app","profile":"mail"}`,
		`POST /v1/users/carol.clark/require-change {"kind":"console"}`,
	}
	if strings.Join(sent, "|") != strings.Join(want, "|") {
		t.Fatalf("requests: %v", sent)
	}
}
