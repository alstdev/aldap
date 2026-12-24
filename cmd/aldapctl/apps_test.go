package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/vdir"
)

// appAPI is a stand-in for /v1/profiles/{name}, its people and
// /v1/apps/logins. It answers with the types of internal/api, so the
// views of the CLI decode what the daemon sends.
type appAPI struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []recorded
	logins []api.TechLogin
}

var appSince = time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)

func appSample() api.ProfileView {
	last := time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC)
	people := 52
	return api.ProfileView{
		ProfileInfo: api.ProfileInfo{Name: "wiki", Mode: "local", Transport: "ldaps", Listen: []string{":6363"}, VirtualBase: "dc=aldap", Cache: "replica"},
		Title:       "Wiki",
		Settings: []api.Setting{
			{Key: "listen", Value: `[":6363"]`, Origin: api.OriginFile},
			{Key: "client_bind.password", Value: `"***"`, Origin: api.OriginEnvironment},
		},
		Selection: api.Selection{
			Searches:         []vdir.SelectionSearch{{Base: "OU=Staff,DC=example,DC=org", Filter: "(&(objectClass=user)(memberOf=CN=Wiki,OU=Groups,DC=example,DC=org))"}},
			Groups:           []string{"CN=Wiki,OU=Groups,DC=example,DC=org"},
			Nested:           true,
			DisabledExcluded: true,
		},
		Fields: []api.FieldRule{{Name: "uid", From: "sAMAccountName"}, {Name: "mail"}, {Name: "phone", Mask: "+380*****##"}},
		TechLogin: &api.TechLogin{Profile: "wiki", Title: "Wiki", DN: "cn=wiki,ou=apps,dc=aldap", Origin: api.OriginFile, LastLogin: &last, Failures: 2, Since: appSince,
			Addresses: []api.AddressFailures{{Address: "192.0.2.34", Failures: 2, Last: last}}},
		People: &people,

		RepeatedCodes: &api.RepeatedCodes{Refusals: 4, People: 2, Last: last},
	}
}

func newAppAPI(t *testing.T) *appAPI {
	t.Helper()
	a := &appAPI{logins: []api.TechLogin{
		*appSample().TechLogin,
		{Profile: "crm", DN: "cn=crm,ou=apps,dc=aldap", Origin: api.OriginEnvironment, Failures: 3, Since: appSince},
	}}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.reqs = append(a.reqs, recorded{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), ""})
		logins := a.logins
		a.mu.Unlock()
		send := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/profiles/wiki":
			send(appSample())
		case "GET /v1/profiles/wiki/users":
			page := api.PeoplePage{Total: 52, Page: 2, PerPage: 50, People: []api.Person{
				{Account: "ann.lee", Key: "0000000000000000000000000000000a", DN: "CN=Ann Lee,OU=Staff,DC=example,DC=org", Access: "ok", Via: api.ViaGroup, ViaDN: "CN=Wiki,OU=Groups,DC=example,DC=org",
					Fields: []api.UserField{{Name: "displayName", Values: []string{"Ann Lee"}}, {Name: "mail", Values: []string{"ann.lee@example.org"}}}},
				{Account: "bob.ray", Key: "0000000000000000000000000000000b", DN: "CN=Bob Ray,OU=Staff,DC=example,DC=org", Access: "disabled", Blocked: true, NoTOTP: true, Via: api.ViaFilter},
			}}
			if r.URL.Query().Get("q") == "nobody" {
				page = api.PeoplePage{Total: 0, Page: 1, PerPage: 50, People: []api.Person{}}
			}
			send(page)
		case "GET /v1/profiles/plain/users":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"profile is not a replica (cache.mode)","code":"not_replica"}`))
		case "GET /v1/apps/logins":
			send(logins)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"profile \"nope\": not found","code":"not_found"}`))
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *appAPI) run(t *testing.T, args ...string) cliResult {
	t.Helper()
	return runApp(t, "", false, append([]string{"--url", a.srv.URL, "--token-file", tokenFile(t)}, args...)...)
}

// TestProfileShow: who the application includes, the rules of its
// fields, its technical login and every key with its origin; a secret
// stays masked.
func TestProfileShow(t *testing.T) {
	t.Parallel()
	a := newAppAPI(t)
	r := a.run(t, "profile", "show", "wiki")
	if r.code != 0 {
		t.Fatalf("profile show: %+v", r)
	}
	for _, want := range []string{
		"title", "Wiki", "people", "52",
		"OU=Staff,DC=example,DC=org", "(&(objectClass=user)(memberOf=CN=Wiki,OU=Groups,DC=example,DC=org))",
		"in every group", "nested groups", "left out",
		"cn=wiki,ou=apps,dc=aldap", "2026-12-12T09:30:00Z", "refused, last day",
		"FIELD", "sAMAccountName", "+380*****##",
		"KEY", "client_bind.password", `"***"`, "environment",
		"used 2FA codes", "4 refused right after a sign-in from the same address, people: 2, last 2026-12-12T09:30:00Z",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("profile show lacks %q:\n%s", want, r.stdout)
		}
	}
	if r := a.run(t, "profile", "show", "wiki", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"tech_login"`) || !strings.Contains(r.stdout, `"origin": "environment"`) {
		t.Fatalf("profile show --json: %+v", r)
	}
	if r := a.run(t, "profile", "show", "nope"); r.code != exitError || !strings.Contains(r.stderr, "not_found") {
		t.Fatalf("unknown profile: %+v", r)
	}
	if r := a.run(t, "profile", "show"); r.code != exitUsage {
		t.Fatalf("without a name: %+v", r)
	}
}

// TestProfileShow_NoCopyNoLogin: a profile without a copy and without a
// technical login says so.
func TestProfileShow_NoCopyNoLogin(t *testing.T) {
	t.Parallel()
	v := appSample()
	v.People, v.TechLogin = nil, nil
	rows := map[string]string{}
	for _, r := range appRows(appView{profileView: profileView{Name: v.Name, Mode: v.Mode, Cache: "none"}}) {
		rows[r[0]] = r[1]
	}
	if _, ok := rows["used 2FA codes"]; ok || rows["people"] != "- (no copy of the directory)" || rows["technical login"] != "-" || rows["disabled accounts"] != "included" {
		t.Errorf("rows: %v", rows)
	}
}

// TestProfileUsers: a page of people with how each is included and the
// fields of user_fields; the search and the page go to the server; the
// key of an account is not printed.
func TestProfileUsers(t *testing.T) {
	t.Parallel()
	a := newAppAPI(t)
	r := a.run(t, "profile", "users", "wiki", "--search", "ann lee", "--page", "2")
	if r.code != 0 {
		t.Fatalf("profile users: %+v", r)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "ACCOUNT") || !strings.Contains(lines[0], "WITHOUT 2FA") || !strings.Contains(lines[0], "INCLUDED BY") {
		t.Fatalf("profile users: %q", r.stdout)
	}
	if !strings.Contains(lines[1], "ann.lee") || !strings.Contains(lines[1], "group CN=Wiki,OU=Groups,DC=example,DC=org") || !strings.Contains(lines[1], "displayName=Ann Lee, mail=ann.lee@example.org") {
		t.Errorf("ann: %q", lines[1])
	}
	if f := strings.Fields(lines[2]); len(f) != 6 || f[0] != "bob.ray" || f[1] != "disabled" || f[2] != "yes" || f[3] != "yes" || f[4] != "filter" || f[5] != "-" {
		t.Errorf("bob: %q", lines[2])
	}
	if lines[3] != "51–52 of 52, page 2 of 2" {
		t.Errorf("footer: %q", lines[3])
	}
	if strings.Contains(r.stdout, "0000000000") {
		t.Error("the list prints the key of an account")
	}
	a.mu.Lock()
	q := a.reqs[len(a.reqs)-1].query
	a.mu.Unlock()
	if q != "page=2&q=ann+lee" {
		t.Errorf("query = %q", q)
	}
	if r := a.run(t, "profile", "users", "wiki", "--search", "nobody"); r.code != 0 || !strings.HasPrefix(r.stdout, "nobody on this page matches") {
		t.Fatalf("no match: %+v", r)
	}
	if r := a.run(t, "profile", "users", "wiki", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"via": "group"`) {
		t.Fatalf("profile users --json: %+v", r)
	}
	if r := a.run(t, "profile", "users", "plain"); r.code != exitError || !strings.Contains(r.stderr, "not_replica") {
		t.Fatalf("without a copy: %+v", r)
	}
	if r := a.run(t, "profile", "users", "wiki", "--page", "-1"); r.code != exitUsage {
		t.Fatalf("negative page: %+v", r)
	}
}

// TestAppLogins: the technical logins with their origin, the last
// sign-in and the refused sign-ins; never a password.
func TestAppLogins(t *testing.T) {
	t.Parallel()
	a := newAppAPI(t)
	r := a.run(t, "app", "logins")
	if r.code != 0 {
		t.Fatalf("app logins: %+v", r)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "APPLICATION") {
		t.Fatalf("app logins: %q", r.stdout)
	}
	if !strings.HasPrefix(lines[1], "wiki (Wiki)") || !strings.Contains(lines[1], "cn=wiki,ou=apps,dc=aldap") || !strings.Contains(lines[1], "2026-12-12T09:30:00Z") || !strings.HasSuffix(lines[1], "2") {
		t.Errorf("wiki: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "crm ") || !strings.Contains(lines[2], "environment") || !strings.Contains(lines[2], "none since 2026-12-12T08:00:00Z") || !strings.HasSuffix(lines[2], "3") {
		t.Errorf("crm: %q", lines[2])
	}
	if lines[3] != "wiki: 2 refused from 192.0.2.34, the last 2026-12-12T09:30:00Z" {
		t.Errorf("addresses: %q", lines[3])
	}
	if lines[4] != "recorded since 2026-12-12T08:00:00Z; the password is never shown" {
		t.Errorf("footer: %q", lines[4])
	}
	if r := a.run(t, "app", "logins", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"failures_day": 3`) || strings.Contains(r.stdout, "password") {
		t.Fatalf("app logins --json: %+v", r)
	}
	a.mu.Lock()
	a.logins = nil
	a.mu.Unlock()
	if r := a.run(t, "app", "logins"); r.code != 0 || r.stdout != "no application has a technical login\n" {
		t.Fatalf("no logins: %+v", r)
	}
}
