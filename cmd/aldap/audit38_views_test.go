package main

// This file: what the calls of the console show to each role and to an
// administrator without the permission of the server (SPEC §33.3, §42.1).

import (
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/webapi"
)

// viewCalls are the paths of the GET calls of the console that need no
// permission of the server, with the names of a test in their segments;
// a path of one record of a log or a file is left out.
func viewCalls(names *strings.Replacer) []string {
	var out []string
	for _, r := range webapi.Routes() {
		if r.App != webapi.AppAdmin || r.Method != http.MethodGet || r.Permit {
			continue
		}
		if p := names.Replace(strings.TrimPrefix(r.Path, "/v1/web/admin/")); !strings.Contains(p, "{") {
			out = append(out, p)
		}
	}
	return out
}

var askedFilter = regexp.MustCompile(`"filter_norm":"[^"]*"`)

// absent reports the values of a call that a session must not see: name
// of the value by text.
func (p *panelRun) absent(t *testing.T, l webapi.Login, call string, values map[string]string) (status int, raw string) {
	t.Helper()
	status, raw = p.do(t, http.MethodGet, call, l, nil, nil)
	// The filter of a search is what the client asked for.
	raw = askedFilter.ReplaceAllString(raw, "")
	for v, what := range values {
		if strings.Contains(raw, v) {
			t.Errorf("GET %s shows the role %s the %s (%s)", call, l.Role, what, v)
		}
	}
	return status, raw
}

// trapSetup is an application with every kind of value that only the
// permission of the server shows, some in the file and some set in the
// console, and the events of a client that touched a trap.
func trapSetup(t *testing.T, mode string) (*levelRun, map[string]string) {
	t.Helper()
	const trap, trap2 = "h.petrenko@test.aldap", "svc-old-backup@test.aldap"
	rec := filepath.Join(t.TempDir(), "path-of-recording.jsonl")
	l := startLevels(t, mode, "", "honeytokens = [\""+trap+"\"]\n[profile.app.proxy_protocol]\nenabled = false\ntrusted_cidrs = [\"203.0.113.77/32\"]\n"+
		"[profile.app.ratelimit]\nallow_cidrs = [\"198.51.100.77/32\"]\nallow_accounts = [\"without-limits\"]\n[profile.app.record]\nfile = \""+rec+"\"\n")
	l.approve(t, "profile.app.honeytokens", `["`+trap2+`"]`)
	status, raw := ipcCall(t, l.sock, http.MethodPost, "/v1/requests/revoke-all", nil, nil)
	want(t, "revoke", status, raw, http.StatusOK, "")
	status, raw = l.do(t, http.MethodPost, "apps/app/test", l.em,
		api.TestRequest{Base: "ou=app,dc=aldap", Filter: "(userPrincipalName=" + trap2 + ")", Attrs: []string{"mail"}}, nil)
	want(t, "test of the application", status, raw, http.StatusOK, "")
	waitFor(t, func() bool {
		return len(l.events(events.Honeytoken, nil)) > 0 && len(l.events(events.ConfigChanged, nil)) > 0
	})
	return l, map[string]string{trap: "trap account of the file", trap2: "trap account of the admin panel", `"` + events.Honeytoken + `"`: "sign of a trap",
		"203.0.113.77": "trusted proxy", "198.51.100.77": "address without limits", "without-limits": "account without limits",
		"path-of-recording": "path of the recording", l.r.caDir: "path of the CA", filepath.Dir(l.r.path): "path of the configuration"}
}

// TestAudit38_ViewsWithoutPermit: without the permission of the server no
// role sees the traps, the networks, the accounts without limits and the
// paths of the server; the roles below admin see nothing of the
// applications but their names.
func TestAudit38_ViewsWithoutPermit(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			l, hidden := trapSetup(t, mode)
			sessions := []webapi.Login{l.em}
			if mode == "proxy" {
				sessions = append(sessions, l.signedInAD(t, "grace.green", config.RoleViewer))
			}
			for _, s := range sessions {
				ok := 0
				for _, call := range viewCalls(strings.NewReplacer("{profile}", "app", "{account}", "alice.adams", "{name}", "mail")) {
					if status, _ := l.absent(t, s, call, hidden); status == http.StatusOK {
						ok++
					}
				}
				if ok < 8 {
					t.Errorf("the role %s: %d calls answered", s.Role, ok)
				}
			}
		})
	}
}

// signedInAD connects the 2FA of an account of the test directory and
// signs it in.
func (p *panelRun) signedInAD(t *testing.T, who, role string) webapi.Login {
	t.Helper()
	p.connect2FA(t, who)
	status, l := p.signIn(t, who, who+"-pass")
	if status != http.StatusOK || l.Role != role {
		t.Fatalf("sign-in of %s: %d role %q", who, status, l.Role)
	}
	return l
}

// adminOnly are the calls the roles below admin do not make.
var adminOnly = []string{"apps", "apps/app", "apps/app/toml", "logins", "admins", "admins/lost", "settings", "guard", "indicators", "breached", "guides",
	"console/app-form", "sync/app/held", "dir/import", "privacy/planned", "privacy/compliance"}

// TestAudit38_StandaloneViews: in the own directory the roles viewer and
// operator see the people with the history of their entries (SPEC §42.11)
// and nothing of the server, of the import and of the administrators; the
// role operator sees who has no 2FA.
func TestAudit38_StandaloneViews(t *testing.T) {
	p, ids := audit38Own(t)
	if _, err := p.r.d.state.vault.dir.DeleteUser(ids["gone"], nil, "ann"); err != nil {
		t.Fatal(err)
	}
	hidden := map[string]string{"ldap://127.0.0.1": "address of the source server", "DC=test,DC=aldap": "base DN of the source", "capture_until": "end of keeping passwords",
		`"moved"`: "mark of a moved user", "(objectClass=": "filter of the source", "CN=svc-aldap": "reader of the source", "console_password": "state of the admin panel password",
		"panel_role": "role in the admin panel", `"data"`: "raw data of an event", "listen": "address of an application", tClientDN: "technical login"}
	names := strings.NewReplacer("{account}", "eve", "{profile}", "app", "{name}", "payAccount", "dir/users/{id}", "dir/users/"+ids["eve"], "dir/groups/{id}", "dir/groups/"+ids["admins"])
	for who, role := range map[string]string{"vera": config.RoleViewer, "oleg": config.RoleOperator} {
		l := p.signedIn(t, who, role)
		for _, call := range viewCalls(names) {
			switch call {
			case "dir/entries":
				call += "?parent=" + ids["people"]
			case "dir/fields":
				call += "?kind=user"
			}
			p.absent(t, l, call, hidden)
		}
		for _, call := range adminOnly {
			if status, raw := p.do(t, http.MethodGet, call, l, nil, nil); status != http.StatusForbidden || !strings.Contains(raw, `"forbidden"`) {
				t.Errorf("%s: GET %s: %d %s", role, call, status, raw)
			}
		}
		// The history of the entry and the time of the deletion are for
		// every role; the log of actions with personal data is not.
		status, raw := p.do(t, http.MethodGet, "dir/users/"+ids["eve"], l, nil, nil)
		if status != http.StatusOK || !strings.Contains(raw, `"history":[{`) || !strings.Contains(raw, `"by":"test"`) || !strings.Contains(raw, "1990-02-03") {
			t.Errorf("%s: the card of a person: %d %.400s", role, status, raw)
		}
		status, raw = p.do(t, http.MethodGet, "dir/entries?parent="+ids["people"]+"&show=marked", l, nil, nil)
		if status != http.StatusOK || !strings.Contains(raw, `"name":"gone"`) || !strings.Contains(raw, `"deleted":"`) {
			t.Errorf("%s: the entries marked for deletion: %d %.400s", role, status, raw)
		}
		if status, raw = p.do(t, http.MethodGet, "users/eve/log", l, nil, nil); status != http.StatusForbidden {
			t.Errorf("%s: the log of actions with personal data: %d %.200s", role, status, raw)
		}
		status, raw = p.do(t, http.MethodGet, "users?filter=no_totp", l, nil, nil)
		if weak := role == config.RoleOperator; weak != (status != http.StatusForbidden) {
			t.Errorf("%s: the filter of accounts without 2FA: %d %.200s", role, status, raw)
		}
	}
}

// TestAudit38_WeakPoints: the role viewer does not see who has no 2FA and
// whose password is known; the role operator does, but for the accounts
// with a role in the console (SPEC §42.1).
func TestAudit38_WeakPoints(t *testing.T) {
	p, _ := audit38Own(t)
	viewer, operator := p.signedIn(t, "vera", config.RoleViewer), p.signedIn(t, "oleg", config.RoleOperator)
	weak := map[string]string{`"totp"`: "state of the 2FA", "no_totp": "mark without 2FA", "totp_link": "link for 2FA", "breached": "mark of a known password"}
	for _, call := range []string{"users", "users/eve", "overview", "passwords/expiry"} {
		p.absent(t, viewer, call, weak)
	}
	for call, want := range map[string]bool{"users/eve": true, "users/ann": false, "users/vera": false} {
		status, raw := p.do(t, http.MethodGet, call, operator, nil, nil)
		if status != http.StatusOK || strings.Contains(raw, `"totp":`) != want || strings.Contains(raw, `"restricted":true`) == want {
			t.Errorf("GET %s to the role operator: %d %.600s", call, status, raw)
		}
	}
	if status, raw := p.do(t, http.MethodGet, "passwords/expiry?breached=1", viewer, nil, nil); status != http.StatusForbidden {
		t.Errorf("the known passwords to the role viewer: %d %.200s", status, raw)
	}
}

// TestAudit38_EventsByRole: the roles below admin get the events about
// people, without the console and the technical logins, and as many as they
// ask for; a selection of events about the server is refused.
func TestAudit38_EventsByRole(t *testing.T) {
	p, _ := audit38Own(t)
	l := p.signedIn(t, "vera", config.RoleViewer)
	bus := p.r.d.state.bus
	for i := range 5 {
		bus.Emit(events.Event{Event: events.BindOK, Profile: "app", Account: tClientDN, ClientIP: "192.0.2.7", Data: map[string]any{"bind_kind": "client"}})
		bus.Emit(events.Event{Event: events.WebLoginOK, Account: "ann", ClientIP: "192.0.2.7", Data: map[string]any{"app": webapi.AppAdmin}})
		bus.Emit(events.Event{Event: events.ConfigReload, Data: map[string]any{"errors": []string{"server_only"}}})
		// An address each: the history joins equal sign-ins of an hour.
		bus.Emit(events.Event{Event: events.BindOK, Profile: "app", Account: "eve", ClientIP: fmt.Sprintf("192.0.2.%d", 10+i), Data: map[string]any{"bind_kind": "user", "server_only": i}})
	}
	// The history reads the bus in the background; the sign-in it waits for
	// is the last event, so the others are in it by then.
	eventually(t, "five sign-ins in the history", func() bool {
		_, raw := p.do(t, http.MethodGet, "sign-ins?limit=50", l, nil, nil)
		return strings.Count(raw, `"account":"eve"`) == 5
	})
	for _, call := range []string{"events?tail=true&limit=5", "sign-ins?limit=5"} {
		status, raw := p.do(t, http.MethodGet, call, l, nil, nil)
		if status != http.StatusOK || strings.Count(raw, `"account":"eve"`) != 5 || strings.Contains(raw, "server_only") || strings.Contains(raw, tClientDN) || strings.Contains(raw, `"ann"`) {
			t.Errorf("GET %s: %d %s", call, status, raw)
		}
	}
	for types, status := range map[string]int{events.ConfigReload: http.StatusForbidden, events.PasswordBreached: http.StatusForbidden, events.BindOK + "," + events.ConfigReload: http.StatusOK} {
		if got, raw := p.do(t, http.MethodGet, "events?types="+types, l, nil, nil); got != status {
			t.Errorf("events of %s: %d %.200s, want %d", types, got, raw, status)
		}
	}
	bus.Flush() // a refusal reaches the log after the answer
	if n := len(p.events(events.AdminDenied, func(r events.Record) bool { return fmt.Sprint(r.Data["action"]) == "GET events" })); n != 2 {
		t.Errorf("%d refusals recorded, want 2", n)
	}
}
