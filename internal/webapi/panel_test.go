package webapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/vault"
)

// roleRule is the lowest role and the sensitivity of an action.
type roleRule struct {
	min       string
	sensitive bool
}

// spec211 is the table of SPEC §21.1 written out for every call that
// changes state. Viewing is open to every role.
var spec211 = map[string]roleRule{
	"DELETE locks/{target}/{key}": {operator, false},
	// Cancel a request to confirm a sign-in (SPEC §36.3).
	"POST approvals/{id}/cancel":   {operator, false},
	"POST users/{account}/block":   {operator, true},
	"DELETE users/{account}/block": {operator, true},
	"POST users/{account}/link":    {operator, true},
	"DELETE users/{account}/link":  {operator, true},
	"DELETE users/{account}/totp":  {operator, true},
	// Remove the own password (SPEC §35.7).
	"DELETE users/{account}/password": {admin, true},
	// The links for connecting 2FA (SPEC §35.4).
	"POST users/{account}/totp-link":   {operator, true},
	"DELETE users/{account}/totp-link": {operator, true},
	// The passwords of applications (SPEC §31.5).
	"DELETE users/{account}/app-passwords":           {operator, true},
	"DELETE users/{account}/app-passwords/{profile}": {operator, true},
	// Require a change of a password (SPEC §31.9).
	"POST users/{account}/require-change": {operator, true},
	// Give back after a lock for inactivity (SPEC §34.4).
	"POST users/{account}/restore-access": {operator, true},
	"POST sync/{profile}/held":            {admin, true},
	"POST held-names":                     {admin, true},
	"POST admins/lost":                    {admin, true},
	"PUT settings":                        {admin, true},
	"PUT apps/{profile}/transition":       {admin, true},
	"DELETE apps/{profile}/transition":    {admin, true},
	"POST admins/{account}/link":          {admin, true},
	// Not in the table of SPEC §21.1: «Check now» binds the service
	// account again (docs/DECISIONS.md, «Roles of the console actions of
	// Stage 31e»).
	"POST upstreams/check": {admin, false},
	// Not in the table of SPEC §21.1: «Download now» of the lists of
	// breached passwords (docs/DECISIONS.md, «Lists of breached passwords
	// by link: details (Stage 32c)»).
	"POST breached/update": {admin, false},
	// The actions of the CLI the console does too (SPEC §29.9; the same
	// record).
	"POST locks":               {operator, true},
	"POST lockdown":            {admin, true},
	"POST apps/{profile}/sync": {operator, false},
	"POST baseline/learn":      {admin, true},
	// Not in the table of SPEC §21.1: a search as a client of an
	// application reads the data of people (docs/DECISIONS.md, «Pages of
	// the applications»).
	"POST apps/{profile}/test": {admin, false},
	// Not in the table of SPEC §21.1: every change of an application of
	// the console is for the role admin with a fresh code (SPEC §32.11);
	// closing the notice of the values that do not apply is for the role
	// admin.
	"POST apps":                    {admin, true},
	"PUT apps/{profile}":           {admin, true},
	"DELETE apps/{profile}":        {admin, true},
	"PUT apps/{profile}/console":   {admin, true},
	"POST apps/{profile}/password": {admin, true},
	"POST console/notice/close":    {admin, false},
	"POST console/notice/reset":    {admin, false},
	// Not in the table of SPEC §21.1: the actions of level 2 on the
	// service and the console links (SPEC §33.3).
	"DELETE admins/{account}/link": {admin, true},
	"POST reload":                  {admin, true},
	"POST store/backup":            {admin, true},
	// The check of the log of actions with personal data reads it and
	// changes nothing (SPEC §42.4).
	"POST log-check": {admin, false},
}

// concrete fills the {name} segments of a route.
func concrete(path string) string {
	return strings.NewReplacer("{account}", "dan", "{profile}", "app", "{target}", "ip", "{key}", "203.0.113.9").Replace(strings.TrimPrefix(path, adminPrefix))
}

// bodyOf returns a valid body of a call that changes state.
func bodyOf(e *env, rt Route) any {
	switch {
	case strings.HasSuffix(rt.Path, "/block") && rt.Method == http.MethodPost:
		return BlockRequest{Reason: "left the company"}
	case strings.HasSuffix(rt.Path, "/transition") && rt.Method == http.MethodPut:
		until := e.clk.now().Add(24 * time.Hour)
		return TransitionRequest{Until: &until}
	case strings.HasSuffix(rt.Path, "/held"):
		return HeldDecision{Decision: api.DecisionApprove}
	case strings.HasSuffix(rt.Path, "/admins/lost"):
		return api.LossConfirm{Keys: []string{"k-lost"}}
	case strings.HasSuffix(rt.Path, "/held-names"):
		return NameDecision{As: api.NameSame, Names: []api.NamePair{{Key: "k2", Former: "k1"}}}
	case rt.Path == adminPrefix+"locks" && rt.Method == http.MethodPost:
		return LockRequest{Target: TargetIP, Key: "203.0.113.9", Duration: "1h"}
	case rt.Path == adminPrefix+"lockdown" && rt.Method == http.MethodPost:
		return LockdownRequest{State: "on"}
	case strings.HasSuffix(rt.Path, "baseline/learn"):
		return LearnRequest{Duration: "2h"}
	case strings.HasSuffix(rt.Path, "/test"):
		return api.TestRequest{Filter: "(uid=dan)"}
	case strings.HasSuffix(rt.Path, "settings"):
		ttl := int64(7200)
		return SettingsRequest{LinkTTLS: &ttl}
	case strings.HasSuffix(rt.Path, "notice/close"), strings.HasSuffix(rt.Path, "notice/reset"):
		return NoticeCloseRequest{Fingerprint: "0123456789abcdef"}
	case rt.Path == adminPrefix+"apps" && rt.Method == http.MethodPost:
		return AppRequest{Name: "helpdesk", Title: "Help desk"}
	case strings.HasSuffix(rt.Path, "/console") && rt.Method == http.MethodPut:
		title := "Wiki"
		return EditRequest{Title: &title}
	case rt.Path == adminPrefix+"apps/{profile}" && rt.Method == http.MethodPut:
		return AppRequest{Title: "Help desk"}
	}
	return nil
}

// panelRoutes lists the calls of the pages: those that name a role.
func panelRoutes() []Route {
	var out []Route
	for _, rt := range Routes() {
		// The own directory and personal data have tests of their own;
		// the log of actions with personal data is for the role admin
		// (SPEC §27.6, TestRouteTable_UserLog); the own console sign-in is
		// no action on others (TestRouteTable_ConsoleAccount); an action
		// of level 3 needs the permission of the server (service_test.go);
		// the export of sign-ins asks for a code every time
		// (TestSigninExport_Code); the explanations of the console closed
		// by the administrator change nothing but what this administrator
		// sees (TestRouteTable_Guides).
		if rt.MinRole != "" && !strings.HasPrefix(rt.Path, adminPrefix+"dir/") && !rt.Privacy && rt.Path != adminPrefix+"users/{account}/log" &&
			rt.Path != adminPrefix+"sign-ins/export" &&
			!ownConsoleRoutes[rt.Path] && !permitRoutes[rt.Path] && !strings.HasPrefix(rt.Path, adminPrefix+"guides") && !isDraftRoute(rt) && !rt.Permit {
			out = append(out, rt)
		}
	}
	return out
}

// permitRoutes are the request for the permission of the server and the
// views of level 3: the role admin and the permission (SPEC §33.3,
// §33.4; TestRouteTable_Permit, requests_test.go).
var permitRoutes = map[string]bool{adminPrefix + "requests": true, adminPrefix + "config": true}

// isDraftRoute reports a call of the draft (drafts_test.go).
func isDraftRoute(rt Route) bool {
	_, ok := draftRoutes[draftRoute(rt)]
	return ok
}

// TestRouteTable_Permit: a request for the permission is for the role
// admin, signed by the browser and not sensitive; a view of level 3 is
// for the role admin with the permission.
func TestRouteTable_Permit(t *testing.T) {
	n := 0
	for _, rt := range Routes() {
		if !permitRoutes[rt.Path] {
			continue
		}
		n++
		if rt.MinRole != admin || !rt.Session || rt.Sensitive || rt.App != AppAdmin || rt.Permit != (rt.Method == http.MethodGet) {
			t.Errorf("%+v", rt)
		}
	}
	if n != 2 {
		t.Errorf("%d routes of the permission", n)
	}
}

// ownConsoleRoutes are the calls of the own console sign-in and of the own
// sessions of the console.
var ownConsoleRoutes = map[string]bool{adminPrefix + "account": true, adminPrefix + "account/password": true, ownSessionsEnd: true}

const ownSessionsEnd = adminPrefix + "account/sessions/end"

// TestRouteTable_ConsoleAccount: every role reads its own console sign-in
// and changes its console password; the change asks for the current
// password and a code in its body, not for a fresh code of the session
// (SPEC §32.2). The end of its own sessions asks for a fresh code (SPEC
// §42.14).
func TestRouteTable_ConsoleAccount(t *testing.T) {
	n := 0
	for _, rt := range Routes() {
		if ownConsoleRoutes[rt.Path] {
			n++
			if rt.MinRole != viewer || !rt.Session || rt.Sensitive != (rt.Path == ownSessionsEnd) || rt.App != AppAdmin {
				t.Errorf("%+v", rt)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d routes of the own admin panel sign-in", n)
	}
}

// TestRouteTable_Guides: the explanations stand on the pages of the role
// admin (SPEC §42.1); closing one changes nothing else, so neither a fresh
// code nor the permission of the server is asked (SPEC §33.10).
func TestRouteTable_Guides(t *testing.T) {
	var got []string
	for _, rt := range Routes() {
		if strings.HasPrefix(rt.Path, adminPrefix+"guides") {
			got = append(got, rt.Method+" "+strings.TrimPrefix(rt.Path, adminPrefix))
			if rt.MinRole != admin || !rt.Session || rt.Sensitive || rt.Permit || rt.App != AppAdmin {
				t.Errorf("%+v", rt)
			}
		}
	}
	if !slices.Equal(got, []string{"GET guides", "POST guides/{name}/seen"}) {
		t.Errorf("routes of the explanations: %v", got)
	}
}

// TestRouteTable_UserLog: the section «Log of actions with personal data»
// of the user card is for the role admin only (TESTING 239).
func TestRouteTable_UserLog(t *testing.T) {
	n := 0
	for _, rt := range Routes() {
		if rt.Path == adminPrefix+"users/{account}/log" {
			n++
			if rt.Method != http.MethodGet || rt.MinRole != admin || !rt.Session || rt.Sensitive {
				t.Errorf("%+v", rt)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d routes of the log", n)
	}
}

// serverViews are the readings about the server: the role admin alone
// makes them (SPEC §42.1). Every role makes the others.
var serverViews = map[string]bool{"GET guard": true, "GET indicators": true, "GET apps": true, "GET apps/{profile}": true, "GET apps/{profile}/toml": true,
	"GET logins": true, "GET console/app-form": true, "GET admins": true, "GET admins/lost": true, "GET settings": true, "GET breached": true,
	"GET sync/{profile}/held": true, "GET held-names": true, "GET log-check": true}

// TestRouteTable_SPEC211 pins the roles and the sensitive actions of the
// route table to the table of SPEC §21.1.
func TestRouteTable_SPEC211(t *testing.T) {
	seen := map[string]bool{}
	for _, rt := range panelRoutes() {
		name := rt.Method + " " + strings.TrimPrefix(rt.Path, adminPrefix)
		if rt.Method == http.MethodGet {
			want := viewer
			if serverViews[name] {
				want = admin
			}
			if rt.MinRole != want || rt.Sensitive {
				t.Errorf("%s: viewing: role %s sensitive %v, want role %s without a fresh code", name, rt.MinRole, rt.Sensitive, want)
			}
			continue
		}
		want, ok := spec211[name]
		if !ok {
			t.Errorf("%s changes state but is not in the table of SPEC §21.1", name)
			continue
		}
		seen[name] = true
		if rt.MinRole != want.min || rt.Sensitive != want.sensitive {
			t.Errorf("%s: role %s sensitive %v, want %s %v", name, rt.MinRole, rt.Sensitive, want.min, want.sensitive)
		}
	}
	for name := range spec211 {
		if !seen[name] {
			t.Errorf("%s of SPEC §21.1 has no route", name)
		}
	}
	// Every call of the panel but the sign-in form itself needs a session.
	open := []string{"info", "login", "link/check", "link/password", "link/app/start", "link/app/confirm"}
	for _, rt := range Routes() {
		if rt.App == AppAdmin && !rt.Session && !slices.Contains(open, strings.TrimPrefix(rt.Path, adminPrefix)) {
			t.Errorf("%s %s is open without a session", rt.Method, rt.Path)
		}
	}
}

// TestRoles_EveryAction is scenario 87: every action of SPEC §21.1 for
// every role, and the fresh 2FA code of a sensitive action after
// step_up_after. Every action that changed state is audited.
func TestRoles_EveryAction(t *testing.T) {
	p := &fakePanel{keys: []string{"vault.link.ttl"}}
	// The lists of breached passwords exist with own passwords only.
	e, dir := dirEnv(t, withPanel(p), withMode("vault"))
	secrets := map[string][]byte{}
	sessions := map[string]Login{}
	names := map[string]string{}
	for _, role := range []string{viewer, operator, admin} {
		a := &fakeAdmin{key: "k-" + role, name: "the-" + role, role: role, secret: []byte("2fa-secret-of-" + role + "-0123")[:20], enrolled: true}
		dir.add(a)
		secrets[role], sessions[role], names[role] = a.secret, e.sessionOf(a), a.name
	}
	// The emergency administrator has the role admin.
	sessions[KindEmergency], names[KindEmergency] = e.login(), rescueUser
	rank := func(who string) int {
		if who == KindEmergency {
			return roleRank[admin]
		}
		return roleRank[who]
	}
	actions := func() []events.Event {
		var out []events.Event
		for _, ev := range e.ev.all() {
			if ev.Event == events.AdminAction {
				out = append(out, ev)
			}
		}
		return out
	}
	routes := panelRoutes()
	if len(routes) < 20 {
		t.Fatalf("only %d calls of the admin panel", len(routes))
	}
	run := func(phase string, fresh bool) {
		for _, rt := range routes {
			for who, l := range sessions {
				name := fmt.Sprintf("%s: %s %s as %s", phase, rt.Method, rt.Path, who)
				p.reset()
				audited := len(actions())
				r := e.as(l, rt.Method, concrete(rt.Path), bodyOf(e, rt))
				ran := len(p.noted()) > 0
				switch {
				case rank(who) < roleRank[rt.MinRole]:
					if r.status != http.StatusForbidden || r.code() != "forbidden" || ran {
						t.Errorf("%s: %d %s (ran %v), want forbidden", name, r.status, r.code(), ran)
					}
				case rt.Sensitive && !fresh:
					if r.status != http.StatusForbidden || r.code() != "step_up_required" || ran {
						t.Errorf("%s: %d %s (ran %v), want step_up_required", name, r.status, r.code(), ran)
					}
				default:
					if (r.status != http.StatusOK && r.status != http.StatusCreated && r.status != http.StatusAccepted && r.status != http.StatusNoContent) || !ran {
						t.Errorf("%s: %d %s (ran %v)", name, r.status, r.body, ran)
					}
					got := actions()[audited:]
					if rt.Method == http.MethodGet {
						if len(got) != 0 {
							t.Errorf("%s: viewing was audited as an action", name)
						}
						continue
					}
					role := who
					if who == KindEmergency {
						role = admin
					}
					if len(got) != 1 || got[0].Data["by"] != names[who] || got[0].Data["role"] != role || got[0].ClientIP != browserIP || got[0].Data["action"] == "" {
						t.Errorf("%s: admin_action %+v", name, got)
					}
					continue
				}
				if n := len(actions()); n != audited {
					t.Errorf("%s: a refused action was audited", name)
				}
			}
		}
	}
	run("fresh sign-in", true)
	e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
	run("after step_up_after", false)
	// A fresh code of each account opens its sensitive actions again.
	for who, l := range sessions {
		code := e.code()
		if who != KindEmergency {
			code = e.codeOf(secrets[who])
		}
		if r := e.as(l, "POST", "step-up", StepUpRequest{Code: code}); r.status != http.StatusOK {
			t.Fatalf("step-up as %s: %d %s", who, r.status, r.body)
		}
	}
	run("after a fresh code", true)
	if n := e.ev.count(events.SettingsChanged, ""); n == 0 {
		t.Error("settings_changed was never reported")
	}
}

// TestPanel_Requests covers what the calls accept and pass on.
func TestPanel_Requests(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	for _, tc := range []struct {
		name, method, path string
		body               any
		status             int
	}{
		{"unknown filter", "GET", "users?filter=everyone", nil, http.StatusBadRequest},
		{"page zero", "GET", "users?page=0", nil, http.StatusBadRequest},
		{"per_page too large", "GET", "users?per_page=201", nil, http.StatusBadRequest},
		{"per_page not a number", "GET", "users?per_page=x", nil, http.StatusBadRequest},
		{"q too long", "GET", "users?q=" + strings.Repeat("a", maxQueryLen+1), nil, http.StatusBadRequest},
		{"block without a reason", "POST", "users/dan/block", BlockRequest{Reason: "  "}, http.StatusBadRequest},
		{"block with a long reason", "POST", "users/dan/block", BlockRequest{Reason: strings.Repeat("r", maxReasonLen+1)}, http.StatusBadRequest},
		{"block until the past", "POST", "users/dan/block", BlockRequest{Reason: "x", Until: ptrTime(e.clk.now().Add(-time.Minute))}, http.StatusBadRequest},
		{"block with an unknown field", "POST", "users/dan/block", map[string]any{"reason": "x", "account": "eve"}, http.StatusBadRequest},
		{"unlock of an unknown target", "DELETE", "locks/host/x", nil, http.StatusBadRequest},
		{"unlock in an unknown scope", "DELETE", "locks/account/x?scope=sub", nil, http.StatusBadRequest},
		{"unlock in an application without a profile", "DELETE", "locks/account/x?scope=app", nil, http.StatusBadRequest},
		{"unlock with a profile and no scope", "DELETE", "locks/account/x?profile=chat", nil, http.StatusBadRequest},
		{"unlock in all with a profile", "DELETE", "locks/account/x?scope=all&profile=chat", nil, http.StatusBadRequest},
		{"unlock with a long profile", "DELETE", "locks/account/x?scope=app&profile=" + strings.Repeat("p", maxParamLen+1), nil, http.StatusBadRequest},
		{"events after", "GET", "events?after=x", nil, http.StatusBadRequest},
		{"sign-ins address", "GET", "sign-ins?address=x", nil, http.StatusBadRequest},
		{"sign-ins since a number", "GET", "sign-ins?since=12", nil, http.StatusBadRequest},
		{"sign-ins result", "GET", "sign-ins?result=maybe", nil, http.StatusBadRequest},
		{"sign-ins limit", "GET", "sign-ins?limit=1001", nil, http.StatusBadRequest},
		{"sign-ins long account", "GET", "sign-ins?account=" + strings.Repeat("a", 257), nil, http.StatusBadRequest},
		{"events limit", "GET", "events?limit=1001", nil, http.StatusBadRequest},
		{"events tail", "GET", "events?tail=yes", nil, http.StatusBadRequest},
		{"events types", "GET", "events?types=" + strings.Repeat("a,", maxEventTypes+1), nil, http.StatusBadRequest},
		{"transition without a time", "PUT", "apps/app/transition", TransitionRequest{}, http.StatusBadRequest},
		{"unknown decision", "POST", "sync/app/held", HeldDecision{Decision: "maybe"}, http.StatusBadRequest},
		{"long snapshot id", "POST", "sync/app/held", HeldDecision{Decision: api.DecisionReject, ID: strings.Repeat("i", 65)}, http.StatusBadRequest},
		{"empty account", "GET", "users/", nil, http.StatusNotFound},
		{"long account", "GET", "users/" + strings.Repeat("a", maxParamLen+1), nil, http.StatusNotFound},
		{"one segment too many", "GET", "users/dan/block/x", nil, http.StatusNotFound},
		{"wrong method", "PATCH", "users/dan/block", nil, http.StatusMethodNotAllowed},
	} {
		p.reset()
		r := e.as(l, tc.method, tc.path, tc.body)
		if r.status != tc.status || len(p.noted()) != 0 {
			t.Errorf("%s: %d %s (calls %v), want %d", tc.name, r.status, r.body, p.noted(), tc.status)
		}
	}
	if n := e.ev.count(events.AdminAction, ""); n != 0 {
		t.Fatalf("%d refused requests were audited", n)
	}

	// What is passed on.
	p.reset()
	if r := e.as(l, "GET", "users?q=+Dan+&filter=locked&page=3&per_page=7", nil); r.status != http.StatusOK {
		t.Fatalf("users: %d %s", r.status, r.body)
	}
	if p.lastQuery != (UserQuery{Q: "Dan", Filter: FilterLocked, Page: 3, PerPage: 7}) {
		t.Errorf("query: %+v", p.lastQuery)
	}
	if r := e.as(l, "GET", "users?filter=moved_no_password", nil); r.status != http.StatusOK || p.lastQuery.Filter != FilterMovedNoPassword {
		t.Errorf("moved without a password: %d %+v", r.status, p.lastQuery)
	}
	e.as(l, "GET", "users", nil)
	if p.lastQuery != (UserQuery{Filter: FilterAll, Page: 1, PerPage: DefaultPerPage}) {
		t.Errorf("default query: %+v", p.lastQuery)
	}
	e.as(l, "GET", "events?after=12&limit=5&types=bind_fail,+lock,&tail=true", nil)
	if q := p.lastEvents; q.After != 12 || q.Limit != 5 || !q.Tail || !slices.Equal(q.Types, []string{"bind_fail", "lock"}) {
		t.Errorf("event query: %+v", q)
	}
	e.as(l, "GET", "events", nil)
	if q := p.lastEvents; q.After != 0 || q.Limit != DefaultEventLimit || q.Tail || q.Types != nil {
		t.Errorf("default event query: %+v", q)
	}
	// A name with a slash is one escaped segment.
	p.reset()
	if r := e.as(l, "GET", "users/CN=Dan%2FDavis,OU=Office,DC=example,DC=org", nil); r.status != http.StatusOK || !slices.Contains(p.noted(), "user CN=Dan/Davis,OU=Office,DC=example,DC=org") {
		t.Errorf("escaped account: %d %v", r.status, p.noted())
	}
	until := e.clk.now().Add(time.Hour).UTC()
	if r := e.as(l, "POST", "users/dan/block", BlockRequest{Reason: " on leave ", Until: &until}); r.status != http.StatusOK {
		t.Fatalf("block: %d %s", r.status, r.body)
	}
	if p.lastBlock.Reason != "on leave" || p.lastBlock.Until == nil || !p.lastBlock.Until.Equal(until) {
		t.Errorf("block request: %+v", p.lastBlock)
	}
	if !slices.Contains(p.noted(), "block dan by alice") {
		t.Errorf("the block does not name who set it: %v", p.noted())
	}
	if r := e.as(l, "POST", "sync/app/held", HeldDecision{Decision: api.DecisionReject, ID: "s-1"}); r.status != http.StatusOK || !strings.Contains(string(r.body), `"decision":"reject"`) {
		t.Errorf("reject: %d %s", r.status, r.body)
	}
	// Lists are never null.
	for _, path := range []string{"locks", "blocks", "events", "apps", "admins"} {
		if r := e.as(l, "GET", path, nil); r.status != http.StatusOK || strings.TrimSpace(string(r.body)) != "[]" {
			t.Errorf("%s: %d %s", path, r.status, r.body)
		}
	}
	// The audit names the action and its target.
	want := map[string]string{ActionBlock: "dan", ActionSyncReject: "app"}
	for _, ev := range e.ev.all() {
		if ev.Event != events.AdminAction {
			continue
		}
		action, _ := ev.Data["action"].(string)
		if target, ok := want[action]; ok && ev.Data["target"] == target {
			delete(want, action)
		}
	}
	if len(want) != 0 {
		t.Errorf("actions not audited: %v", want)
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestMatchSegments(t *testing.T) {
	split := func(s string) []string { return strings.Split(s, "/") }
	pattern := split("/v1/web/admin/locks/{target}/{key}")
	for _, tc := range []struct {
		path string
		want map[string]string
	}{
		{"/v1/web/admin/locks/ip/203.0.113.9", map[string]string{"target": "ip", "key": "203.0.113.9"}},
		{"/v1/web/admin/locks/account/a%2Fb%20c", map[string]string{"target": "account", "key": "a/b c"}},
		{"/v1/web/admin/locks/account/%zz", nil},
		{"/v1/web/admin/locks/account/", nil},
		{"/v1/web/admin/locks/account", nil},
		{"/v1/web/admin/locks/account/x/y", nil},
		{"/v1/web/admin/lock/account/x", nil},
		{"/v1/web/admin/locks/account/" + strings.Repeat("k", maxParamLen+1), nil},
	} {
		got, ok := matchSegments(pattern, split(tc.path))
		if ok != (tc.want != nil) || len(got) != len(tc.want) {
			t.Errorf("%s: %v %v", tc.path, got, ok)
			continue
		}
		for k, v := range tc.want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", tc.path, k, got[k], v)
			}
		}
	}
	if params, ok := matchSegments(split("/v1/web/admin/info"), split("/v1/web/admin/info")); !ok || params != nil {
		t.Errorf("a path without values: %v %v", params, ok)
	}
}

// TestPanel_Errors: the errors of the daemon select the answer; a failed
// action is not audited and an internal error says nothing of its cause.
func TestPanel_Errors(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p), withMode("vault"))
	l := e.sessionOf(dir.admins["k-alice"])
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{api.ErrNotFound, http.StatusNotFound, "not_found"},
		{api.ErrNotHeld, http.StatusNotFound, "not_held"},
		{api.ErrHeldChanged, http.StatusConflict, "held_changed"},
		{api.ErrNotReplica, http.StatusConflict, "not_replica"},
		{api.ErrNoStore, http.StatusConflict, "no_store"},
		{api.ErrNotVault, http.StatusConflict, "not_vault"},
		{api.ErrStoreLocked, http.StatusServiceUnavailable, "store_locked"},
		{api.ErrExists, http.StatusConflict, "exists"},
		{api.ErrAmbiguous, http.StatusConflict, "ambiguous"},
		{api.ErrByKey, http.StatusConflict, "by_key"},
		{api.ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
		{api.ErrBadRequest, http.StatusBadRequest, "bad_request"},
		{errors.New("bolt: page 7 corrupted"), http.StatusInternalServerError, "internal"},
	} {
		p.err = fmt.Errorf("wrapped: %w", tc.err)
		for _, rt := range panelRoutes() {
			if rt.Method == http.MethodGet && (rt.Path == adminPrefix+"locks" || rt.Path == adminPrefix+"app-names" || rt.Path == adminPrefix+"events" || rt.Path == adminPrefix+"apps" ||
				rt.Path == adminPrefix+"guard" || rt.Path == adminPrefix+"indicators" || rt.Path == adminPrefix+"logins" || rt.Path == adminPrefix+"breached" || rt.Path == adminPrefix+"approvals") {
				continue // lists and states that cannot fail
			}
			r := e.as(l, rt.Method, concrete(rt.Path), bodyOf(e, rt))
			code := tc.code
			if errors.Is(tc.err, api.ErrUnavailable) && rt.Path == adminPrefix+"store/backup" {
				// A copy that failed on the server has a code of its own.
				code = "backup_failed"
			}
			if r.status != tc.status || r.code() != code {
				t.Errorf("%v on %s %s: %d %s, want %d %s", tc.err, rt.Method, rt.Path, r.status, r.code(), tc.status, code)
			}
			if tc.code == "internal" && strings.Contains(string(r.body), "bolt") {
				t.Errorf("%s %s: the answer names the cause: %s", rt.Method, rt.Path, r.body)
			}
		}
	}
	if n := e.ev.count(events.AdminAction, "") + e.ev.count(events.SettingsChanged, ""); n != 0 {
		t.Fatalf("%d failed actions were audited", n)
	}
	if !strings.Contains(e.logs.String(), "page 7 corrupted") {
		t.Error("an internal error is not in the log")
	}

	// Without the daemon behind it the panel answers that it is not available.
	e2 := newEnv(t)
	l2 := e2.login()
	for _, rt := range panelRoutes() {
		if r := e2.as(l2, rt.Method, concrete(rt.Path), bodyOf(e2, rt)); r.status != http.StatusServiceUnavailable || r.code() != "unavailable" {
			t.Errorf("%s %s without an admin panel: %d %s", rt.Method, rt.Path, r.status, r.code())
		}
	}
}

// TestSettingsChanged is scenario 89 at the level of the API: the event
// names the keys and who changed them, never a value; nothing changed —
// nothing reported.
func TestSettingsChanged(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	ttl, minLen := int64(43210), 23
	org, contacts := "Example Org 43210", "Help desk, room 23"
	body := SettingsRequest{LinkTTLS: &ttl, Policy: &vault.PolicyOverride{MinLength: &minLen},
		Page: &vault.PageOverride{OrgName: &org, SupportContacts: &contacts}}
	if r := e.as(l, "PUT", "settings", body); r.status != http.StatusOK {
		t.Fatalf("settings: %d %s", r.status, r.body)
	}
	if p.lastSet.LinkTTLS == nil || *p.lastSet.LinkTTLS != ttl || p.lastSet.Policy == nil || *p.lastSet.Policy.MinLength != minLen ||
		p.lastSet.Page == nil || *p.lastSet.Page.OrgName != org || *p.lastSet.Page.SupportContacts != contacts {
		t.Fatalf("request not passed on: %+v", p.lastSet)
	}
	if n := e.ev.count(events.SettingsChanged, "") + e.ev.count(events.AdminAction, ""); n != 0 {
		t.Fatalf("nothing changed but %d events", n)
	}
	p.keys = []string{"vault.policy.min_length", "vault.link.ttl", "web.portal.org_name", "web.portal.support_contacts"}
	if r := e.as(l, "PUT", "settings", body); r.status != http.StatusOK {
		t.Fatalf("settings: %d %s", r.status, r.body)
	}
	var changed *events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.SettingsChanged {
			changed = &ev
		}
	}
	if changed == nil || changed.Level != events.LevelMedium || changed.ClientIP != browserIP || changed.Data["by"] != "alice" || len(changed.Data) != 2 {
		t.Fatalf("settings_changed: %+v", changed)
	}
	if keys, _ := changed.Data["keys"].([]string); !slices.Equal(keys, p.keys) {
		t.Fatalf("keys: %v", changed.Data["keys"])
	}
	for _, ev := range e.ev.all() {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "43210") || strings.Contains(string(b), "23") || strings.Contains(string(b), "Example Org") || strings.Contains(string(b), "Help desk") {
			t.Errorf("%s carries a value: %s", ev.Event, b)
		}
	}
	if e.ev.count(events.AdminAction, "") != 1 {
		t.Errorf("the change is not audited as an action")
	}
	// An unknown key of the form is refused, not ignored.
	if r := e.as(l, "PUT", "settings", map[string]any{"unknown": "x"}); r.status != http.StatusBadRequest {
		t.Errorf("unknown setting: %d", r.status)
	}
}

// TestLinkCode_OnlyInCreation is scenario 90 for the links at the level
// of the API: the code is in the answer to its creation and in no event.
func TestLinkCode_OnlyInCreation(t *testing.T) {
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	for path, code := range map[string]string{"users/dan/link": "AAAA-BBBB-CCCC", "admins/bob/link": "DDDD-EEEE-FFFF"} {
		r := e.as(l, "POST", path, nil)
		var link api.UserLink
		if err := json.Unmarshal(r.body, &link); err != nil || r.status != http.StatusOK || link.Code != code {
			t.Fatalf("%s: %d %s", path, r.status, r.body)
		}
		for _, ev := range e.ev.all() {
			if b, _ := json.Marshal(ev); strings.Contains(string(b), code) {
				t.Errorf("%s: the code is in %s", path, ev.Event)
			}
		}
		if strings.Contains(e.logs.String(), code) {
			t.Errorf("%s: the code is in the log", path)
		}
	}
}
