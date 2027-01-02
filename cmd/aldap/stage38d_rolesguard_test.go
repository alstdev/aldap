package main

// Scenario 481 (SPEC §43.11): the roles below admin and the accounts with a
// role in the console, on a real core with its own directory.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/ratelimit"
	"aldap/internal/secret"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// tokenCall is one call of the API of the core with a token.
type tokenCall func(token, method, path string, body any) (int, string)

// coreAPI is the API of the core of p for clients with tokens: tokens gives
// the scopes by the value of a token.
func coreAPI(t *testing.T, p *panelRun, tokens map[string][]string) (*api.Server, tokenCall) {
	t.Helper()
	cfg := p.r.d.cfg.API
	cfg.Enabled, cfg.RateLimitRPS, cfg.Tokens = true, 0, nil
	for v, scopes := range tokens {
		cfg.Tokens = append(cfg.Tokens, config.APIToken{Name: "t-" + scopes[0], Token: secret.Inline(v), Scopes: scopes})
	}
	srv := api.New(apiOptions(p.r.d, p.ctl, nil))
	if err := srv.Configure(cfg, p.r.d.opts.Secrets); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	return srv, func(token, method, path string, body any) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rd = strings.NewReader(string(b))
		}
		r := httptest.NewRequestWithContext(t.Context(), method, path, rd)
		r.RemoteAddr = "192.0.2.50:40000"
		r.Header.Set("Authorization", "Bearer "+token)
		if rd != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
}

// denied lists the admin_denied events as "action target".
func (p *panelRun) denied() []string {
	evs := p.events(events.AdminDenied, nil)
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, fmt.Sprint(e.Data["action"], " ", e.Data["target"]))
	}
	return out
}

// TestStage38d_BlockAccountWithRole: only an administrator blocks and
// unblocks an account with a role, and an operator does not lift the block
// of an administrator; every refusal is an event.
func TestStage38d_BlockAccountWithRole(t *testing.T) {
	p, ids := audit38Own(t)
	oleg, ann := p.signedIn(t, "oleg", config.RoleOperator), p.signedIn(t, "ann", config.RoleAdmin)
	_, call := coreAPI(t, p, map[string][]string{strings.Repeat("locks-token-", 4): {api.ScopeLocksWrite, api.ScopeLocksRead}, strings.Repeat("admin-token-", 4): {api.ScopeAdmin}})
	locks, admin := strings.Repeat("locks-token-", 4), strings.Repeat("admin-token-", 4)
	reason := webapi.BlockRequest{Reason: "test"}

	for _, who := range []string{"ann", "vera"} {
		status, raw := p.do(t, http.MethodPost, "users/"+who+"/block", oleg, reason, nil)
		want(t, "operator blocks "+who, status, raw, http.StatusForbidden, "forbidden")
		status, raw = call(locks, http.MethodPost, "/v1/blocks", api.BlockRequest{Account: who, Reason: "test"})
		want(t, "token of locks:write blocks "+who, status, raw, http.StatusForbidden, "insufficient_scope")
	}
	status, raw := p.do(t, http.MethodDelete, "users/ann/block", oleg, nil, nil)
	want(t, "operator unblocks ann, who has no block", status, raw, http.StatusForbidden, "forbidden")
	status, raw = p.do(t, http.MethodGet, "session", ann, nil, nil)
	want(t, "the session of the administrator", status, raw, http.StatusOK, "")

	// A block of an administrator: on an account with a role and on another.
	for _, who := range []string{"vera", "eve"} {
		status, raw = p.do(t, http.MethodPost, "users/"+who+"/block", ann, reason, nil)
		want(t, "administrator blocks "+who, status, raw, http.StatusOK, "")
		status, raw = p.do(t, http.MethodDelete, "users/"+who+"/block", oleg, nil, nil)
		want(t, "operator unblocks "+who, status, raw, http.StatusForbidden, "forbidden")
		status, raw = call(locks, http.MethodDelete, "/v1/blocks/"+who, nil)
		want(t, "token of locks:write unblocks "+who, status, raw, http.StatusForbidden, "insufficient_scope")
	}
	status, raw = p.do(t, http.MethodGet, "users/eve", oleg, nil, nil)
	if status != http.StatusOK || !strings.Contains(raw, `"admin_only":true`) {
		t.Errorf("the card does not say who lifts the block: %d %s", status, raw)
	}
	status, raw = p.do(t, http.MethodDelete, "users/eve/block", ann, nil, nil)
	want(t, "administrator unblocks eve", status, raw, http.StatusNoContent, "")
	status, raw = call(admin, http.MethodDelete, "/v1/blocks/vera", nil)
	want(t, "token of admin unblocks vera", status, raw, http.StatusNoContent, "")

	// What an operator blocked an operator lifts, by the API too; a block
	// from before this version, without a role, stays for an administrator.
	status, raw = p.do(t, http.MethodPost, "users/eve/block", oleg, reason, nil)
	want(t, "operator blocks eve", status, raw, http.StatusOK, "")
	status, raw = call(locks, http.MethodDelete, "/v1/blocks/eve", nil)
	want(t, "token of locks:write unblocks eve", status, raw, http.StatusNoContent, "")
	if err := p.r.d.state.vault.blocks.Set(dirstate.Block{Key: identity.UUIDKey(ids["eve"]), Account: "eve", Reason: "old", By: "ann", Source: "panel"}); err != nil {
		t.Fatal(err)
	}
	status, raw = p.do(t, http.MethodDelete, "users/eve/block", oleg, nil, nil)
	want(t, "operator lifts an old block", status, raw, http.StatusForbidden, "forbidden")

	eventually(t, "admin_denied", func() bool { return len(p.denied()) == 10 })
	for _, want := range []string{"block ann", "unblock ann", "block vera", "unblock vera", "unblock eve"} {
		if !strings.Contains(strings.Join(p.denied(), "\n"), want) {
			t.Errorf("no event of %q: %q", want, p.denied())
		}
	}
}

// TestStage38d_LockAccountWithRole: the same for the locks by hand; a lock
// the limits put stays for the operator.
func TestStage38d_LockAccountWithRole(t *testing.T) {
	p, _ := audit38Own(t)
	oleg, ann := p.signedIn(t, "oleg", config.RoleOperator), p.signedIn(t, "ann", config.RoleAdmin)
	token := strings.Repeat("locks-token-", 4)
	_, call := coreAPI(t, p, map[string][]string{token: {api.ScopeLocksWrite, api.ScopeLocksRead}})
	lock := func(key string) webapi.LockRequest {
		return webapi.LockRequest{Target: ratelimit.TargetAccount, Key: key, Duration: "1h", Reason: "test"}
	}
	for _, name := range []string{"ann", "ANN", "vera", "uid=ann,ou=people,dc=example,dc=org"} {
		status, raw := p.do(t, http.MethodPost, "locks", oleg, lock(name), nil)
		want(t, "operator locks "+name, status, raw, http.StatusForbidden, "forbidden")
		status, raw = call(token, http.MethodPost, "/v1/locks", lock(name))
		want(t, "token of locks:write locks "+name, status, raw, http.StatusForbidden, "insufficient_scope")
	}
	if l := p.r.d.state.limiter.Locks(); len(l) != 0 {
		t.Fatalf("refused locks hold: %+v", l)
	}

	status, raw := p.do(t, http.MethodPost, "locks", ann, lock("eve"), nil)
	want(t, "administrator locks eve", status, raw, http.StatusCreated, "")
	_, raw = p.do(t, http.MethodGet, "locks", oleg, nil, nil)
	if !strings.Contains(raw, `"admin_only":true`) {
		t.Errorf("the list does not say who lifts the lock: %s", raw)
	}
	status, raw = p.do(t, http.MethodDelete, "locks/account/eve", oleg, nil, nil)
	want(t, "operator lifts the lock of an administrator", status, raw, http.StatusForbidden, "forbidden")
	status, raw = call(token, http.MethodDelete, "/v1/locks/account/eve", nil)
	want(t, "token lifts the lock of an administrator", status, raw, http.StatusForbidden, "insufficient_scope")
	status, raw = p.do(t, http.MethodDelete, "locks/account/eve", ann, nil, nil)
	want(t, "administrator lifts the lock", status, raw, http.StatusNoContent, "")

	status, raw = p.do(t, http.MethodPost, "locks", oleg, lock("eve"), nil)
	want(t, "operator locks eve", status, raw, http.StatusCreated, "")
	status, raw = p.do(t, http.MethodDelete, "locks/account/eve", oleg, nil, nil)
	want(t, "operator lifts the lock of an operator", status, raw, http.StatusNoContent, "")

	eventually(t, "admin_denied", func() bool { return len(p.denied()) == 10 })
}

// TestStage38d_RefusalInsideACall: a refusal the core decides while it
// serves the call is an event like a refusal of the table of calls.
func TestStage38d_RefusalInsideACall(t *testing.T) {
	p, _ := audit38Own(t)
	oleg := p.signedIn(t, "oleg", config.RoleOperator)
	for _, c := range [][3]string{{http.MethodPost, "users/ann/link", "link_create ann"}, {http.MethodDelete, "users/ann/totp", "totp_reset ann"},
		{http.MethodPost, "users/ann/require-change", "require_change ann"}} {
		before := len(p.denied())
		var body any
		if strings.HasSuffix(c[1], "require-change") {
			body = api.RequireChange{Kind: vault.AgeMain}
		}
		status, raw := p.do(t, c[0], c[1], oleg, body, nil)
		want(t, c[0]+" "+c[1], status, raw, http.StatusForbidden, "forbidden")
		eventually(t, "admin_denied of "+c[1], func() bool { return len(p.denied()) == before+1 })
		if got := p.denied(); got[len(got)-1] != c[2] {
			t.Errorf("%s: event %q, want %q", c[1], got[len(got)-1], c[2])
		}
	}
}

// TestStage38d_SignInReasons: below the role admin no record of a sign-in
// tells who has no 2FA, neither by its reason nor by a missing one.
func TestStage38d_SignInReasons(t *testing.T) {
	p, _ := audit38Own(t)
	vera, ann := p.signedIn(t, "vera", config.RoleViewer), p.signedIn(t, "ann", config.RoleAdmin)
	bus := p.r.d.state.bus
	for i, reason := range []string{"approve_not_enrolled", "totp_not_enrolled", "totp_invalid", "invalid_password"} {
		bus.Emit(events.Event{Event: events.BindFail, Profile: "app", Account: "eve", ClientIP: fmt.Sprintf("192.0.2.%d", 10+i), Reason: reason, Data: map[string]any{"bind_kind": "user"}})
	}
	eventually(t, "history", func() bool {
		_, raw := p.do(t, http.MethodGet, "sign-ins?limit=50", vera, nil, nil)
		return strings.Count(raw, `"192.0.2.1`) == 4
	})
	// The card has the records twice: the last events and the sign-ins.
	for call, records := range map[string]int{"events?tail=true&limit=50&types=bind_fail": 3, "sign-ins?limit=50": 3, "users/eve": 6} {
		_, raw := p.do(t, http.MethodGet, call, vera, nil, nil)
		if strings.Contains(raw, "not_enrolled") || strings.Contains(raw, "totp_invalid") {
			t.Errorf("GET %s tells the viewer about the 2FA of eve: %s", call, raw)
		}
		if n := strings.Count(raw, `"reason":"refused"`); n != records {
			t.Errorf("GET %s: %d records with the neutral reason, want %d: %s", call, n, records, raw)
		}
		_, raw = p.do(t, http.MethodGet, call, ann, nil, nil)
		if !strings.Contains(raw, "approve_not_enrolled") {
			t.Errorf("GET %s hides the reason from the administrator", call)
		}
	}
}

// TestStage38d_StateOfAdminPasswords: the state of the passwords of an
// account with a role is in no list, counter and card of an operator; that
// of another account is.
func TestStage38d_StateOfAdminPasswords(t *testing.T) {
	p, ids := audit38Own(t)
	oleg, ann := p.signedIn(t, "oleg", config.RoleOperator), p.signedIn(t, "ann", config.RoleAdmin)
	v := p.r.d.state.vault
	for _, who := range []string{"ann", "eve"} {
		a := vault.Account{Key: identity.UUIDKey(ids[who]), Name: who}
		if err := v.pw.SetPassword(t.Context(), a, []byte("Correct-Horse-77-staple"), vault.ViaLink); err != nil {
			t.Fatal(err)
		}
		if ok, err := v.pw.MarkBreached(a, vault.AgeMain, time.Now().Add(time.Hour), false); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	_, card := p.do(t, http.MethodGet, "users/ann", oleg, nil, nil)
	for _, field := range []string{`"breached"`, `"own_password":true`, `"password_set"`, `"totp":true`, `"via"`, `"link":`, `"app_passwords"`} {
		if strings.Contains(card, field) {
			t.Errorf("the card of ann shows the operator %s: %s", field, card)
		}
	}
	if !strings.Contains(card, `"restricted":true`) {
		t.Errorf("the card of ann does not say that it is reduced: %s", card)
	}
	_, card = p.do(t, http.MethodGet, "users/eve", oleg, nil, nil)
	if !strings.Contains(card, `"breached":true`) || !strings.Contains(card, `"own_password":true`) {
		t.Errorf("the card of eve lost the state of its password: %s", card)
	}
	for _, c := range []struct {
		who  webapi.Login
		ann  bool
		want string
	}{{oleg, false, `"breached":1`}, {ann, true, `"breached":2`}} {
		_, list := p.do(t, http.MethodGet, "passwords/expiry?breached=1", c.who, nil, nil)
		if strings.Contains(list, `"account":"ann"`) != c.ann || !strings.Contains(list, `"account":"eve"`) {
			t.Errorf("the breached passwords for the role %s: %s", c.who.Role, list)
		}
		if _, one := p.do(t, http.MethodGet, "passwords/expiry?account=ann", c.who, nil, nil); strings.Contains(one, `"account":"ann"`) != c.ann {
			t.Errorf("the passwords of ann for the role %s: %s", c.who.Role, one)
		}
		if _, ov := p.do(t, http.MethodGet, "overview", c.who, nil, nil); !strings.Contains(ov, c.want) {
			t.Errorf("the overview of the role %s lacks %s: %s", c.who.Role, c.want, ov)
		}
	}
	for _, f := range []string{webapi.FilterNoPassword, webapi.FilterMovedNoPassword, webapi.FilterNoTOTP} {
		status, raw := p.do(t, http.MethodGet, "users?filter="+f, oleg, nil, nil)
		if status == http.StatusOK && (strings.Contains(raw, `"account":"ann"`) || strings.Contains(raw, `"account":"vera"`)) {
			t.Errorf("the filter %s tells the operator about accounts with a role: %s", f, raw)
		}
	}
}

// TestStage38d_TechnicalLoginHidden: below the role admin the technical
// login of an application is in no event, sign-in or lock, whichever way the
// limits closed its address or its name.
func TestStage38d_TechnicalLoginHidden(t *testing.T) {
	for _, how := range []string{"address locked", "name locked by hand"} {
		t.Run(how, func(t *testing.T) {
			p, _ := audit38Own(t)
			vera, ann := p.signedIn(t, "vera", config.RoleViewer), p.signedIn(t, "ann", config.RoleAdmin)
			lim, until := p.r.d.state.limiter, time.Now().Add(time.Hour)
			if how == "address locked" {
				lim.Lock(ratelimit.TargetIP, "127.0.0.1", until, ratelimit.SourceAPI, "", false)
			} else {
				lim.Lock(ratelimit.TargetAccount, strings.ToLower(tClientDN), until, ratelimit.SourcePanel, "", true)
			}
			c := p.r.ldaps(t)
			defer c.Close()
			if err := c.Bind(tClientDN, clientPassword); err == nil {
				t.Fatal("the bind passed")
			}
			calls := []string{"events?tail=true&limit=200", "sign-ins?limit=200", "locks"}
			shown := func(l webapi.Login, call string) bool {
				_, raw := p.do(t, http.MethodGet, call, l, nil, nil)
				return strings.Contains(strings.ToLower(raw), strings.ToLower(tClientDN))
			}
			// The administrator sees it: the event has arrived.
			eventually(t, "the event of the refused bind", func() bool { return shown(ann, calls[0]) })
			for _, call := range calls {
				if shown(vera, call) {
					t.Errorf("GET %s shows the viewer the technical login", call)
				}
			}
		})
	}
}

// TestStage38d_ImportSource: the answers of the calls that change the end of
// keeping passwords hide the server of [migration] without the permission of
// the server, as GET dir/import does.
func TestStage38d_ImportSource(t *testing.T) {
	p, _ := audit38Own(t)
	ann := p.signedIn(t, "ann", config.RoleAdmin)
	until := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Second)
	for _, c := range []struct {
		method, path string
		body         any
	}{{http.MethodGet, "dir/import", nil}, {http.MethodDelete, "dir/import/capture", nil}, {http.MethodPut, "dir/import/capture", webapi.CaptureRequest{Until: &until}}} {
		status, raw := p.do(t, c.method, c.path, ann, c.body, nil)
		want(t, c.method+" "+c.path, status, raw, http.StatusOK, "")
		if !strings.Contains(raw, `"hidden":true`) {
			t.Errorf("%s %s does not say that the source is hidden: %s", c.method, c.path, raw)
		}
		for v, what := range map[string]string{"ldap://127.0.0.1": "address", "DC=test,DC=aldap": "base", "(objectClass=group)": "filter of groups", "objectCategory=person": "filter of users"} {
			if strings.Contains(raw, v) {
				t.Errorf("%s %s shows the %s of the source", c.method, c.path, what)
			}
		}
	}
}

// TestStage38d_BirthDate: the date of birth is changed with the role or the
// scope admin only, whatever the path is; the refusal is an event.
func TestStage38d_BirthDate(t *testing.T) {
	p, ids := audit38Own(t)
	write, admin := strings.Repeat("write-token-", 4), strings.Repeat("admin-token-", 4)
	_, call := coreAPI(t, p, map[string][]string{write: {api.ScopeDirWrite, api.ScopeDirRead}, admin: {api.ScopeAdmin}})
	oleg := p.signedIn(t, "oleg", config.RoleOperator)
	birth := func() string {
		u, err := p.r.d.state.vault.dir.User(ids["eve"])
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(u.DateOfBirth, "-", "")[:8]
	}
	path, body := "/v1/dir/users/"+ids["eve"], directory.UserInput{DateOfBirth: sptr("2015-01-01")}
	status, raw := call(write, http.MethodPatch, path, body)
	want(t, "token of dir:write", status, raw, http.StatusForbidden, "role_protected")
	status, raw = p.do(t, http.MethodPatch, "dir/users/"+ids["eve"], oleg, body, nil)
	want(t, "operator", status, raw, http.StatusForbidden, "role_protected")
	status, raw = call(write, http.MethodPost, "/v1/dir/users", directory.UserInput{UID: sptr("new.one"), SN: sptr("One"), Parent: sptr(ids["people"]), DateOfBirth: sptr("2015-01-01")})
	want(t, "a new person with a date of birth by a token of dir:write", status, raw, http.StatusForbidden, "role_protected")
	if b := birth(); b != "19900203" {
		t.Fatalf("a refused change is in the directory: %s", b)
	}
	// The same date sent back, as a form does, is no change.
	status, raw = call(write, http.MethodPatch, path, directory.UserInput{DateOfBirth: sptr("1990-02-03"), Description: sptr("changed")})
	want(t, "the same date", status, raw, http.StatusOK, "")
	status, raw = call(admin, http.MethodPatch, path, body)
	want(t, "token of admin", status, raw, http.StatusOK, "")
	if b := birth(); b != "20150101" {
		t.Errorf("the administrator changed the date to %s", b)
	}
	eventually(t, "admin_denied", func() bool { return len(p.denied()) == 3 })
	if got := strings.Join(p.denied(), " "); strings.Contains(got, "2015") || strings.Contains(got, "1990") {
		t.Errorf("the event holds the date: %s", got)
	}
}

// TestStage38d_APIDenied is scenario 480 on the real core: a refused call of
// the API is the event api_denied, a flood of them is one with the count,
// and a token nobody configured is in no line, not even in part.
func TestStage38d_APIDenied(t *testing.T) {
	p, _ := audit38Own(t)
	token, unknown := strings.Repeat("status-token-", 4), "unknown-token-of-somebody-0123456789"
	srv, call := coreAPI(t, p, map[string][]string{token: {api.ScopeStatusRead}})
	for range 1000 {
		if status, raw := call(unknown, http.MethodGet, "/v1/users/"+url.PathEscape("eve"), nil); status != http.StatusUnauthorized {
			t.Fatalf("%d %s", status, raw)
		}
	}
	status, raw := call(token, http.MethodGet, "/v1/locks", nil)
	want(t, "a read without the scope", status, raw, http.StatusForbidden, "insufficient_scope")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx) // the end of the process sends what was counted
	eventually(t, "api_denied", func() bool { return len(p.events(events.APIDenied, nil)) == 2 })
	for _, e := range p.events(events.APIDenied, nil) {
		switch e.Data["reason"] {
		case api.DeniedUnauthorized:
			if _, named := e.Data["token_name"]; fmt.Sprint(e.Data["count"]) != "1000" || named || e.ClientIP != "192.0.2.50" || e.Data["path"] != "/v1/users/{account}" {
				t.Errorf("the flood: %+v", e)
			}
		case api.DeniedScope:
			if e.Data["token_name"] != "t-"+api.ScopeStatusRead || e.Data["path"] != "/v1/locks" || fmt.Sprint(e.Data["count"]) != "1" {
				t.Errorf("the read: %+v", e)
			}
		default:
			t.Errorf("event %+v", e)
		}
	}
	if logs := p.r.logs.String(); strings.Contains(logs, unknown[:12]) || strings.Contains(logs, unknown[len(unknown)-8:]) {
		t.Error("the logs have a part of the unknown token")
	}
}
