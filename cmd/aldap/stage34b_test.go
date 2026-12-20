package main

import (
	"net/http"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// TestStage34b_ServerPermission is TESTING 266, 267, 269, 270 and 282 on
// a real core: without the permission of the server the page of an
// application has no row of level 3 and its test does not tell the decoy;
// the console asks for the permission with a signed request, the IPC
// socket answers it, the view of the configuration in force opens with
// the origin of every key, the test tells the decoy without an alarm, and
// a revoked permission closes the view again (SPEC §33.3, §33.4). No
// secret is in the view, in the answers of the IPC socket or in the log
// (TestNoSecretsInOutput).
func TestStage34b_ServerPermission(t *testing.T) {
	// A secret given inline in the environment: the view shows that it
	// is set and where it comes from, never the value.
	t.Setenv("ALDAP_UPSTREAM_AD_BIND_PASSWORD", tSvcPW)
	const trap = "h.petrenko@test.aldap"
	p := startPanelApp(t, "proxy", "", "honeytokens = [\""+trap+"\"]\n")
	srv := api.New(apiOptions(p.r.d, p.ctl, nil))
	if err := srv.Configure(p.r.d.cfg.API, p.r.d.opts.Secrets); err != nil {
		t.Fatal(err)
	}
	sock := srv.IPCHandler()
	em := p.rescue(t)
	var outputs []string

	status, raw := p.do(t, http.MethodGet, "config", em, nil, nil)
	want(t, "view without the permission", status, raw, http.StatusForbidden, "permit_required")

	// Without the permission: a key of level 3 is there by its name and
	// pattern only, whether it is set or not (SPEC §33.10), and the test
	// of the application raises the alarm of the trap with the name of the
	// administrator without telling the decoy.
	var page webapi.AppPage
	status, raw = p.do(t, http.MethodGet, "apps/app", em, nil, &page)
	want(t, "page of the application", status, raw, http.StatusOK, "")
	outputs = append(outputs, raw)
	if strings.Contains(raw, "h.petrenko") || strings.Contains(raw, "ALDAP_TEST_CLIENT_PW") {
		t.Fatalf("level 3 on the page without the permission:\n%s", raw)
	}
	hidden := map[string]bool{}
	for _, s := range page.Settings {
		if s.Level3 != s.Hidden || s.Hidden && (s.Value != "" || s.Origin != "" || s.Secret || s.Empty || s.Pattern == "") {
			t.Fatalf("row of level 3 without the permission: %+v", s)
		}
		hidden[s.Key] = s.Hidden
	}
	for _, key := range []string{"honeytokens", "honeytoken_template", "client_bind.password", "client_bind.password_file", "client_bind.password_env"} {
		if !hidden[key] {
			t.Errorf("%s is not on the page by its name only", key)
		}
	}
	probe := api.TestRequest{Base: "ou=app,dc=aldap", Filter: "(userPrincipalName=" + trap + ")", Attrs: []string{"mail"}}
	var res api.TestResponse
	status, raw = p.do(t, http.MethodPost, "apps/app/test", em, probe, &res)
	want(t, "test without the permission", status, raw, http.StatusOK, "")
	if res.Honeytoken != "" {
		t.Fatalf("the test tells the decoy without the permission: %s", raw)
	}
	waitFor(t, func() bool {
		return len(p.events(events.Honeytoken, func(e events.Record) bool { return e.Data["by"] == tRescueUser })) == 1
	})
	status, raw = p.do(t, http.MethodPost, "requests", em, webapi.RequestCreate{Kind: api.RequestSession}, nil)
	want(t, "request without the signature", status, raw, http.StatusForbidden, "action_unsigned")

	// The signed request waits for an answer on the server.
	var ch webapi.Challenge
	status, raw = p.do(t, http.MethodPost, "session/challenge", em, webapi.ChallengeRequest{Action: "request", Digest: api.RequestSession}, &ch)
	want(t, "challenge of the request", status, raw, http.StatusOK, "")
	var asked webapi.Permit
	status, raw = p.do(t, http.MethodPost, "requests", em, webapi.RequestCreate{Kind: api.RequestSession, ActionProof: webapi.ActionProof{
		Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ActionMessage(ch.Challenge, "request", api.RequestSession))}}, &asked)
	want(t, "signed request", status, raw, http.StatusOK, "")
	if asked.State != "pending" || len(asked.Code) != 8 || !asked.Store {
		t.Fatalf("request: %+v", asked)
	}

	// The list gives the first two characters only; show gives the code.
	var list []api.ServerRequest
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/requests", nil, &list)
	want(t, "list of the requests", status, raw, http.StatusOK, "")
	outputs = append(outputs, raw)
	if len(list) != 1 || list[0].Code != "" || list[0].Prefix != asked.Code[:2] || list[0].Account != tRescueUser || list[0].State != "pending" {
		t.Fatalf("list: %s", raw)
	}
	var shown api.ServerRequest
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/requests/"+strings.ToLower(asked.Code), nil, &shown)
	want(t, "request by its code", status, raw, http.StatusOK, "")
	outputs = append(outputs, raw)
	if shown.Code != asked.Code || shown.Kind != api.RequestSession {
		t.Fatalf("show: %s", raw)
	}
	var approved api.ServerRequest
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+asked.Code+"/approve", api.ApproveRequest{For: "30m"}, &approved)
	want(t, "approve", status, raw, http.StatusOK, "")
	outputs = append(outputs, raw)
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+asked.Code+"/reject", nil, nil)
	want(t, "reject after approve", status, raw, http.StatusConflict, "answered")

	var info webapi.SessionInfo
	status, raw = p.do(t, http.MethodGet, "session", em, nil, &info)
	want(t, "session", status, raw, http.StatusOK, "")
	if info.Permit == nil || info.Permit.State != "active" || info.Permit.Until == nil {
		t.Fatalf("permission after approve: %s", raw)
	}

	// The view: every key with its origin, a secret only as set.
	var view webapi.ConfigView
	status, raw = p.do(t, http.MethodGet, "config", em, nil, &view)
	want(t, "view with the permission", status, raw, http.StatusOK, "")
	outputs = append(outputs, raw)
	keys := map[string]config.KeyView{}
	for _, k := range view.Keys {
		keys[k.Key] = k
	}
	if k := keys["upstream.ad.bind_password"]; !k.Secret || k.Value != "" || k.Origin != config.OriginEnvironment {
		t.Fatalf("inline secret of the environment: %+v", k)
	}
	if k := keys["web.listen"]; k.Origin != config.OriginFile || !strings.Contains(k.Value, "127.0.0.1") {
		t.Fatalf("web.listen: %+v", k)
	}
	if k, ok := keys["web.client[0].token_file"]; !ok || k.Secret || k.Origin != config.OriginFile || !strings.Contains(k.Value, p.b.tokenFile) {
		t.Fatalf("file of a secret: %+v", k)
	}
	if !issuesName(view.Warnings, "upstream.ad.bind_password") {
		t.Fatalf("no warning for the inline secret: %+v", view.Warnings)
	}
	waitFor(t, func() bool {
		return len(p.events(events.AdminAction, func(e events.Record) bool { return e.Data["action"] == webapi.ActionConfigView })) == 1
	})

	// With the permission the page shows the decoy, a secret still has
	// no value, and the test tells the decoy without an alarm.
	page = webapi.AppPage{}
	status, raw = p.do(t, http.MethodGet, "apps/app", em, nil, &page)
	want(t, "page with the permission", status, raw, http.StatusOK, "")
	outputs = append(outputs, raw)
	rows := map[string]api.Setting{}
	for _, s := range page.Settings {
		rows[s.Key] = s
	}
	if r := rows["honeytokens"]; !r.Level3 || !strings.Contains(r.Value, trap) {
		t.Fatalf("decoy with the permission: %+v", r)
	}
	if r := rows["client_bind.password_env"]; !r.Level3 || !strings.Contains(r.Value, "ALDAP_TEST_CLIENT_PW") {
		t.Fatalf("variable of a secret with the permission: %+v", r)
	}
	res = api.TestResponse{}
	status, raw = p.do(t, http.MethodPost, "apps/app/test", em, probe, &res)
	want(t, "test with the permission", status, raw, http.StatusOK, "")
	if res.Honeytoken != trap {
		t.Fatalf("the test does not tell the decoy with the permission: %s", raw)
	}
	waitFor(t, func() bool {
		return len(p.events(events.AdminAction, func(e events.Record) bool { return e.Data["action"] == webapi.ActionAppTest })) == 2
	})
	if n := len(p.events(events.Honeytoken, nil)); n != 1 {
		t.Fatalf("honeytoken events: %d, want only the one without the permission", n)
	}

	// Revoked over the IPC socket, the view closes again.
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+asked.Code+"/revoke", nil, nil)
	want(t, "revoke", status, raw, http.StatusNoContent, "")
	status, raw = p.do(t, http.MethodGet, "config", em, nil, nil)
	want(t, "view after revoke", status, raw, http.StatusForbidden, "permit_required")

	var got []string
	waitFor(t, func() bool {
		got = got[:0]
		for _, e := range p.events(events.ServerRequest, nil) {
			got = append(got, e.Data["action"].(string)+" "+e.Data["by"].(string)+" "+e.Level)
			schematest.Check(t, e)
		}
		return len(got) == 3
	})
	if want := []string{"created " + tRescueUser + " medium", "approved ipc high", "revoked ipc medium"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("server_request events: %v, want %v", got, want)
	}

	// No secret in the answers or in the log.
	outputs = append(outputs, p.r.logs.String())
	for _, s := range []string{tSvcPW, clientPassword, tWebToken, tRescuePass, totp.EncodeSecret(p.b.secret)} {
		for _, out := range outputs {
			if strings.Contains(out, s) {
				t.Fatalf("a secret in the output:\n%s", out)
			}
		}
	}
}

// issuesName tells whether a finding of the check names the key.
func issuesName(issues []config.Issue, key string) bool {
	for _, i := range issues {
		if strings.Contains(i.Path, key) {
			return true
		}
	}
	return false
}
