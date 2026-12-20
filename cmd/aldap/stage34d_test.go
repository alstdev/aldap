package main

import (
	"encoding/json"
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

// askChange creates a request of the kind change for the draft of digest
// with the signature of the browser.
func (p *panelRun) askChange(t *testing.T, l webapi.Login, digest string) (int, string, api.ChangeRequest) {
	t.Helper()
	var ch webapi.Challenge
	status, raw := p.do(t, http.MethodPost, "session/challenge", l, webapi.ChallengeRequest{Action: "change", Digest: digest}, &ch)
	want(t, "challenge of the change", status, raw, http.StatusOK, "")
	var out api.ChangeRequest
	status, raw = p.do(t, http.MethodPost, "requests", l, webapi.RequestCreate{Kind: api.RequestChange, Digest: digest, ActionProof: webapi.ActionProof{
		Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ActionMessage(ch.Challenge, "change", digest))}}, &out)
	return status, raw, out
}

// draftNow returns the draft of the session.
func (p *panelRun) draftNow(t *testing.T, l webapi.Login) api.DraftView {
	t.Helper()
	var d api.DraftView
	status, raw := p.do(t, http.MethodGet, "draft", l, nil, &d)
	want(t, "draft", status, raw, http.StatusOK, "")
	return d
}

// TestStage34d_CriticalGroups is TESTING.md 274: a draft with a critical
// change of any group of SPEC §33.5 is refused with the permission of the
// server and a fresh code: it applies only by an approved request of the
// kind change.
func TestStage34d_CriticalGroups(t *testing.T) {
	p := startPanelApp(t, "proxy", "", "")
	sock := ipcOf(t, p.r, p.ctl)
	em := p.rescue(t)
	p.permitFor(t, sock, em)
	for _, k := range []api.DraftValue{
		{Key: "upstream.ad.servers", Value: `["ldaps://198.51.100.9:636"]`},
		{Key: "upstream.ad.bind_dn", Value: `"CN=other,DC=test,DC=aldap"`},
		{Key: "tls.san", Value: `["aldap.example.org"]`},
		{Key: "profile.app.transport", Value: `"plain"`},
		{Key: "web.admin.admin_group", Value: `"CN=Other,DC=test,DC=aldap"`},
		{Key: "api.token", Value: `[]`},
		{Key: "profile.app.proxy_protocol.trusted_cidrs", Value: `["203.0.113.0/24"]`},
		{Key: "events.webhook", Value: `[]`},
		{Key: "notify.channel", Value: `[]`},
		{Key: "web.portal.base_url", Value: `"https://portal.example.org"`},
		{Key: "upstream.ad.bind_password", Value: `"new-service-password-1"`},
		{Key: "upstream.ad.bind_password_env", Value: `"OTHER_VARIABLE"`},
		{Key: "ratelimit.allow_cidrs", Value: `["198.51.100.0/24"]`},
		{Key: "profile.app.attrs.allow", Value: `["cn","mail","telephoneNumber"]`},
		{Key: "profile.app.second_factor", Value: `"off"`},
	} {
		var d api.DraftView
		status, raw := p.do(t, http.MethodPut, "draft", em, k, &d)
		want(t, "save "+k.Key, status, raw, http.StatusOK, "")
		if !d.Critical || len(d.Entries) != 1 || !d.Entries[0].Critical {
			t.Errorf("%s is not critical: %s", k.Key, raw)
		}
		status, raw = p.applySigned(t, em, d.Digest)
		want(t, "apply "+k.Key+" with the permission", status, raw, http.StatusConflict, "change_required")
		status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: k.Key, Drop: true}, nil)
		want(t, "drop "+k.Key, status, raw, http.StatusOK, "")
	}
	if n := len(p.events(events.ConfigChanged, nil)); n != 0 {
		t.Fatalf("%d changes applied", n)
	}
}

// TestStage34d_Change is TESTING.md 274, 275 and 282 on a real core: the
// browser signs the request of the kind change over the digest of the
// draft; request show gives the difference the core made, a replaced
// secret only as replaced; a draft changed after the request makes it
// invalid; approve applies exactly the difference, once; the new secret
// is in force and leaves the core nowhere.
func TestStage34d_Change(t *testing.T) {
	p := startPanelApp(t, "proxy", "", "")
	p.serveReloads(t)
	sock := ipcOf(t, p.r, p.ctl)
	em := p.rescue(t)
	var outputs []string
	keep := func(raw string) string {
		outputs = append(outputs, raw)
		return raw
	}
	// The secret of the service account given inline: the same password,
	// so the directory keeps working.
	for _, k := range []api.DraftValue{
		{Key: "upstream.ad.bind_password_env", Value: `""`},
		{Key: "upstream.ad.bind_password", Value: `"` + tSvcPW + `"`},
		{Key: "ratelimit.allow_cidrs", Value: `["198.51.100.0/24"]`},
	} {
		status, raw := p.do(t, http.MethodPut, "draft", em, k, nil)
		want(t, "save "+k.Key, status, keep(raw), http.StatusOK, "")
	}

	// Without the permission of the server: the summary and its digest;
	// the request needs no permission (§33.5).
	d := p.draftNow(t, em)
	if d.Digest == "" || d.Entries != nil || d.Changes != 3 {
		t.Fatalf("summary: %+v", d)
	}
	var ch webapi.Challenge
	status, raw := p.do(t, http.MethodPost, "session/challenge", em, webapi.ChallengeRequest{Action: "change", Digest: "other"}, &ch)
	want(t, "challenge", status, raw, http.StatusOK, "")
	status, raw = p.do(t, http.MethodPost, "requests", em, webapi.RequestCreate{Kind: api.RequestChange, Digest: d.Digest, ActionProof: webapi.ActionProof{
		Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ActionMessage(ch.Challenge, "change", "other"))}}, nil)
	want(t, "request signed for another digest", status, raw, http.StatusForbidden, "action_unsigned")
	status, raw, first := p.askChange(t, em, d.Digest)
	want(t, "request of the kind change", status, keep(raw), http.StatusOK, "")
	if first.State != api.RequestPending || len(first.Code) != 8 {
		t.Fatalf("request: %s", raw)
	}

	// The difference on the server: the secret only as replaced.
	var shown api.ServerRequest
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/requests/"+first.Code, nil, &shown)
	want(t, "request show", status, keep(raw), http.StatusOK, "")
	if shown.Kind != api.RequestChange || shown.Diff == nil || shown.Diff.Problem != "" || len(shown.Diff.Changes) != 3 {
		t.Fatalf("request show: %s", raw)
	}
	byKey := map[string]api.ChangeEntry{}
	for _, c := range shown.Diff.Changes {
		byKey[c.Key] = c
	}
	if c := byKey["upstream.ad.bind_password"]; c.Secret != api.SecretReplaced || c.From != "" || c.To != "" || !c.Critical {
		t.Errorf("the secret in the difference: %+v", c)
	}
	if c := byKey["upstream.ad.bind_password_env"]; c.From != `"ALDAP_TEST_SVC_PW"` || c.To != `""` || c.Origin != config.OriginFile {
		t.Errorf("the variable in the difference: %+v", c)
	}
	if c := byKey["ratelimit.allow_cidrs"]; c.To != `["198.51.100.0/24"]` || !c.Critical {
		t.Errorf("the networks in the difference: %+v", c)
	}

	// With the permission of the server the console still cannot apply
	// it (274).
	p.permitFor(t, sock, em)
	d = p.draftNow(t, em)
	keep(mustJSON(t, d))
	if !d.Critical || d.Request == nil || d.Request.Code != first.Code {
		t.Fatalf("draft with the permission: %+v", d)
	}
	status, raw = p.applySigned(t, em, d.Digest)
	want(t, "apply a critical draft with the permission", status, raw, http.StatusConflict, "change_required")

	// A change of the draft after the request makes it invalid.
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "ratelimit.allow_cidrs", Value: `["198.51.100.0/25"]`}, nil)
	want(t, "change the draft", status, raw, http.StatusOK, "")
	shown = api.ServerRequest{}
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/requests/"+first.Code, nil, &shown)
	want(t, "request show after the change", status, raw, http.StatusOK, "")
	if shown.State != api.RequestInvalid || shown.Diff != nil {
		t.Fatalf("an invalid request: %s", raw)
	}
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+first.Code+"/approve", api.ApproveRequest{}, nil)
	want(t, "approve an invalid request", status, raw, http.StatusConflict, "answered")
	if d = p.draftNow(t, em); d.Request == nil || d.Request.State != api.RequestInvalid {
		t.Fatalf("the console does not see the invalid request: %+v", d.Request)
	}

	// The request again; a change of a value in force of one of its keys
	// makes it invalid too: only the difference shown is approved.
	status, raw, second := p.askChange(t, em, d.Digest)
	want(t, "second request", status, raw, http.StatusOK, "")
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+second.Code+"/approve", api.ApproveRequest{For: "10m"}, nil)
	want(t, "approve a change for a time", status, raw, http.StatusBadRequest, "bad_request")
	var approved api.ServerRequest
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+second.Code+"/approve", api.ApproveRequest{}, &approved)
	want(t, "approve", status, keep(raw), http.StatusOK, "")
	if approved.State != api.RequestApproved || len(approved.Applied) != 3 || approved.Until != nil {
		t.Fatalf("approved: %s", raw)
	}
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+second.Code+"/approve", api.ApproveRequest{}, nil)
	want(t, "approve twice", status, raw, http.StatusConflict, "answered")

	// The new values are in force, of the origin console; the draft is
	// gone; the console sees the answer (275).
	cfg := p.ctl.daemon().cfg
	if got := cfg.Upstreams["ad"].BindPassword.Reveal(); got != tSvcPW {
		t.Error("the replaced secret is not in force")
	}
	if o := cfg.KeyOrigin("upstream.ad.bind_password"); o != config.OriginConsole {
		t.Errorf("origin of the secret: %q", o)
	}
	if got, _ := cfg.KeyValue("ratelimit.allow_cidrs"); got != `["198.51.100.0/25"]` {
		t.Errorf("allow_cidrs in force: %s", got)
	}
	if d = p.draftNow(t, em); d.Exists || d.Request == nil || d.Request.State != api.RequestApproved {
		t.Fatalf("draft after the approve: %+v", d)
	}
	var values []api.ConsoleValue
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/console/values", nil, &values)
	want(t, "values of the console", status, keep(raw), http.StatusOK, "")
	if len(values) != 3 {
		t.Fatalf("values: %s", raw)
	}
	var changed []events.Record
	waitFor(t, func() bool {
		changed = p.events(events.ConfigChanged, nil)
		return len(changed) == 1
	})
	if e := changed[0]; e.Data["origin"] != "console" || e.Data["by"] != tRescueUser ||
		!strings.Contains(keep(diffOf(t, e)), `{"key":"upstream.ad.bind_password","secret":true}`) {
		t.Fatalf("config_changed: %+v", e)
	}
	schematest.Check(t, changed[0])
	var asked []events.Record
	waitFor(t, func() bool {
		asked = p.events(events.ServerRequest, func(e events.Record) bool { return e.Data["kind"] == api.RequestChange })
		return len(asked) == 4
	})
	actions := map[string]int{}
	for _, e := range asked {
		actions[e.Data["action"].(string)]++
		schematest.Check(t, e)
		keep(mustJSON(t, e))
	}
	if actions["created"] != 2 || actions["invalidated"] != 1 || actions["approved"] != 1 {
		t.Errorf("events of the requests: %v", actions)
	}

	// No secret in the answers, the events or the log.
	outputs = append(outputs, p.r.logs.String())
	for _, s := range []string{tSvcPW, clientPassword, tWebToken, tRescuePass, totp.EncodeSecret(p.b.secret)} {
		for _, out := range outputs {
			if strings.Contains(out, s) {
				t.Fatalf("a secret in the output:\n%s", out)
			}
		}
	}
}

// TestStage34d_ReadOnly is TESTING.md 276 for the requests of the kind
// change: with console_read_only = true none is made, one made before is
// not approved, and request show says why.
func TestStage34d_ReadOnly(t *testing.T) {
	p := startPanelApp(t, "proxy", "", "")
	p.serveReloads(t)
	sock := ipcOf(t, p.r, p.ctl)
	em := p.rescue(t)
	status, raw := p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "ratelimit.allow_cidrs", Value: `["198.51.100.0/24"]`}, nil)
	want(t, "save", status, raw, http.StatusOK, "")
	d := p.draftNow(t, em)
	status, raw, asked := p.askChange(t, em, d.Digest)
	want(t, "request", status, raw, http.StatusOK, "")

	p.reloadFile(t, func(s string) string {
		return strings.Replace(s, "[web.admin]\n", "[web.admin]\nconsole_read_only = true\n", 1)
	})
	var shown api.ServerRequest
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/requests/"+asked.Code, nil, &shown)
	want(t, "request show", status, raw, http.StatusOK, "")
	if shown.Diff == nil || shown.Diff.Problem != api.ProblemReadOnly || len(shown.Diff.Changes) != 1 {
		t.Fatalf("request show with console_read_only: %s", raw)
	}
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+asked.Code+"/approve", api.ApproveRequest{}, nil)
	want(t, "approve with console_read_only", status, raw, http.StatusForbidden, "not_allowed")
	status, raw, _ = p.askChange(t, em, d.Digest)
	want(t, "request with console_read_only", status, raw, http.StatusForbidden, "not_allowed")
	if !strings.Contains(raw, "console_read_only") {
		t.Errorf("the refusal does not name console_read_only: %s", raw)
	}
	if got, _ := p.ctl.daemon().cfg.KeyValue("ratelimit.allow_cidrs"); strings.Contains(got, "198.51.100.0/24") {
		t.Errorf("applied with console_read_only: %s", got)
	}
}

// mustJSON is v as JSON text.
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
