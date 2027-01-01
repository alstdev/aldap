package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// permitFor asks for the permission of the server for the session with
// the signature of the browser and approves it on the IPC socket.
func (p *panelRun) permitFor(t *testing.T, sock http.Handler, l webapi.Login) {
	t.Helper()
	var ch webapi.Challenge
	status, raw := p.do(t, http.MethodPost, "session/challenge", l, webapi.ChallengeRequest{Action: "request", Digest: api.RequestSession}, &ch)
	want(t, "challenge of the request", status, raw, http.StatusOK, "")
	var asked webapi.Permit
	status, raw = p.do(t, http.MethodPost, "requests", l, webapi.RequestCreate{Kind: api.RequestSession, ActionProof: webapi.ActionProof{
		Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ActionMessage(ch.Challenge, "request", api.RequestSession))}}, &asked)
	want(t, "signed request", status, raw, http.StatusOK, "")
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+asked.Code+"/approve", api.ApproveRequest{For: "30m"}, nil)
	want(t, "approve", status, raw, http.StatusOK, "")
}

// applySigned applies the draft of digest with the signature of the
// browser.
func (p *panelRun) applySigned(t *testing.T, l webapi.Login, digest string) (int, string) {
	t.Helper()
	var ch webapi.Challenge
	status, raw := p.do(t, http.MethodPost, "session/challenge", l, webapi.ChallengeRequest{Action: "apply", Digest: digest}, &ch)
	want(t, "challenge of the apply", status, raw, http.StatusOK, "")
	return p.do(t, http.MethodPost, "draft/apply", l, webapi.DraftApply{Digest: digest, ActionProof: webapi.ActionProof{
		Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ActionMessage(ch.Challenge, "apply", digest))}}, nil)
}

// configKey returns one key of the configuration in force as the view of
// level 3 shows it.
func (p *panelRun) configKey(t *testing.T, l webapi.Login, key string) config.KeyView {
	t.Helper()
	var view webapi.ConfigView
	status, raw := p.do(t, http.MethodGet, "config", l, nil, &view)
	want(t, "view", status, raw, http.StatusOK, "")
	for _, k := range view.Keys {
		if k.Key == key {
			return k
		}
	}
	t.Fatalf("no key %s in the view", key)
	return config.KeyView{}
}

// TestStage34c_Draft is TESTING.md 270–273, 277 and 286 on a real core:
// a draft is saved without the permission of the server and shows only
// its summary; a key of the start is refused; an invalid draft is kept
// and shows the errors of the check; with the permission and the
// signature of the browser the draft applies, the value has the origin
// console, the event config_changed names the keys; a key changed since
// it entered a draft is refused until reviewed; the IPC socket lists and
// returns the values of the console and shows, deletes the drafts; no
// secret leaves the core.
func TestStage34c_Draft(t *testing.T) {
	p := startPanelApp(t, "proxy", "", "")
	p.serveReloads(t)
	srv := api.New(apiOptions(p.r.d, p.ctl, nil))
	if err := srv.Configure(p.r.d.cfg.API, p.r.d.opts.Secrets); err != nil {
		t.Fatal(err)
	}
	sock := srv.IPCHandler()
	em := p.rescue(t)
	var outputs []string

	// Without the permission: saved, the summary only.
	var d api.DraftView
	status, raw := p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.shutdown_timeout", Value: `"20m"`}, &d)
	want(t, "save without the permission", status, raw, http.StatusOK, "")
	if !d.Exists || d.Changes != 1 || d.Digest == "" || d.Entries != nil || strings.Contains(raw, "20m") {
		t.Fatalf("saved draft without the permission: %s", raw)
	}
	// A key of the start, a group of console_edit and a value that is no
	// JSON are refused; a value of the wrong type is kept (277, 272).
	for _, k := range []api.DraftValue{{Key: "server.mode", Value: `"vault"`}, {Key: "web.admin.permit_max", Value: `"2h"`},
		{Key: "store", Value: `{}`}, {Key: "server.shutdown_timeout", Value: `20m`}, {Key: "no.such.key", Value: `1`}} {
		status, raw = p.do(t, http.MethodPut, "draft", em, k, nil)
		want(t, "save "+k.Key+" "+k.Value, status, raw, http.StatusBadRequest, "")
	}
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.max_connections", Value: `"many"`}, &d)
	want(t, "save of the wrong type", status, raw, http.StatusOK, "")
	if d.Changes != 2 {
		t.Fatalf("draft: %s", raw)
	}
	status, raw = p.do(t, http.MethodGet, "config/key?key=server.shutdown_timeout", em, nil, nil)
	want(t, "key without the permission", status, raw, http.StatusForbidden, "permit_required")

	// With the permission: the values, the errors of the check.
	p.permitFor(t, sock, em)
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodGet, "draft", em, nil, &d)
	want(t, "draft with the permission", status, raw, http.StatusOK, "")
	if len(d.Entries) != 2 || d.Digest == "" || len(d.Errors) == 0 || d.Errors[0].Path != "server.max_connections" {
		t.Fatalf("draft with the permission: %s", raw)
	}
	status, raw = p.applySigned(t, em, d.Digest)
	want(t, "apply an invalid draft", status, raw, http.StatusConflict, "draft_invalid")
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.max_connections", Value: `-5`}, &d)
	want(t, "save a value the checks refuse", status, raw, http.StatusOK, "")
	if len(d.Errors) == 0 || !strings.Contains(d.Errors[0].Path, "server.max_connections") {
		t.Fatalf("errors of the check: %s", raw)
	}
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.max_connections", Drop: true}, &d)
	want(t, "drop", status, raw, http.StatusOK, "")
	if d.Changes != 1 || len(d.Errors) != 0 || d.Critical || d.Stale {
		t.Fatalf("draft after the drop: %s", raw)
	}

	// The signature of another digest or action is refused (282).
	var ch webapi.Challenge
	status, raw = p.do(t, http.MethodPost, "session/challenge", em, webapi.ChallengeRequest{Action: "apply", Digest: "other"}, &ch)
	want(t, "challenge", status, raw, http.StatusOK, "")
	status, raw = p.do(t, http.MethodPost, "draft/apply", em, webapi.DraftApply{Digest: d.Digest, ActionProof: webapi.ActionProof{
		Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ActionMessage(ch.Challenge, "apply", "other"))}}, nil)
	want(t, "apply signed for another digest", status, raw, http.StatusForbidden, "action_unsigned")

	// Applied: the value of the console is in force (273).
	var applied webapi.DraftApplied
	status, raw = p.applySigned(t, em, d.Digest)
	want(t, "apply", status, raw, http.StatusOK, "")
	if err := json.Unmarshal([]byte(raw), &applied); err != nil || strings.Join(applied.Keys, ",") != "server.shutdown_timeout" || len(applied.Restart) != 0 {
		t.Fatalf("applied: %s %v", raw, err)
	}
	if k := p.configKey(t, em, "server.shutdown_timeout"); k.Origin != config.OriginConsole || k.Value != `"20m0s"` {
		t.Fatalf("value in force: %+v", k)
	}
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodGet, "draft", em, nil, &d)
	want(t, "draft after the apply", status, raw, http.StatusOK, "")
	if d.Exists {
		t.Fatalf("the draft stayed: %s", raw)
	}
	var changed []events.Record
	waitFor(t, func() bool {
		changed = p.events(events.ConfigChanged, nil)
		return len(changed) == 1
	})
	if e := changed[0]; e.Data["origin"] != "console" || e.Data["by"] != tRescueUser || e.Level != events.LevelMedium || e.Data["changes"] != nil {
		t.Fatalf("config_changed: %+v", e)
	}
	schematest.Check(t, changed[0])

	// The IPC socket lists the value of the console.
	var values []api.ConsoleValue
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/console/values", nil, &values)
	want(t, "values of the admin panel", status, raw, http.StatusOK, "")
	if len(values) != 1 || values[0].Key != "server.shutdown_timeout" || values[0].By != tRescueUser || !values[0].Applies {
		t.Fatalf("values: %s", raw)
	}

	// A key that changed since it entered the draft is refused until
	// reviewed (272).
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.shutdown_timeout", Value: `"30m"`}, &d)
	want(t, "second draft", status, raw, http.StatusOK, "")
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/console/values/reset", api.ResetRequest{Keys: []string{"server.shutdown_timeout"}}, nil)
	want(t, "reset on the server", status, raw, http.StatusOK, "")
	if k := p.configKey(t, em, "server.shutdown_timeout"); k.Origin == config.OriginConsole {
		t.Fatalf("value after the reset: %+v", k)
	}
	waitFor(t, func() bool {
		changed = p.events(events.ConfigChanged, func(e events.Record) bool { return e.Data["origin"] == "file" })
		return len(changed) == 1
	})
	if e := changed[0]; e.Data["by"] != "ipc" || e.Data["changes"] != nil {
		t.Fatalf("config_changed of the reset: %+v", e)
	}
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodGet, "draft", em, nil, &d)
	want(t, "draft after the reset", status, raw, http.StatusOK, "")
	if len(d.Entries) != 1 || !d.Entries[0].Diverged || !d.Stale {
		t.Fatalf("diverged draft: %s", raw)
	}
	status, raw = p.applySigned(t, em, d.Digest)
	want(t, "apply a diverged draft", status, raw, http.StatusConflict, "draft_diverged")
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodPost, "draft/review", em, struct{}{}, &d)
	want(t, "review", status, raw, http.StatusOK, "")
	if d.Entries[0].Diverged || d.Stale {
		t.Fatalf("reviewed draft: %s", raw)
	}

	// The draft on the server: shown, then deleted.
	var list []api.DraftView
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/drafts", nil, &list)
	want(t, "drafts", status, raw, http.StatusOK, "")
	if len(list) != 1 || list[0].Entries != nil || list[0].Changes != 1 || list[0].Name != tRescueUser {
		t.Fatalf("list of the drafts: %s", raw)
	}
	var shown api.DraftView
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/drafts/"+strings.ToUpper(tRescueUser), nil, &shown)
	want(t, "draft show", status, raw, http.StatusOK, "")
	if len(shown.Entries) != 1 || shown.Entries[0].Value != `"30m"` {
		t.Fatalf("draft show: %s", raw)
	}
	outputs = append(outputs, raw)
	status, raw = ipcCall(t, sock, http.MethodDelete, "/v1/drafts/"+tRescueUser, nil, nil)
	want(t, "draft delete", status, raw, http.StatusNoContent, "")
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodGet, "draft", em, nil, &d)
	want(t, "draft after the delete", status, raw, http.StatusOK, "")
	if d.Exists {
		t.Fatalf("the draft stayed: %s", raw)
	}
	waitFor(t, func() bool {
		return len(p.events(events.AdminAction, func(e events.Record) bool { return e.Data["action"] == webapi.ActionDraftDelete })) == 1
	})
	for _, e := range p.events(events.ConfigChanged, nil) {
		schematest.Check(t, e)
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

// valueRecords are the records of the log of values of p, the newest
// first, as «key: from -> to», with (secret) in place of the values of a
// secret and the origin, by and the address after them.
func valueRecords(t *testing.T, ctl *controller) []string {
	t.Helper()
	v, err := ctl.ValueChanges(changes.Query{})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(v.Entries))
	for _, e := range v.Entries {
		values := e.From + " -> " + e.To
		if e.Secret {
			values = "(secret)" + e.From + e.To
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s: %s %s %s %s", e.Key, values, e.Origin, e.By, e.IP)))
	}
	return out
}

// ipcOf is the IPC socket of the controller of p; like startAPI, it
// gives the controller its API server.
func ipcOf(t *testing.T, r *running, ctl *controller) http.Handler {
	t.Helper()
	srv := api.New(apiOptions(r.d, ctl, nil))
	if err := srv.Configure(r.d.cfg.API, r.d.opts.Secrets); err != nil {
		t.Fatal(err)
	}
	ctl.apiSrv.Store(srv)
	return srv.IPCHandler()
}

// TestStage34c_DraftSurvives is TESTING.md 271 on a real core: a draft
// outlives a rejected request, the end of the permission, the end of the
// session and a restart of the core; a value of the console applies again
// after the restart.
func TestStage34c_DraftSurvives(t *testing.T) {
	p := startPanelApp(t, "proxy", "", "")
	p.serveReloads(t)
	sock := ipcOf(t, p.r, p.ctl)
	em := p.rescue(t)
	draftChanges := func(l webapi.Login) int {
		t.Helper()
		var d api.DraftView
		status, raw := p.do(t, http.MethodGet, "draft", l, nil, &d)
		want(t, "draft", status, raw, http.StatusOK, "")
		return d.Changes
	}
	status, raw := p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.shutdown_timeout", Value: `"20m"`}, nil)
	want(t, "save", status, raw, http.StatusOK, "")

	// A rejected request.
	var ch webapi.Challenge
	status, raw = p.do(t, http.MethodPost, "session/challenge", em, webapi.ChallengeRequest{Action: "request", Digest: api.RequestSession}, &ch)
	want(t, "challenge", status, raw, http.StatusOK, "")
	var asked webapi.Permit
	status, raw = p.do(t, http.MethodPost, "requests", em, webapi.RequestCreate{Kind: api.RequestSession, ActionProof: webapi.ActionProof{
		Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ActionMessage(ch.Challenge, "request", api.RequestSession))}}, &asked)
	want(t, "request", status, raw, http.StatusOK, "")
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/"+asked.Code+"/reject", nil, nil)
	want(t, "reject", status, raw, http.StatusNoContent, "")
	if n := draftChanges(em); n != 1 {
		t.Fatalf("draft after a rejected request: %d changes", n)
	}

	// The permission: a value applied, another key saved; the permission
	// ends.
	p.permitFor(t, sock, em)
	var d api.DraftView
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.max_connections", Value: `30`}, &d)
	want(t, "save", status, raw, http.StatusOK, "")
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.shutdown_timeout", Drop: true}, nil)
	want(t, "drop", status, raw, http.StatusOK, "")
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodGet, "draft", em, nil, &d)
	want(t, "draft", status, raw, http.StatusOK, "")
	status, raw = p.applySigned(t, em, d.Digest)
	want(t, "apply", status, raw, http.StatusOK, "")
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.shutdown_timeout", Value: `"25m"`}, nil)
	want(t, "save after the apply", status, raw, http.StatusOK, "")
	status, raw = ipcCall(t, sock, http.MethodPost, "/v1/requests/revoke-all", nil, nil)
	want(t, "revoke", status, raw, http.StatusOK, "")
	if n := draftChanges(em); n != 1 {
		t.Fatalf("draft after the end of the permission: %d changes", n)
	}

	// The end of the session: a new session of the account sees it.
	status, raw = p.do(t, http.MethodPost, "logout", em, nil, nil)
	want(t, "logout", status, raw, http.StatusNoContent, "")
	em = p.rescue(t)
	if n := draftChanges(em); n != 1 {
		t.Fatalf("draft after a new sign-in: %d changes", n)
	}

	// A restart of the core.
	p.stopWeb()
	if cur := p.ctl.cur.Load(); cur != nil {
		cur.stop()
	}
	p.r.d.stop()
	p.r.d.state.close()
	r2 := restart(t, p.r)
	ctl2 := r2.controller()
	sock2 := ipcOf(t, r2, ctl2)
	var shown api.DraftView
	status, raw = ipcCall(t, sock2, http.MethodGet, "/v1/drafts/"+tRescueUser, nil, &shown)
	want(t, "draft after the restart", status, raw, http.StatusOK, "")
	if len(shown.Entries) != 1 || shown.Entries[0].Key != "server.shutdown_timeout" || shown.Entries[0].Value != `"25m"` {
		t.Fatalf("draft after the restart: %s", raw)
	}
	var values []api.ConsoleValue
	status, raw = ipcCall(t, sock2, http.MethodGet, "/v1/console/values", nil, &values)
	want(t, "values after the restart", status, raw, http.StatusOK, "")
	if len(values) != 1 || values[0].Key != "server.max_connections" || !values[0].Applies {
		t.Fatalf("values after the restart: %s", raw)
	}
	if got := r2.d.cfg.Server.MaxConnections; got != 30 || r2.d.cfg.KeyOrigin("server.max_connections") != config.OriginConsole {
		t.Fatalf("max_connections after the restart: %d %s", got, r2.d.cfg.KeyOrigin("server.max_connections"))
	}
}

// TestStage34c_ReadOnly is TESTING.md 276 for the values of the console:
// with console_read_only = true no value of the console applies and none
// is deleted, a draft is not applied and a key does not return to the
// file from the console; the view with the permission works.
func TestStage34c_ReadOnly(t *testing.T) {
	p := startPanelApp(t, "proxy", "", "")
	p.serveReloads(t)
	sock := ipcOf(t, p.r, p.ctl)
	em := p.rescue(t)
	p.permitFor(t, sock, em)
	var d api.DraftView
	status, raw := p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.shutdown_timeout", Value: `"20m"`}, &d)
	want(t, "save", status, raw, http.StatusOK, "")
	status, raw = p.applySigned(t, em, d.Digest)
	want(t, "apply", status, raw, http.StatusOK, "")

	p.reloadFile(t, func(s string) string {
		return strings.Replace(s, "[web.admin]\n", "[web.admin]\nconsole_read_only = true\n", 1)
	})
	if k := p.configKey(t, em, "server.shutdown_timeout"); k.Origin == config.OriginConsole {
		t.Fatalf("a value of the admin panel applies with console_read_only: %+v", k)
	}
	var values []api.ConsoleValue
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/console/values", nil, &values)
	want(t, "values", status, raw, http.StatusOK, "")
	if len(values) != 1 || values[0].Applies {
		t.Fatalf("values with console_read_only: %s", raw)
	}
	d = api.DraftView{}
	status, raw = p.do(t, http.MethodPut, "draft", em, api.DraftValue{Key: "server.shutdown_timeout", Value: `"30m"`}, &d)
	want(t, "save with console_read_only", status, raw, http.StatusOK, "")
	status, raw = p.applySigned(t, em, d.Digest)
	want(t, "apply with console_read_only", status, raw, http.StatusForbidden, "not_allowed")
	if !strings.Contains(raw, "console_read_only") {
		t.Errorf("the refusal does not name console_read_only: %s", raw)
	}
	status, raw = p.do(t, http.MethodPost, "config/reset", em, webapi.ValueReset{Key: "server.shutdown_timeout"}, nil)
	want(t, "reset with console_read_only", status, raw, http.StatusForbidden, "not_allowed")
	status, raw = ipcCall(t, sock, http.MethodGet, "/v1/console/values", nil, &values)
	want(t, "values", status, raw, http.StatusOK, "")
	if len(values) != 1 {
		t.Fatalf("a value was deleted: %s", raw)
	}
}
