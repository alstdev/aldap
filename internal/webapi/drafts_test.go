package webapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
)

// draftRoutes are the calls of the draft and of the values of the
// console, with the permission of the server and the fresh 2FA code each
// needs (SPEC §33.6).
var draftRoutes = map[string]struct{ permit, sensitive bool }{
	"GET config/key":    {permit: true},
	"POST config/reset": {permit: true, sensitive: true},
	"GET draft":         {},
	"PUT draft":         {},
	"DELETE draft":      {sensitive: true},
	"POST draft/review": {permit: true},
	"POST draft/apply":  {permit: true, sensitive: true},
}

// draftRoute names a route as draftRoutes does.
func draftRoute(rt Route) string { return rt.Method + " " + strings.TrimPrefix(rt.Path, adminPrefix) }

// TestRouteTable_Drafts: the draft belongs to the role admin; saving
// needs no permission of the server, applying needs the permission and a
// fresh code, deleting a fresh code.
func TestRouteTable_Drafts(t *testing.T) {
	n := 0
	for _, rt := range Routes() {
		want, ok := draftRoutes[draftRoute(rt)]
		if !ok {
			continue
		}
		n++
		if rt.MinRole != admin || !rt.Session || rt.App != AppAdmin || rt.Permit != want.permit || rt.Sensitive != want.sensitive {
			t.Errorf("%+v", rt)
		}
	}
	if n != len(draftRoutes) {
		t.Errorf("%d routes of the draft, want %d", n, len(draftRoutes))
	}
}

// fakeDrafts is the draft the core keeps.
type fakeDrafts struct {
	mu    sync.Mutex
	err   error
	calls []string
	// applyErr refuses ApplyChange only.
	applyErr error
	// digest is the digest of the draft ("" = "d1").
	digest string
	// seen are the explanations closed, by account.
	seen map[string][]string
}

func (f *fakeDrafts) Guides(account string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[account], f.err
}

func (f *fakeDrafts) GuideSeen(account, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	if f.seen == nil {
		f.seen = map[string][]string{}
	}
	f.seen[account] = append(f.seen[account], name)
	return nil
}

// setDigest changes the digest the draft has from now on.
func (f *fakeDrafts) setDigest(d string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.digest = d
}

func (f *fakeDrafts) note(call string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	return f.err
}

func (f *fakeDrafts) noted() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// draftTestSecret is the value of a secret of the draft that never leaves
// the core.
const draftTestSecret = "draft-secret-never-shown"

func (f *fakeDrafts) view() api.DraftView {
	at := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	f.mu.Lock()
	digest := f.digest
	f.mu.Unlock()
	if digest == "" {
		digest = "d1"
	}
	return api.DraftView{Exists: true, Changes: 2, Started: &at, Changed: &at, Digest: digest, Entries: []api.DraftEntry{
		{Key: "ratelimit.ip.window", Type: "duration", Value: `"5m"`, Current: `"1m"`},
		{Key: "upstream.corp.bind_password", Type: "secret", Value: `"` + draftTestSecret + `"`, Current: `"` + draftTestSecret + `"`, Secret: true, Critical: true},
	}}
}

func (f *fakeDrafts) ConfigKey(key string) (api.KeyInfo, error) {
	return api.KeyInfo{Key: key, Type: "secret", Value: `"` + draftTestSecret + `"`, Secret: true}, f.note("key " + key)
}

func (f *fakeDrafts) Draft(account string) (api.DraftView, error) {
	return f.view(), f.note("draft " + account)
}

func (f *fakeDrafts) SaveDraft(account, name string, v api.DraftValue) (api.DraftView, error) {
	return f.view(), f.note(fmt.Sprintf("save %s %s %s %s", account, name, v.Key, v.Value))
}

func (f *fakeDrafts) DeleteDraft(account string) error { return f.note("delete " + account) }

func (f *fakeDrafts) ReviewDraft(account string) (api.DraftView, error) {
	return f.view(), f.note("review " + account)
}

func (f *fakeDrafts) ApplyDraft(_ context.Context, account, digest, by, ip string) (DraftApplied, error) {
	return DraftApplied{Keys: []string{"ratelimit.ip.window"}}, f.note(fmt.Sprintf("apply %s %s %s %s", account, digest, by, ip))
}

func (f *fakeDrafts) ResetValue(_ context.Context, key, by, ip string) error {
	return f.note(fmt.Sprintf("reset %s %s %s", key, by, ip))
}

func (f *fakeDrafts) PrepareChange(account, digest string) (string, error) {
	return "print-" + digest, f.note(fmt.Sprintf("prepare %s %s", account, digest))
}

func (f *fakeDrafts) ChangeDiff(account, diffSum string) (api.ChangeDiff, error) {
	return api.ChangeDiff{Changes: []api.ChangeEntry{
		{Key: "ratelimit.ip.window", From: `"1m"`, To: `"5m"`},
		{Key: "upstream.corp.bind_password", Secret: api.SecretReplaced, Critical: true},
	}}, f.note(fmt.Sprintf("diff %s %s", account, diffSum))
}

func (f *fakeDrafts) ApplyChange(_ context.Context, account, diffSum, by, ip string) (DraftApplied, error) {
	err := f.note(fmt.Sprintf("change %s %s %s %s", account, diffSum, by, ip))
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		err = f.applyErr
	}
	return DraftApplied{Keys: []string{"ratelimit.ip.window", "upstream.corp.bind_password"}, Restart: []string{}}, err
}

func withDrafts(d Drafts) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Drafts = d }
}

// draftOf reads the draft of the session.
func draftOf(t *testing.T, r resp) api.DraftView {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("draft: %d %s", r.status, r.body)
	}
	var d api.DraftView
	if err := json.Unmarshal(r.body, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestDrafts_Permit is TESTING.md 270 at the level of the API: without
// the permission of the server a session saves into its draft and learns
// only that it exists, how many changes it has and when it changed; with
// the permission it sees the values, never those of a secret.
func TestDrafts_Permit(t *testing.T) {
	d := &fakeDrafts{}
	e, _, ls := permitEnv(t, 1, withDrafts(d))
	l := ls[0]
	r := e.as(l, http.MethodPut, "draft", api.DraftValue{Key: "ratelimit.ip.window", Value: `"5m"`})
	got := draftOf(t, r)
	// The salted digest stays: the browser signs a request of the kind
	// change over it.
	if !got.Exists || got.Changes != 2 || got.Changed == nil || got.Digest != "d1" || got.Entries != nil || strings.Contains(string(r.body), "ratelimit") {
		t.Fatalf("saved without the permission: %s", r.body)
	}
	if calls := d.noted(); len(calls) != 1 || calls[0] != `save k-admin0 admin0 ratelimit.ip.window "5m"` {
		t.Fatalf("calls: %v", calls)
	}
	if got := draftOf(t, e.as(l, http.MethodGet, "draft", nil)); got.Entries != nil || got.Errors != nil || got.Critical {
		t.Fatalf("draft without the permission: %+v", got)
	}
	for _, c := range []struct{ method, path string }{{http.MethodGet, "config/key?key=ratelimit.ip.window"}, {http.MethodPost, "draft/review"},
		{http.MethodPost, "draft/apply"}, {http.MethodPost, "config/reset"}} {
		if r := e.as(l, c.method, c.path, nil); r.status != http.StatusForbidden || r.code() != "permit_required" {
			t.Errorf("%s %s without the permission: %d %s", c.method, c.path, r.status, r.body)
		}
	}

	code := e.askCode(l)
	if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	r = e.as(l, http.MethodGet, "draft", nil)
	got = draftOf(t, r)
	if got.Digest != "d1" || len(got.Entries) != 2 || got.Entries[0].Value != `"5m"` {
		t.Fatalf("draft with the permission: %s", r.body)
	}
	if strings.Contains(string(r.body), draftTestSecret) {
		t.Error("the draft shows a secret")
	}
	r = e.as(l, http.MethodGet, "config/key?key=upstream.corp.bind_password", nil)
	if r.status != http.StatusOK || strings.Contains(string(r.body), draftTestSecret) {
		t.Errorf("key: %d %s", r.status, r.body)
	}
}

// TestDrafts_Apply is TESTING.md 272 at the level of the API: applying
// needs the signature of the browser over a challenge that names the
// digest of the draft; another digest, another action or none is
// refused, and the refusals of the core keep their codes.
func TestDrafts_Apply(t *testing.T) {
	d := &fakeDrafts{}
	e, _, ls := permitEnv(t, 1, withDrafts(d))
	l := ls[0]
	code := e.askCode(l)
	if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	signed := func(action, digest string) ActionProof {
		ch, r := e.challenge(l, action, digest)
		if r.status != http.StatusOK {
			t.Fatalf("challenge: %d %s", r.status, r.body)
		}
		return ActionProof{Challenge: ch.Challenge, Signature: testKey.sign(t, ActionMessage(ch.Challenge, action, digest))}
	}
	for name, body := range map[string]DraftApply{
		"unsigned":     {Digest: "d1"},
		"other digest": {Digest: "d1", ActionProof: signed(actionApply, "d2")},
		"other action": {Digest: "d1", ActionProof: signed(actionRequest, "d1")},
	} {
		if r := e.as(l, http.MethodPost, "draft/apply", body); r.status != http.StatusForbidden || r.code() != "action_unsigned" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := e.as(l, http.MethodPost, "draft/apply", DraftApply{ActionProof: ActionProof{Challenge: "c", Signature: "s"}}); r.status != http.StatusBadRequest {
		t.Errorf("no digest: %d %s", r.status, r.body)
	}
	for _, c := range []struct {
		err  error
		code string
	}{{api.ErrDraftChanged, "draft_changed"}, {api.ErrDraftDiverged, "draft_diverged"}, {api.ErrDraftInvalid, "draft_invalid"},
		{api.ErrChangeRequired, "change_required"}, {api.ErrNotAllowed, "not_allowed"}} {
		d.mu.Lock()
		d.err = fmt.Errorf("wrapped: %w", c.err)
		d.mu.Unlock()
		if r := e.as(l, http.MethodPost, "draft/apply", DraftApply{Digest: "d1", ActionProof: signed(actionApply, "d1")}); r.code() != c.code {
			t.Errorf("%v: %d %s", c.err, r.status, r.body)
		}
	}
	d.mu.Lock()
	d.err = nil
	d.mu.Unlock()
	r := e.as(l, http.MethodPost, "draft/apply", DraftApply{Digest: "d1", ActionProof: signed(actionApply, "d1")})
	if r.status != http.StatusOK || !strings.Contains(string(r.body), `"restart":[]`) {
		t.Fatalf("apply: %d %s", r.status, r.body)
	}
	calls := d.noted()
	if last := calls[len(calls)-1]; last != "apply k-admin0 d1 admin0 "+browserIP {
		t.Errorf("apply call: %s", last)
	}

	// A fresh code is needed to apply and to delete.
	e.pass(l, e.web.Admin.StepUpAfter.D()+time.Second)
	for _, c := range []struct {
		method, path string
		body         any
	}{{http.MethodPost, "draft/apply", DraftApply{Digest: "d1", ActionProof: signed(actionApply, "d1")}}, {http.MethodDelete, "draft", nil},
		{http.MethodPost, "config/reset", ValueReset{Key: "ratelimit.ip.window"}}} {
		if r := e.as(l, c.method, c.path, c.body); r.status != http.StatusForbidden || r.code() != "step_up_required" {
			t.Errorf("%s %s with an old code: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	// Saving needs neither.
	if r := e.as(l, http.MethodPut, "draft", api.DraftValue{Key: "ratelimit.ip.window", Value: `"2m"`}); r.status != http.StatusOK {
		t.Errorf("save with an old code: %d %s", r.status, r.body)
	}
}

// TestDrafts_Delete: deleting the draft and reviewing it are audited as
// actions of the administrator; other roles have no draft.
func TestDrafts_Delete(t *testing.T) {
	d := &fakeDrafts{}
	e, _, ls := permitEnv(t, 1, withDrafts(d))
	l := ls[0]
	if r := e.as(l, http.MethodDelete, "draft", nil); r.status != http.StatusNoContent {
		t.Fatalf("delete: %d %s", r.status, r.body)
	}
	got := 0
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionDraftDelete && ev.Data["by"] == "admin0" {
			got++
		}
	}
	if got != 1 {
		t.Errorf("%d events of the deletion", got)
	}
	op := e.sessionAs("op", config.RoleOperator)
	for route := range draftRoutes {
		method, path, _ := strings.Cut(route, " ")
		if r := e.as(op, method, path, nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
			t.Errorf("%s as operator: %d %s", route, r.status, r.body)
		}
	}
}

// TestDrafts_NoStore: without the store there is no draft.
func TestDrafts_NoStore(t *testing.T) {
	e, _, ls := permitEnv(t, 1)
	if r := e.as(ls[0], http.MethodPut, "draft", api.DraftValue{Key: "ratelimit.ip.window", Value: `"5m"`}); r.status != http.StatusConflict || r.code() != "no_store" {
		t.Errorf("save without the store: %d %s", r.status, r.body)
	}
}

// TestGuides is TESTING 343 for the calls: an explanation one
// administrator closed stays for another; without a store there is nothing
// to keep it in.
func TestGuides(t *testing.T) {
	e, _, ls := permitEnv(t, 2, withDrafts(&fakeDrafts{}))
	seen := func(l Login) []string {
		t.Helper()
		var g Guides
		r := e.as(l, http.MethodGet, "guides", nil)
		if r.status != http.StatusOK || json.Unmarshal(r.body, &g) != nil || g.Seen == nil {
			t.Fatalf("guides: %d %s", r.status, r.body)
		}
		return g.Seen
	}
	if got := seen(ls[0]); len(got) != 0 {
		t.Fatalf("closed before anybody saw it: %v", got)
	}
	if r := e.as(ls[0], http.MethodPost, "guides/"+GuideApproveMode+"/seen", struct{}{}); r.status != http.StatusNoContent {
		t.Fatalf("close: %d %s", r.status, r.body)
	}
	if got := seen(ls[0]); len(got) != 1 || got[0] != GuideApproveMode {
		t.Errorf("after the close: %v", got)
	}
	if got := seen(ls[1]); len(got) != 0 {
		t.Errorf("closed for another administrator: %v", got)
	}
	if r := e.as(ls[0], http.MethodPost, "guides/unknown/seen", struct{}{}); r.status != http.StatusNotFound {
		t.Errorf("an unknown explanation: %d %s", r.status, r.body)
	}
	bare, _, bl := permitEnv(t, 1)
	if r := bare.as(bl[0], http.MethodGet, "guides", nil); r.status != http.StatusConflict || r.code() != "no_store" {
		t.Errorf("without a store: %d %s", r.status, r.body)
	}
}
