package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
)

// askChange creates a request of the kind change for the draft of digest
// with the signature of the browser of the tests.
func (e *env) askChange(l Login, digest string) resp {
	e.t.Helper()
	ch, r := e.challenge(l, actionChange, digest)
	if r.status != http.StatusOK {
		e.t.Fatalf("challenge: %d %s", r.status, r.body)
	}
	return e.as(l, http.MethodPost, "requests", RequestCreate{Kind: api.RequestChange, Digest: digest,
		ActionProof: ActionProof{Challenge: ch.Challenge, Signature: testKey.sign(e.t, ActionMessage(ch.Challenge, actionChange, digest))}})
}

// changeCode creates a request of the kind change and returns its code.
func (e *env) changeCode(l Login, digest string) string {
	e.t.Helper()
	r := e.askChange(l, digest)
	if r.status != http.StatusOK {
		e.t.Fatalf("request change: %d %s", r.status, r.body)
	}
	var c api.ChangeRequest
	if err := json.Unmarshal(r.body, &c); err != nil {
		e.t.Fatal(err)
	}
	if c.State != api.RequestPending || len(c.Code) != requestCodeLen {
		e.t.Fatalf("request change: %s", r.body)
	}
	return c.Code
}

// TestChange_Create is TESTING.md 282 for the request of the kind change:
// the signature of the browser names the action change and the digest of
// the draft; without it, with another action or another digest the core
// makes no request. No permission of the server is needed; a second
// click gives the same request.
func TestChange_Create(t *testing.T) {
	d := &fakeDrafts{}
	e, _, ls := permitEnv(t, 1, withDrafts(d))
	l := ls[0]
	signed := func(action, digest string) ActionProof {
		ch, r := e.challenge(l, action, digest)
		if r.status != http.StatusOK {
			t.Fatalf("challenge: %d %s", r.status, r.body)
		}
		return ActionProof{Challenge: ch.Challenge, Signature: testKey.sign(t, ActionMessage(ch.Challenge, action, digest))}
	}
	for name, proof := range map[string]ActionProof{
		"none":           {},
		"other action":   signed(actionApply, "d1"),
		"request action": signed(actionRequest, "d1"),
		"other digest":   signed(actionChange, "d2"),
	} {
		r := e.as(l, http.MethodPost, "requests", RequestCreate{Kind: api.RequestChange, Digest: "d1", ActionProof: proof})
		if r.status != http.StatusForbidden || r.code() != "action_unsigned" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := e.as(l, http.MethodPost, "requests", RequestCreate{Kind: api.RequestChange}); r.status != http.StatusBadRequest {
		t.Errorf("without a digest: %d %s", r.status, r.body)
	}
	if calls := d.noted(); len(calls) != 0 {
		t.Fatalf("the core was asked: %v", calls)
	}
	code := e.changeCode(l, "d1")
	if again := e.changeCode(l, "d1"); again != code {
		t.Errorf("a second click made a second request: %s, %s", code, again)
	}
	if calls := d.noted(); len(calls) != 2 || calls[0] != "prepare k-admin0 d1" {
		t.Errorf("calls: %v", calls)
	}
	created := e.requestEvents(RequestCreated)
	if len(created) != 1 || created[0].Data["kind"] != api.RequestChange || created[0].Account != "admin0" {
		t.Fatalf("events: %+v", created)
	}
	if pm := e.permitOfSession(l); pm.State != PermitNone || pm.Code != "" {
		t.Errorf("the request of the kind change shows as a permission: %+v", pm)
	}
	got := draftOf(t, e.as(l, http.MethodGet, "draft", nil))
	if got.Request == nil || got.Request.Code != code || got.Request.State != api.RequestPending || got.Entries != nil {
		t.Errorf("the draft without the permission: %+v", got)
	}
}

// TestChange_Refused: a draft the core cannot apply on the server is no
// request; the reason comes back as for applying.
func TestChange_Refused(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{api.ErrDraftChanged, http.StatusConflict, "draft_changed"},
		{api.ErrDraftDiverged, http.StatusConflict, "draft_diverged"},
		{api.ErrDraftInvalid, http.StatusConflict, "draft_invalid"},
		{api.ErrNotAllowed, http.StatusForbidden, "not_allowed"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			d := &fakeDrafts{err: tc.err}
			e, _, ls := permitEnv(t, 1, withDrafts(d))
			if r := e.askChange(ls[0], "d1"); r.status != tc.status || r.code() != tc.code {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if n := len(e.requestEvents(RequestCreated)); n != 0 {
				t.Errorf("%d requests created", n)
			}
		})
	}
}

// TestChange_Approve is TESTING.md 274 and 275 at the level of the API:
// request show gives the difference the core makes, a secret only as
// replaced; approve applies the draft whose difference has the print of
// the request, once, and gives no permission; --for is refused.
func TestChange_Approve(t *testing.T) {
	d := &fakeDrafts{}
	e, _, ls := permitEnv(t, 1, withDrafts(d))
	l := ls[0]
	code := e.changeCode(l, "d1")
	shown, err := e.s.ServerRequest(code)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(shown)
	if shown.Kind != api.RequestChange || shown.Diff == nil || len(shown.Diff.Changes) != 2 || shown.Diff.Changes[1].Secret != api.SecretReplaced ||
		shown.Diff.Changes[1].From != "" || shown.Diff.Changes[1].To != "" || strings.Contains(string(raw), draftTestSecret) {
		t.Fatalf("request show: %s", raw)
	}
	if list := e.s.ServerRequests(); len(list) != 1 || list[0].Diff != nil || list[0].Code != "" {
		t.Errorf("the list shows a difference or the code: %+v", list)
	}
	if _, err := e.s.ApproveRequest(context.Background(), code, 20*time.Minute, "ipc"); !errors.Is(err, api.ErrBadRequest) {
		t.Errorf("for on a change: %v", err)
	}
	got, err := e.s.ApproveRequest(context.Background(), strings.ToLower(code[:4]+"-"+code[4:]), 0, "ipc")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != api.RequestApproved || got.Until != nil || len(got.Applied) != 2 {
		t.Errorf("approved: %+v", got)
	}
	calls := d.noted()
	if last := calls[len(calls)-1]; last != "change k-admin0 print-d1 admin0 "+browserIP {
		t.Errorf("applied: %v", calls)
	}
	if e.permitOfSession(l).State != PermitNone {
		t.Error("a request of the kind change gave a permission")
	}
	if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); !errors.Is(err, api.ErrAnswered) {
		t.Errorf("a second approve: %v", err)
	}
	if err := e.s.RevokePermit(code, "ipc"); !errors.Is(err, api.ErrBadRequest) {
		t.Errorf("revoke of a change: %v", err)
	}
	if n := e.s.RevokeAll("ipc"); n != 0 {
		t.Errorf("revoke all counted %d", n)
	}
	approved := e.requestEvents(RequestApproved)
	if len(approved) != 1 || approved[0].Data["kind"] != api.RequestChange || approved[0].Data["by"] != "ipc" {
		t.Errorf("events: %+v", approved)
	}
	if dv := draftOf(t, e.as(l, http.MethodGet, "draft", nil)); dv.Request == nil || dv.Request.State != api.RequestApproved {
		t.Errorf("the admin panel does not see the answer: %+v", dv.Request)
	}
	// The answer disappears with its time.
	e.pass(l, requestTTL+time.Minute)
	if dv := draftOf(t, e.as(l, http.MethodGet, "draft", nil)); dv.Request != nil {
		t.Errorf("the answer stays: %+v", dv.Request)
	}
}

// TestChange_Invalidated is TESTING.md 274: a draft changed after the
// request makes the request invalid; a refusal to apply does too; an
// invalid request is neither shown with a difference nor approved.
func TestChange_Invalidated(t *testing.T) {
	t.Run("saved", func(t *testing.T) {
		d := &fakeDrafts{}
		e, _, ls := permitEnv(t, 1, withDrafts(d))
		l := ls[0]
		code := e.changeCode(l, "d1")
		// A save that leaves the values as they were keeps the request.
		if r := e.as(l, http.MethodPut, "draft", api.DraftValue{Key: "ratelimit.ip.window", Value: `"5m"`}); r.status != http.StatusOK {
			t.Fatalf("save: %d %s", r.status, r.body)
		}
		if got, _ := e.s.ServerRequest(code); got.State != api.RequestPending {
			t.Fatalf("an unchanged draft made the request %s", got.State)
		}
		d.setDigest("d2")
		if r := e.as(l, http.MethodPut, "draft", api.DraftValue{Key: "ratelimit.ip.window", Value: `"6m"`}); r.status != http.StatusOK {
			t.Fatalf("save: %d %s", r.status, r.body)
		}
		got, err := e.s.ServerRequest(code)
		if err != nil || got.State != api.RequestInvalid || got.Diff != nil {
			t.Fatalf("after a change of the draft: %+v, %v", got, err)
		}
		if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); !errors.Is(err, api.ErrAnswered) {
			t.Errorf("approve of an invalid request: %v", err)
		}
		if n := len(e.requestEvents(RequestInvalidated)); n != 1 {
			t.Errorf("%d invalidated events", n)
		}
		if dv := draftOf(t, e.as(l, http.MethodGet, "draft", nil)); dv.Request == nil || dv.Request.State != api.RequestInvalid {
			t.Errorf("the admin panel does not see it: %+v", dv.Request)
		}
		// A new request for the new draft replaces the answer.
		if again := e.changeCode(l, "d2"); again == code {
			t.Error("the same code for another draft")
		}
	})
	t.Run("deleted", func(t *testing.T) {
		d := &fakeDrafts{}
		e, _, ls := permitEnv(t, 1, withDrafts(d))
		code := e.changeCode(ls[0], "d1")
		if r := e.as(ls[0], http.MethodDelete, "draft", nil); r.status != http.StatusNoContent {
			t.Fatalf("delete: %d %s", r.status, r.body)
		}
		if got, _ := e.s.ServerRequest(code); got.State != api.RequestInvalid {
			t.Errorf("after the draft was deleted: %s", got.State)
		}
	})
	t.Run("other request", func(t *testing.T) {
		d := &fakeDrafts{}
		e, _, ls := permitEnv(t, 1, withDrafts(d))
		code := e.changeCode(ls[0], "d1")
		d.setDigest("d2")
		if again := e.changeCode(ls[0], "d2"); again == code {
			t.Fatal("the same code for another draft")
		}
		if _, err := e.s.ServerRequest(code); !errors.Is(err, api.ErrNotFound) {
			t.Errorf("the earlier request stays: %v", err)
		}
		if n := len(e.requestEvents(RequestInvalidated)); n != 1 {
			t.Errorf("%d invalidated events", n)
		}
	})
	t.Run("refused", func(t *testing.T) {
		d := &fakeDrafts{applyErr: api.ErrDraftChanged}
		e, _, ls := permitEnv(t, 1, withDrafts(d))
		code := e.changeCode(ls[0], "d1")
		if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); !errors.Is(err, api.ErrDraftChanged) {
			t.Fatalf("approve: %v", err)
		}
		if got, _ := e.s.ServerRequest(code); got.State != api.RequestInvalid {
			t.Errorf("after a refusal: %s", got.State)
		}
		if n := len(e.requestEvents(RequestApproved)); n != 0 {
			t.Errorf("%d approved events", n)
		}
		if err := e.s.RejectRequest(code, "ipc"); !errors.Is(err, api.ErrAnswered) {
			t.Errorf("reject of an invalid request: %v", err)
		}
	})
}

// TestChange_Reject: a request of the kind change rejected on the server
// applies nothing, and the console sees the answer.
func TestChange_Reject(t *testing.T) {
	d := &fakeDrafts{}
	e, _, ls := permitEnv(t, 1, withDrafts(d))
	code := e.changeCode(ls[0], "d1")
	if err := e.s.RejectRequest(code, "ipc"); err != nil {
		t.Fatal(err)
	}
	for _, c := range d.noted() {
		if strings.HasPrefix(c, "change ") {
			t.Errorf("a rejected request applied: %v", c)
		}
	}
	if dv := draftOf(t, e.as(ls[0], http.MethodGet, "draft", nil)); dv.Request == nil || dv.Request.State != api.RequestRejected {
		t.Errorf("the admin panel does not see the answer: %+v", dv.Request)
	}
}
