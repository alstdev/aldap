package webapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
)

// The requests of fakePrivacy follow the rules of internal/privacy that
// the web API relies on: one open request of a type per person, the
// requests of another account are not found, an opened answer is seen.

type fakeRequest struct {
	privacy.Request
}

func (f *fakePrivacy) reqs() map[string]*fakeRequest {
	if f.requests == nil {
		f.requests = map[string]*fakeRequest{}
	}
	return f.requests
}

func (f *fakePrivacy) create(key, account, typ, source, comment string) (privacy.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(privacy.RequestTypes, typ) {
		return privacy.Request{}, fmt.Errorf("%w: type", privacy.ErrInvalid)
	}
	for _, r := range f.reqs() {
		if r.Key == key && r.Type == typ && r.Open() {
			return privacy.Request{}, privacy.ErrRequestOpen
		}
	}
	id := fmt.Sprintf("%016x", len(f.reqs())+1)
	r := &fakeRequest{privacy.Request{ID: id, Key: key, Account: account, Type: typ, Source: source, Comment: comment,
		Created: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC), Consider: "2026-12-22", Due: "2027-01-11"}}
	f.reqs()[id] = r
	return r.Request, nil
}

func (f *fakePrivacy) DataRequests(_ context.Context, state string) (api.DataRequests, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := api.DataRequests{Items: []api.DataRequest{}}
	for _, r := range f.reqs() {
		if r.Open() {
			out.Open++
		} else {
			out.Closed++
		}
		if r.Open() == (state == api.RequestsOpen) {
			out.Items = append(out.Items, api.DataRequest{Request: r.Request})
		}
	}
	return out, nil
}

func (f *fakePrivacy) DataRequest(_ context.Context, id string) (api.DataRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reqs()[id]
	if !ok {
		return api.DataRequest{}, privacy.ErrNotFound
	}
	return api.DataRequest{Request: r.Request}, nil
}

func (f *fakePrivacy) RegisterRequest(_ context.Context, in api.DataRequestNew, by string) (api.DataRequest, error) {
	if strings.TrimSpace(in.Note) == "" {
		return api.DataRequest{}, fmt.Errorf("%w: note", privacy.ErrInvalid)
	}
	r, err := f.create("k-"+in.Account, in.Account, in.Type, privacy.SourceLetter, in.Comment)
	r.RegisteredBy = by
	return api.DataRequest{Request: r}, err
}

func (f *fakePrivacy) CloseRequest(_ context.Context, id string, in api.DataRequestClose, by string) (api.DataRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reqs()[id]
	if !ok {
		return api.DataRequest{}, privacy.ErrNotFound
	}
	if !r.Open() {
		return api.DataRequest{}, privacy.ErrRequestClosed
	}
	now := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	r.Closed, r.Outcome, r.Answer, r.ClosedBy = &now, in.Outcome, in.Answer, by
	return api.DataRequest{Request: r.Request}, nil
}

func (f *fakePrivacy) portalView(r *privacy.Request) PortalRequest {
	return PortalRequest{ID: r.ID, Type: r.Type, Source: r.Source, Comment: r.Comment, Created: r.Created, Due: r.Due,
		Closed: r.Closed, Outcome: r.Outcome, Answer: r.Answer, Seen: r.Seen, Copy: r.Copy, CopyUntil: r.CopyUntil}
}

func (f *fakePrivacy) PortalPrivacy(_ context.Context, key string) (PortalPrivacy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := PortalPrivacy{Requests: []PortalRequest{}, ChangeDays: 7,
		Changes: []DataChange{{At: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC), Kind: privacy.ActChange}}}
	for _, r := range f.reqs() {
		if r.Key != key {
			continue
		}
		out.Requests = append(out.Requests, f.portalView(&r.Request))
		out.Answered = out.Answered || (!r.Open() && !r.Seen)
	}
	return out, nil
}

func (f *fakePrivacy) PortalRequest(_ context.Context, key, id string) (PortalRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.reqs()[id]
	if !ok || r.Key != key {
		return PortalRequest{}, privacy.ErrNotFound
	}
	if !r.Open() {
		r.Seen = true
	}
	out := f.portalView(&r.Request)
	out.Contact = "privacy@example.org"
	return out, nil
}

func (f *fakePrivacy) PortalRequestCreate(_ context.Context, key, account string, in PortalRequestNew) (PortalRequest, error) {
	r, err := f.create(key, account, in.Type, privacy.SourcePage, in.Comment)
	return f.portalView(&r), err
}

func (p *fakePanel) UserLog(_ context.Context, account string, offset, limit int) (api.PrivacyLog, error) {
	return api.PrivacyLog{Account: account, Total: 23, Entries: []privacy.LogEntry{{Action: privacy.ActView, By: "alice", Role: admin, Purpose: privacy.PurposeAccount}}},
		p.note("log %s %d %d", account, offset, limit)
}

func (p *fakePanel) CardViewed(_ context.Context, dirID string) error {
	_ = p.note("viewed %s", dirID)
	return p.logErr
}

func (p *fakePanel) PrivacyLogState(context.Context) (api.LogSeals, error) {
	return api.LogSeals{State: api.SealUnavailable, Last: "2026-07-14"}, p.note("log seals")
}

func (p *fakePanel) VerifyPrivacyLog(context.Context) (api.LogCheck, error) {
	return api.LogCheck{Entries: 5, Mismatches: []api.LogMismatch{{Log: api.LogOfActions, Reason: "changed", Number: 2, Account: "j.smith"}}}, p.note("log verify")
}

// TestRequests_Console: the requests of the console are for the role admin;
// a written request needs a note; a closed request is closed once; the
// actions are in admin_action with the request id, never the person.
func TestRequests_Console(t *testing.T) {
	p := newFakePrivacy(0)
	e, dir := dirEnv(t, withPrivacy(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	dir.add(op)
	for _, path := range []string{"privacy/requests", "privacy/requests/0000000000000001", "users/uma/log"} {
		if r := e.as(e.sessionOf(op), "GET", path, nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
			t.Errorf("operator %s: %d %s", path, r.status, r.body)
		}
	}
	l := e.login()
	if r := e.as(l, "POST", "privacy/requests", RequestNewRequest{Account: "uma", Type: privacy.ReqCopy}); r.status != http.StatusBadRequest {
		t.Errorf("without a note: %d %s", r.status, r.body)
	}
	var created api.DataRequest
	r := e.as(l, "POST", "privacy/requests", RequestNewRequest{Account: "uma", Type: privacy.ReqErase, Note: "post, No. 245", Comment: "mobile"})
	if r.status != http.StatusCreated || json.Unmarshal(r.body, &created) != nil || created.Source != privacy.SourceLetter {
		t.Fatalf("register: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/requests", RequestNewRequest{Account: "uma", Type: privacy.ReqErase, Note: "again"}); r.status != http.StatusConflict || r.code() != "request_open" {
		t.Errorf("second open request: %d %s", r.status, r.body)
	}
	var list api.DataRequests
	if r := e.as(l, "GET", "privacy/requests", nil); json.Unmarshal(r.body, &list) != nil || list.Open != 1 || len(list.Items) != 1 {
		t.Fatalf("list: %s", r.body)
	}
	if r := e.as(l, "GET", "privacy/requests?state=all", nil); r.status != http.StatusBadRequest {
		t.Errorf("unknown state: %d", r.status)
	}
	if r := e.as(l, "POST", "privacy/requests/"+created.ID+"/close", RequestCloseRequest{Outcome: privacy.OutcomeDone}); r.status != http.StatusOK {
		t.Fatalf("close: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/requests/"+created.ID+"/close", RequestCloseRequest{Outcome: privacy.OutcomeDone}); r.status != http.StatusConflict || r.code() != "request_closed" {
		t.Errorf("second close: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "privacy/requests/ffffffffffffffff", nil); r.status != http.StatusNotFound {
		t.Errorf("unknown request: %d", r.status)
	}
	n := 0
	for _, rec := range e.ev.all() {
		if rec.Data["action"] == ActionRequestRegister || rec.Data["action"] == ActionRequestClose {
			n++
			if rec.Data["target"] != created.ID {
				t.Errorf("admin_action names %v", rec.Data["target"])
			}
		}
	}
	if n != 2 {
		t.Errorf("%d admin_action events", n)
	}
}

// TestUserLog_Pages: the log of the card is for the role admin, a page
// of five entries; it exists without the personal data section (proxy
// mode with [store]).
func TestUserLog_Pages(t *testing.T) {
	p := &fakePanel{}
	e := newEnv(t, withPanel(p))
	l := e.login()
	var out api.PrivacyLog
	if r := e.as(l, "GET", "users/uma/log?page=3", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil || out.Total != 23 {
		t.Fatalf("log: %d %s", r.status, r.body)
	}
	if !slices.Contains(p.noted(), "log uma 10 5") {
		t.Errorf("calls = %v", p.noted())
	}
	for _, bad := range []string{"0", "-1", "x", "1000001"} {
		if r := e.as(l, "GET", "users/uma/log?page="+bad, nil); r.status != http.StatusBadRequest {
			t.Errorf("page %s: %d", bad, r.status)
		}
	}
}

// TestRequests_Portal is scenarios 138, 140 and 165 on the web API: a
// person sees and opens its own requests only; the banner shows until
// the answer is opened.
func TestRequests_Portal(t *testing.T) {
	p := newFakePrivacy(0)
	e, page := pageEnv(t, withPrivacy(p))
	uma := e.userSession(page.users["k-uma"], "")
	victor := e.userSession(page.users["k-victor"], "")
	var mine PortalRequest
	r := e.page(uma, "POST", "requests", PortalRequestNew{Type: privacy.ReqRectify, Comment: "<b>title</b>", Lang: "uk"})
	if r.status != http.StatusCreated || json.Unmarshal(r.body, &mine) != nil || mine.Comment != "<b>title</b>" {
		t.Fatalf("send: %d %s", r.status, r.body)
	}
	if r := e.page(uma, "POST", "requests", PortalRequestNew{Type: privacy.ReqRectify, Comment: "again"}); r.status != http.StatusConflict {
		t.Errorf("second open request: %d %s", r.status, r.body)
	}
	if r := e.page(victor, "GET", "requests/"+mine.ID, nil); r.status != http.StatusNotFound {
		t.Errorf("another person's request: %d %s", r.status, r.body)
	}
	if r := e.page(PortalLogin{}, "GET", "requests/"+mine.ID, nil); r.status != http.StatusUnauthorized {
		t.Errorf("without a session: %d", r.status)
	}
	account := func(l PortalLogin) PortalAccount {
		t.Helper()
		var a PortalAccount
		if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &a) != nil || a.Privacy == nil {
			t.Fatalf("account: %d %s", r.status, r.body)
		}
		return a
	}
	if a := account(uma); len(a.Privacy.Requests) != 1 || a.Privacy.Answered || len(a.Privacy.Changes) != 1 {
		t.Fatalf("before the answer: %+v", a.Privacy)
	}
	if a := account(victor); len(a.Privacy.Requests) != 0 {
		t.Fatalf("victor sees %+v", a.Privacy.Requests)
	}
	if _, err := p.CloseRequest(context.Background(), mine.ID, api.DataRequestClose{Outcome: privacy.OutcomeDone, Answer: "Corrected."}, "alice"); err != nil {
		t.Fatal(err)
	}
	if a := account(uma); !a.Privacy.Answered {
		t.Fatal("no banner after the answer")
	}
	var opened PortalRequest
	if r := e.page(uma, "GET", "requests/"+mine.ID, nil); json.Unmarshal(r.body, &opened) != nil || opened.Answer != "Corrected." || opened.Contact == "" || strings.Contains(string(r.body), "alice") {
		t.Fatalf("answer: %s", r.body)
	}
	if a := account(uma); a.Privacy.Answered {
		t.Fatal("banner after the answer was opened")
	}
}
