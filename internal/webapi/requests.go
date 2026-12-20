package webapi

// This file: the requests of the admin console for a permission of the
// server and the permissions themselves (SPEC §33.4). A console session
// of the role admin asks; the core gives the request a code; only
// aldapctl request approve <code> on the IPC socket answers it. The
// permission belongs to the session that asked: its address and its key
// of the browser come with it, and it ends with the session, with
// permit_max, with revoke and with the process. Requests and permissions
// live in memory only.

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
)

// Bounds of the requests (SPEC §33.4).
const (
	// requestTTL is how long a request waits for an answer.
	requestTTL = 10 * time.Minute
	// maxRequestsPerAccount and maxRequests bound the requests without an
	// answer: of one account and of every account together.
	maxRequestsPerAccount = 3
	maxRequests           = 20
	// requestCodeLen is the length of a code.
	requestCodeLen = 8
	// requestCodeShown is how much of a code the list shows.
	requestCodeShown = 2
)

// requestAlphabet has no characters that look alike: no I, L, O, 0 or 1.
const requestAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// Actions of the event server_request.
const (
	RequestCreated  = "created"
	RequestApproved = "approved"
	RequestRejected = "rejected"
	RequestRevoked  = "revoked"
	RequestExpired  = "expired"
)

// actionRequest is the action the browser signs to create a request; the
// digest names its kind.
const actionRequest = "request"

// serverRequest is one request of a console session.
type serverRequest struct {
	code string
	kind string
	// s is the session that asked; the permission is set on it.
	s        *session
	account  string
	key      string
	role     string
	ip       string
	signedIn time.Time
	created  time.Time
	expires  time.Time
	// state is api.RequestPending, RequestApproved or RequestRejected.
	state string
	// until is the end of the permission of an approved request.
	until time.Time
}

// view renders r for the IPC socket; full names the whole code.
func (r *serverRequest) view(full bool) api.ServerRequest {
	v := api.ServerRequest{Prefix: r.code[:requestCodeShown], Kind: r.kind, State: r.state, Account: r.account, Role: r.role,
		ClientIP: r.ip, SignedIn: r.signedIn.UTC(), Created: r.created.UTC(), Expires: r.expires.UTC()}
	if full {
		v.Code = r.code
	}
	if r.state == api.RequestApproved {
		u := r.until.UTC()
		v.Until = &u
	}
	return v
}

// requestNote is an event of a request, emitted after the table is
// unlocked.
type requestNote struct {
	action, kind, account, ip, by string
}

// Errors of the requests.
var (
	// errTooManyRequests refuses a request beyond the bounds.
	errTooManyRequests = errors.New("webapi: too many requests without an answer")
)

// newCode returns a code of requestCodeLen characters of requestAlphabet.
func newCode(r io.Reader) (string, error) {
	var b strings.Builder
	buf := make([]byte, 16)
	for b.Len() < requestCodeLen {
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		for _, c := range buf {
			// Rejection keeps every character equally likely.
			if int(c) < 256-256%len(requestAlphabet) && b.Len() < requestCodeLen {
				b.WriteByte(requestAlphabet[int(c)%len(requestAlphabet)])
			}
		}
	}
	return b.String(), nil
}

// normalCode returns the code a person typed in the form of the table:
// upper case, without spaces and hyphens.
func normalCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	return strings.NewReplacer(" ", "", "-", "").Replace(code)
}

// findLocked returns the request of the full code; an incomplete or
// unknown code finds nothing.
func (t *sessions) findLocked(code string) *serverRequest {
	code = normalCode(code)
	if len(code) != requestCodeLen {
		return nil
	}
	for _, r := range t.reqs {
		if subtle.ConstantTimeCompare([]byte(r.code), []byte(code)) == 1 {
			return r
		}
	}
	return nil
}

// ask creates a request of kind for the session of sid or returns the
// one it waits for already: a second click makes no second request.
func (t *sessions) ask(sid [32]byte, kind string, now time.Time) (*serverRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	s, ok := t.m[sid]
	if !ok || s.cur != sid {
		return nil, notes, errSessionEnded
	}
	pending := 0
	for _, r := range t.reqs {
		if r.state != api.RequestPending {
			continue
		}
		if r.s == s && r.kind == kind {
			return r, notes, nil
		}
		if r.key == s.key {
			pending++
		}
	}
	if pending >= maxRequestsPerAccount || t.pendingLocked() >= maxRequests {
		return nil, notes, errTooManyRequests
	}
	// A rejected request of the session makes way for the new one.
	for code, r := range t.reqs {
		if r.s == s && r.state == api.RequestRejected {
			delete(t.reqs, code)
		}
	}
	code, err := newCode(t.rand)
	for err == nil && t.reqs[code] != nil {
		code, err = newCode(t.rand)
	}
	if err != nil {
		return nil, notes, fmt.Errorf("webapi: code of a request: %w", err)
	}
	r := &serverRequest{code: code, kind: kind, s: s, account: s.account, key: s.key, role: s.role, ip: s.ip,
		signedIn: s.created, created: now, expires: now.Add(requestTTL), state: api.RequestPending}
	t.reqs[code] = r
	return r, append(notes, requestNote{action: RequestCreated, kind: kind, account: r.account, ip: r.ip, by: r.account}), nil
}

func (t *sessions) pendingLocked() int {
	n := 0
	for _, r := range t.reqs {
		if r.state == api.RequestPending {
			n++
		}
	}
	return n
}

// expireLocked drops the requests without an answer past their time,
// the rejected ones past it too, and the permissions that ended with
// their time or their session; it returns the events.
func (t *sessions) expireLocked(now time.Time) []requestNote {
	var notes []requestNote
	for code, r := range t.reqs {
		live := t.live(r.s) && !t.expired(r.s, now)
		switch r.state {
		case api.RequestPending:
			if !now.Before(r.expires) || !live {
				delete(t.reqs, code)
				notes = append(notes, requestNote{action: RequestExpired, kind: r.kind, account: r.account, ip: r.ip})
			}
		case api.RequestRejected:
			if !now.Before(r.expires) || !live {
				delete(t.reqs, code)
			}
		case api.RequestApproved:
			if !now.Before(r.until) || !live {
				t.endPermitLocked(r)
				notes = append(notes, requestNote{action: RequestExpired, kind: r.kind, account: r.account, ip: r.ip})
			}
		}
	}
	return notes
}

// expireRequests drops what expired and returns the events.
func (t *sessions) expireRequests(now time.Time) []requestNote {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.expireLocked(now)
}

// approve gives the session of the request of code its permission until
// now+d, d at most max (0 = max).
func (t *sessions) approve(code string, d, maxPermit time.Duration, now time.Time) (*serverRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	r := t.findLocked(code)
	switch {
	case r == nil:
		return nil, notes, fmt.Errorf("request: %w", api.ErrNotFound)
	case r.state != api.RequestPending:
		return nil, notes, fmt.Errorf("request %s…: %w", r.code[:requestCodeShown], api.ErrAnswered)
	case d > maxPermit:
		return nil, notes, fmt.Errorf("%w: for is longer than [web.admin] permit_max (%s)", api.ErrBadRequest, maxPermit)
	}
	if d == 0 {
		d = maxPermit
	}
	// A permission the session had ends with the new one.
	if old := t.reqs[r.s.permitCode]; old != nil && old != r {
		delete(t.reqs, old.code)
	}
	r.state, r.until = api.RequestApproved, now.Add(d)
	r.s.permit, r.s.permitCode = r.until, r.code
	return r, append(notes, requestNote{action: RequestApproved, kind: r.kind, account: r.account, ip: r.ip}), nil
}

// reject refuses the request of code without an answer.
func (t *sessions) reject(code string, now time.Time) (*serverRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	r := t.findLocked(code)
	switch {
	case r == nil:
		return nil, notes, fmt.Errorf("request: %w", api.ErrNotFound)
	case r.state != api.RequestPending:
		return nil, notes, fmt.Errorf("request %s…: %w", r.code[:requestCodeShown], api.ErrAnswered)
	}
	// The session sees the answer until the request would have expired.
	r.state = api.RequestRejected
	return r, append(notes, requestNote{action: RequestRejected, kind: r.kind, account: r.account, ip: r.ip}), nil
}

// revoke ends the permission of the approved request of code.
func (t *sessions) revoke(code string, now time.Time) (*serverRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	r := t.findLocked(code)
	switch {
	case r == nil:
		return nil, notes, fmt.Errorf("request: %w", api.ErrNotFound)
	case r.state != api.RequestApproved:
		return nil, notes, fmt.Errorf("%w: request %s… has no permission to revoke; reject it", api.ErrBadRequest, r.code[:requestCodeShown])
	}
	t.endPermitLocked(r)
	return r, append(notes, requestNote{action: RequestRevoked, kind: r.kind, account: r.account, ip: r.ip}), nil
}

// revokeAll ends every permission and every request without an answer.
func (t *sessions) revokeAll(now time.Time) []requestNote {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	for _, r := range t.reqs {
		switch r.state {
		case api.RequestApproved:
			t.endPermitLocked(r)
		case api.RequestPending:
			delete(t.reqs, r.code)
		default:
			continue
		}
		notes = append(notes, requestNote{action: RequestRevoked, kind: r.kind, account: r.account, ip: r.ip})
	}
	return notes
}

func (t *sessions) endPermitLocked(r *serverRequest) {
	delete(t.reqs, r.code)
	if r.s.permitCode == r.code {
		r.s.permit, r.s.permitCode = time.Time{}, ""
	}
}

// requestList lists the requests, oldest first; full gives whole codes.
func (t *sessions) requestList(now time.Time) ([]api.ServerRequest, []requestNote) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	rs := make([]*serverRequest, 0, len(t.reqs))
	for _, r := range t.reqs {
		rs = append(rs, r)
	}
	slices.SortFunc(rs, func(a, b *serverRequest) int { return a.created.Compare(b.created) })
	out := make([]api.ServerRequest, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.view(false))
	}
	return out, notes
}

// request returns the request of the full code.
func (t *sessions) request(code string, now time.Time) (api.ServerRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	r := t.findLocked(code)
	if r == nil {
		return api.ServerRequest{}, notes, fmt.Errorf("request: %w", api.ErrNotFound)
	}
	return r.view(true), notes, nil
}

// ownRequest returns the newest request of the session of sid that is
// not approved: the console shows its code or its refusal.
func (t *sessions) ownRequest(sid [32]byte) *serverRequest {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[sid]
	if !ok {
		return nil
	}
	var out *serverRequest
	for _, r := range t.reqs {
		if r.s == s && r.state != api.RequestApproved && (out == nil || r.created.After(out.created)) {
			out = r
		}
	}
	if out == nil {
		return nil
	}
	cp := *out
	return &cp
}

// emitRequests reports the events of the requests.
func (s *Server) emitRequests(notes []requestNote) {
	for _, n := range notes {
		lvl := events.LevelMedium
		switch n.action {
		case RequestApproved:
			// Level 3 opened for a session: the channels hear of it.
			lvl = events.LevelHigh
		case RequestExpired:
			lvl = events.LevelLow
		}
		data := map[string]any{"action": n.action, "kind": n.kind}
		if n.by != "" {
			data["by"] = n.by
		}
		s.o.Events.Emit(events.Event{Event: events.ServerRequest, Level: lvl, Account: n.account, ClientIP: n.ip, Data: data})
	}
}

// Permit is what the console shows about the permission of the server
// of its session (SPEC §33.4).
type Permit struct {
	// State is none, pending, rejected or active.
	State string `json:"state"`
	// Code is the code of the request of the session while it waits for
	// an answer or after it was rejected.
	Code string `json:"code,omitempty"`
	// Expires is when a request without an answer disappears.
	Expires *time.Time `json:"expires,omitempty"`
	// Until is when an active permission ends.
	Until *time.Time `json:"until,omitempty"`
	// Store tells that the store is configured: without it a permission
	// opens the views and the actions that keep nothing.
	Store bool `json:"store"`
}

// States of a permission of a console session.
const (
	PermitNone     = "none"
	PermitPending  = "pending"
	PermitRejected = "rejected"
	PermitActive   = "active"
)

// permitted reports a permission of the server in force for the session.
func (sess *session) permitted(now time.Time) bool {
	return sess.permitCode != "" && now.Before(sess.permit)
}

// permitOf describes the permission of sess, the session of the cookie
// sid; nil for a session that cannot have one.
func (s *Server) permitOf(sess *session, sid [32]byte, now time.Time) *Permit {
	if sess.app != AppAdmin || sess.role != admin || sess.step != "" {
		return nil
	}
	p := &Permit{State: PermitNone, Store: s.o.Store}
	if sess.permitted(now) {
		u := sess.permit.UTC()
		p.State, p.Until = PermitActive, &u
	}
	if r := s.sessions.ownRequest(sid); r != nil && now.Before(r.expires) {
		if p.State == PermitNone || r.state == api.RequestPending {
			// A request for more time shows its code next to the
			// permission still in force.
			p.Code = r.code
			e := r.expires.UTC()
			p.Expires = &e
			if p.State == PermitNone {
				p.State = PermitPending
				if r.state == api.RequestRejected {
					p.State, p.Expires = PermitRejected, nil
				}
			}
		}
	}
	return p
}

// RequestCreate is the body of POST /v1/web/admin/requests: the kind of
// the request and the signature of the browser over a challenge that
// names it (action "request", digest the kind).
type RequestCreate struct {
	Kind string `json:"kind"`
	ActionProof
}

func (s *Server) handleRequestCreate(w http.ResponseWriter, r *http.Request, c *call) {
	var req RequestCreate
	if !decode(w, r, &req) {
		return
	}
	if req.Kind != api.RequestSession {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be session")
		return
	}
	if err := s.checkAction(c, actionRequest, req.Kind, req.ActionProof); err != nil {
		s.actionRefused(w, err)
		return
	}
	now := s.o.Now()
	_, notes, err := s.sessions.ask(c.sid, req.Kind, now)
	s.emitRequests(notes)
	switch {
	case errors.Is(err, errTooManyRequests):
		writeError(w, http.StatusTooManyRequests, "too_many_requests", "too many requests wait for an answer; ask again later")
		return
	case err != nil:
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return
	}
	writeJSON(w, s.permitOf(c.sess, c.sid, now))
}

// actionRefused answers a refused signature of an action.
func (s *Server) actionRefused(w http.ResponseWriter, err error) {
	if errors.Is(err, errSessionEnded) {
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return
	}
	writeError(w, http.StatusForbidden, "action_unsigned", "the action needs a signature of the browser; ask for a new challenge")
}

// ServerRequests implements api.ServerRequests.
func (s *Server) ServerRequests() []api.ServerRequest {
	out, notes := s.sessions.requestList(s.o.Now())
	s.emitRequests(notes)
	return out
}

// ServerRequest implements api.ServerRequests.
func (s *Server) ServerRequest(code string) (api.ServerRequest, error) {
	out, notes, err := s.sessions.request(code, s.o.Now())
	s.emitRequests(notes)
	return out, err
}

// ApproveRequest implements api.ServerRequests.
func (s *Server) ApproveRequest(code string, d time.Duration, by string) (api.ServerRequest, error) {
	st := s.state.Load()
	r, notes, err := s.sessions.approve(code, d, st.permitMax, s.o.Now())
	s.emitBy(notes, by)
	if err != nil {
		return api.ServerRequest{}, err
	}
	return r.view(true), nil
}

// RejectRequest implements api.ServerRequests.
func (s *Server) RejectRequest(code, by string) error {
	_, notes, err := s.sessions.reject(code, s.o.Now())
	s.emitBy(notes, by)
	return err
}

// RevokePermit implements api.ServerRequests.
func (s *Server) RevokePermit(code, by string) error {
	_, notes, err := s.sessions.revoke(code, s.o.Now())
	s.emitBy(notes, by)
	return err
}

// RevokeAll implements api.ServerRequests.
func (s *Server) RevokeAll(by string) int {
	notes := s.sessions.revokeAll(s.o.Now())
	n := 0
	for _, x := range notes {
		if x.action == RequestRevoked {
			n++
		}
	}
	s.emitBy(notes, by)
	return n
}

// emitBy reports the events of an answer given on the server: the
// answers name who gave them, the expiries nobody.
func (s *Server) emitBy(notes []requestNote, by string) {
	for i := range notes {
		if notes[i].action != RequestExpired {
			notes[i].by = by
		}
	}
	s.emitRequests(notes)
}
