package webapi

// This file: the requests of the admin console for a permission of the
// server and the permissions themselves (SPEC §33.4, §33.5). A console
// session of the role admin asks; the core gives the request a code; only
// aldapctl request approve <code> on the IPC socket answers it. A request
// of the kind session gives a permission that belongs to the session
// that asked: its address and its key of the browser come with it, and
// it ends with the session, with permit_max, with revoke and with the
// process. A request of the kind change applies the draft of the account
// exactly as the core shows its difference, once; a change of the draft
// or of a value in force of one of its keys makes it invalid. Requests
// and permissions live in memory only.

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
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
	// RequestInvalidated: the draft of a request of the kind change, or
	// a value in force of one of its keys, changed, or applying it
	// failed; it can no longer be approved.
	RequestInvalidated = "invalidated"
)

// actionRequest is the action the browser signs to create a request of
// the kind session; the digest names the kind.
const actionRequest = "request"

// actionChange is the action the browser signs to create a request of
// the kind change; the digest is the digest of the draft.
const actionChange = "change"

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
	// state is api.RequestPending, RequestApproved, RequestRejected or,
	// for a request of the kind change, RequestInvalid.
	state string
	// until is the end of the permission of an approved request.
	until time.Time
	// digest is the digest of the draft of a request of the kind change
	// the browser signed; print names its difference (Drafts).
	digest, diffSum string
	// busy marks a request of the kind change being applied.
	busy bool
}

// view renders r for the IPC socket; full names the whole code.
func (r *serverRequest) view(full bool) api.ServerRequest {
	v := api.ServerRequest{Prefix: r.code[:requestCodeShown], Kind: r.kind, State: r.state, Account: r.account, Role: r.role,
		ClientIP: r.ip, SignedIn: r.signedIn.UTC(), Created: r.created.UTC(), Expires: r.expires.UTC()}
	if full {
		v.Code = r.code
	}
	if r.state == api.RequestApproved && r.kind == api.RequestSession {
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
// one it waits for already: a second click makes no second request. A
// request of the kind change names the digest of the draft and the print
// of its difference; one for another print makes the earlier one invalid.
func (t *sessions) ask(sid [32]byte, kind, digest, diffSum string, now time.Time) (*serverRequest, []requestNote, error) {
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
			if r.diffSum == diffSum || r.busy {
				return r, notes, nil
			}
			r.state, r.expires = api.RequestInvalid, now.Add(requestTTL)
			notes = append(notes, requestNote{action: RequestInvalidated, kind: r.kind, account: r.account, ip: r.ip})
			continue
		}
		if r.key == s.key {
			pending++
		}
	}
	if pending >= maxRequestsPerAccount || t.pendingLocked() >= maxRequests {
		return nil, notes, errTooManyRequests
	}
	t.answeredLocked(s, kind)
	code, err := t.codeLocked()
	if err != nil {
		return nil, notes, err
	}
	r := &serverRequest{code: code, kind: kind, s: s, account: s.account, key: s.key, role: s.role, ip: s.ip,
		signedIn: s.created, created: now, expires: now.Add(requestTTL), state: api.RequestPending, digest: digest, diffSum: diffSum}
	t.reqs[code] = r
	return r, append(notes, requestNote{action: RequestCreated, kind: kind, account: r.account, ip: r.ip, by: r.account}), nil
}

// answeredLocked removes the answers that make way for a new request of
// the session: a rejected request, and any answered request of the kind
// change.
func (t *sessions) answeredLocked(s *session, kind string) {
	for code, r := range t.reqs {
		if r.s == s && r.kind == kind && (r.state == api.RequestRejected || kind == api.RequestChange && r.state != api.RequestPending) {
			delete(t.reqs, code)
		}
	}
}

// codeLocked returns a code no request has.
func (t *sessions) codeLocked() (string, error) {
	code, err := newCode(t.rand)
	for err == nil && t.reqs[code] != nil {
		code, err = newCode(t.rand)
	}
	if err != nil {
		return "", fmt.Errorf("webapi: code of a request: %w", err)
	}
	return code, nil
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
		if r.busy {
			// A request being applied ends with its answer.
			continue
		}
		live := t.live(r.s) && !t.expired(r.s, now)
		switch {
		case r.state == api.RequestPending:
			if !now.Before(r.expires) || !live {
				delete(t.reqs, code)
				notes = append(notes, requestNote{action: RequestExpired, kind: r.kind, account: r.account, ip: r.ip})
			}
		case r.state == api.RequestRejected || r.state == api.RequestInvalid || r.kind == api.RequestChange:
			// An answer stays for the session to see until its time.
			if !now.Before(r.expires) || !live {
				delete(t.reqs, code)
			}
		case r.state == api.RequestApproved:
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

// standing is what a request rests on when it is approved: the browser of
// the session proved its key within proof, and allowed tells that its
// account still has the role admin (SPEC §33.4).
type standing struct {
	proof   time.Duration
	allowed bool
}

// endedLocked makes the request r invalid and returns the refusal when its
// session is no longer the one that asked; notes grow by the event.
func (t *sessions) endedLocked(r *serverRequest, st standing, notes []requestNote, now time.Time) ([]requestNote, error) {
	if st.allowed && now.Sub(r.s.proved) <= st.proof {
		return notes, nil
	}
	r.state, r.expires = api.RequestInvalid, now.Add(requestTTL)
	return append(notes, requestNote{action: RequestInvalidated, kind: r.kind, account: r.account, ip: r.ip}),
		fmt.Errorf("request %s…: %w", r.code[:requestCodeShown], api.ErrSessionEnded)
}

// approve gives the session of the request of code its permission until
// now+d, d at most max (0 = max). A session that is no longer the one that
// asked gets none: the request becomes invalid.
func (t *sessions) approve(code string, d, maxPermit time.Duration, st standing, now time.Time) (*serverRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	r := t.findLocked(code)
	switch {
	case r == nil:
		return nil, notes, fmt.Errorf("request: %w", api.ErrNotFound)
	case r.state != api.RequestPending || r.busy:
		return nil, notes, fmt.Errorf("request %s…: %w", r.code[:requestCodeShown], api.ErrAnswered)
	case r.kind != api.RequestSession:
		return nil, notes, fmt.Errorf("%w: request %s… is not of the kind session", api.ErrBadRequest, r.code[:requestCodeShown])
	case d > maxPermit:
		return nil, notes, fmt.Errorf("%w: for is longer than [web.admin] permit_max (%s)", api.ErrBadRequest, maxPermit)
	}
	notes, err := t.endedLocked(r, st, notes, now)
	if err != nil {
		return nil, notes, err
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
	case r.state != api.RequestPending || r.busy:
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
	case r.state != api.RequestApproved || r.kind != api.RequestSession:
		return nil, notes, fmt.Errorf("%w: request %s… has no permission to revoke; reject it while it waits for an answer", api.ErrBadRequest, r.code[:requestCodeShown])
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
		switch {
		case r.busy:
			continue
		case r.state == api.RequestApproved && r.kind == api.RequestSession:
			t.endPermitLocked(r)
		case r.state == api.RequestPending:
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

// request returns a copy of the request of the full code.
func (t *sessions) request(code string, now time.Time) (serverRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	r := t.findLocked(code)
	if r == nil {
		return serverRequest{}, notes, fmt.Errorf("request: %w", api.ErrNotFound)
	}
	return *r, notes, nil
}

// claimChange marks the request of the kind change of code as being
// applied and returns a copy of it: a second approve or a reject waits
// for nothing and is refused.
//
// The session must still be the one that asked, like in approve.
func (t *sessions) claimChange(code string, st standing, now time.Time) (serverRequest, []requestNote, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	notes := t.expireLocked(now)
	r := t.findLocked(code)
	switch {
	case r == nil:
		return serverRequest{}, notes, fmt.Errorf("request: %w", api.ErrNotFound)
	case r.state != api.RequestPending || r.busy:
		return serverRequest{}, notes, fmt.Errorf("request %s…: %w", r.code[:requestCodeShown], api.ErrAnswered)
	case r.kind != api.RequestChange:
		return serverRequest{}, notes, fmt.Errorf("%w: request %s… is not of the kind change", api.ErrBadRequest, r.code[:requestCodeShown])
	}
	notes, err := t.endedLocked(r, st, notes, now)
	if err != nil {
		return serverRequest{}, notes, err
	}
	r.busy = true
	return *r, notes, nil
}

// finishChange answers the request of the kind change of code after it
// was applied (ok) or refused: either way it is answered, and the session
// sees the answer for requestTTL.
func (t *sessions) finishChange(code string, ok bool, now time.Time) (api.ServerRequest, []requestNote) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.reqs[code]
	if r == nil {
		return api.ServerRequest{}, nil
	}
	r.busy, r.expires = false, now.Add(requestTTL)
	action := RequestApproved
	r.state = api.RequestApproved
	if !ok {
		action, r.state = RequestInvalidated, api.RequestInvalid
	}
	return r.view(true), []requestNote{{action: action, kind: r.kind, account: r.account, ip: r.ip}}
}

// invalidateChanges makes the requests of the kind change of the account
// of key that wait for an answer invalid, but those for the draft of
// digest (empty: every one): the draft changed.
func (t *sessions) invalidateChanges(key, digest string, now time.Time) []requestNote {
	t.mu.Lock()
	defer t.mu.Unlock()
	var notes []requestNote
	for _, r := range t.reqs {
		if r.kind != api.RequestChange || r.key != key || r.state != api.RequestPending || r.busy || digest != "" && r.digest == digest {
			continue
		}
		r.state, r.expires = api.RequestInvalid, now.Add(requestTTL)
		notes = append(notes, requestNote{action: RequestInvalidated, kind: r.kind, account: r.account, ip: r.ip})
	}
	return notes
}

// changeOf returns what the session of sid sees of its newest request of
// the kind change; nil without one.
func (t *sessions) changeOf(sid [32]byte, now time.Time) *api.ChangeRequest {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[sid]
	if !ok {
		return nil
	}
	var out *serverRequest
	for _, r := range t.reqs {
		if r.s == s && r.kind == api.RequestChange && now.Before(r.expires) && (out == nil || r.created.After(out.created)) {
			out = r
		}
	}
	if out == nil {
		return nil
	}
	return &api.ChangeRequest{State: out.state, Code: out.code, Expires: out.expires.UTC()}
}

// ownRequest returns the newest request of the kind session of the
// session of sid that waits for an answer or was rejected: the console
// shows its code or its refusal.
func (t *sessions) ownRequest(sid [32]byte) *serverRequest {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[sid]
	if !ok {
		return nil
	}
	var out *serverRequest
	for _, r := range t.reqs {
		if r.s == s && r.kind == api.RequestSession && (r.state == api.RequestPending || r.state == api.RequestRejected) && (out == nil || r.created.After(out.created)) {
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
// names it: for the kind session the action "request" and the digest
// "session", for the kind change the action "change" and the digest of
// the draft, which Digest repeats.
type RequestCreate struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest,omitempty"`
	ActionProof
}

func (s *Server) handleRequestCreate(w http.ResponseWriter, r *http.Request, c *call) {
	var req RequestCreate
	if !decode(w, r, &req) {
		return
	}
	switch req.Kind {
	case api.RequestSession:
		if err := s.checkAction(c, actionRequest, req.Kind, req.ActionProof); err != nil {
			s.actionRefused(w, err)
			return
		}
		now := s.o.Now()
		if !s.askOK(w, c, req.Kind, "", "", now) {
			return
		}
		writeJSON(w, s.permitOf(c.sess, c.sid, now))
	case api.RequestChange:
		s.askChange(w, c, req)
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be session or change")
	}
}

// askChange creates a request of the kind change for the draft of the
// session's account: the draft the browser signed, applicable as it is
// but for its critical changes (SPEC §33.5). No permission of the server
// is needed for it.
func (s *Server) askChange(w http.ResponseWriter, c *call, req RequestCreate) {
	dr, ok := s.drafts(w)
	if !ok {
		return
	}
	if req.Digest == "" || len(req.Digest) > maxDigestLen {
		writeError(w, http.StatusBadRequest, "bad_request", "digest is required")
		return
	}
	if err := s.checkAction(c, actionChange, req.Digest, req.ActionProof); err != nil {
		s.actionRefused(w, err)
		return
	}
	diffSum, err := dr.PrepareChange(c.sess.key, req.Digest)
	if err != nil {
		s.draftError(w, err)
		return
	}
	now := s.o.Now()
	if !s.askOK(w, c, api.RequestChange, req.Digest, diffSum, now) {
		return
	}
	writeJSON(w, s.sessions.changeOf(c.sid, now))
}

// askOK creates the request and answers a refusal.
func (s *Server) askOK(w http.ResponseWriter, c *call, kind, digest, diffSum string, now time.Time) bool {
	_, notes, err := s.sessions.ask(c.sid, kind, digest, diffSum, now)
	s.emitRequests(notes)
	switch {
	case errors.Is(err, errTooManyRequests):
		writeError(w, http.StatusTooManyRequests, "too_many_requests", "too many requests wait for an answer; ask again later")
		return false
	case err != nil:
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return false
	}
	return true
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

// ServerRequest implements api.ServerRequests: a request of the kind
// change that waits for an answer comes with the difference the core
// makes of its draft now, and why it cannot be approved, if it cannot.
func (s *Server) ServerRequest(code string) (api.ServerRequest, error) {
	r, notes, err := s.sessions.request(code, s.o.Now())
	s.emitRequests(notes)
	if err != nil {
		return api.ServerRequest{}, err
	}
	out := r.view(true)
	if r.kind != api.RequestChange || r.state != api.RequestPending || r.busy {
		return out, nil
	}
	diff := api.ChangeDiff{Problem: api.ProblemNoStore}
	if s.o.Drafts != nil {
		if diff, err = s.o.Drafts.ChangeDiff(r.key, r.diffSum); err != nil {
			return api.ServerRequest{}, err
		}
	}
	out.Diff = &diff
	return out, nil
}

// ApproveRequest implements api.ServerRequests.
func (s *Server) ApproveRequest(ctx context.Context, code string, d time.Duration, by string) (api.ServerRequest, error) {
	now := s.o.Now()
	r, notes, err := s.sessions.request(code, now)
	s.emitBy(notes, by)
	if err != nil {
		return api.ServerRequest{}, err
	}
	if r.kind == api.RequestChange {
		return s.approveChange(ctx, &r, d, by)
	}
	got, notes, err := s.sessions.approve(code, d, s.state.Load().permitMax, s.standingOf(&r), now)
	s.emitBy(notes, by)
	if err != nil {
		return api.ServerRequest{}, err
	}
	return got.view(true), nil
}

// standingOf tells what the session of a request may do now.
func (s *Server) standingOf(r *serverRequest) standing {
	st := standing{proof: s.state.Load().proof, allowed: r.s.kind != KindDirectory}
	if !st.allowed && s.o.Directory != nil {
		st.allowed = s.o.Directory.AdminRole(r.key) == config.RoleAdmin
	}
	return st
}

// approveChange applies the draft of a request of the kind change, once:
// the draft and the values in force of its keys must be the ones its
// difference was made of; a refusal makes the request invalid.
func (s *Server) approveChange(ctx context.Context, asked *serverRequest, d time.Duration, by string) (api.ServerRequest, error) {
	if d != 0 {
		return api.ServerRequest{}, fmt.Errorf("%w: for applies to a request of the kind session", api.ErrBadRequest)
	}
	if s.o.Drafts == nil {
		return api.ServerRequest{}, api.ErrNoStore
	}
	r, notes, err := s.sessions.claimChange(asked.code, s.standingOf(asked), s.o.Now())
	s.emitBy(notes, by)
	if err != nil {
		return api.ServerRequest{}, err
	}
	applied, aerr := s.o.Drafts.ApplyChange(ctx, r.key, r.diffSum, r.account, r.ip)
	out, notes := s.sessions.finishChange(r.code, aerr == nil, s.o.Now())
	s.emitBy(notes, by)
	if aerr != nil {
		return api.ServerRequest{}, aerr
	}
	out.Applied, out.Restart = applied.Keys, applied.Restart
	return out, nil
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
