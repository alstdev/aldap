package webapi

// This file: the sessions of the signed-in person in the application of
// the call (SPEC §42.14): the list of the account page, and the end of one
// of them or of all the others.

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"time"

	"aldap/internal/events"
	"aldap/internal/useragent"
)

// EndByUser is the reason of web_session_ended for sessions the person
// ended.
const EndByUser = "ended_by_user"

// OpenSession is a session of the person as the account page shows it.
type OpenSession struct {
	// ID names the session in SessionsEnd. It is random and opens
	// nothing; the session of the call has none.
	ID      string `json:"id,omitempty"`
	Current bool   `json:"current,omitempty"`
	// Address is the address of the last action.
	Address string `json:"address"`
	// Browser and System are codes of package useragent.
	Browser string    `json:"browser"`
	System  string    `json:"system"`
	Created time.Time `json:"created"`
	Seen    time.Time `json:"seen"`
}

// SessionsEnd names the sessions to end: one by its ID, or all but the one
// of the call, the unfinished sign-ins included.
type SessionsEnd struct {
	Session string `json:"session,omitempty"`
	Others  bool   `json:"others,omitempty"`
}

// PortalSessionsEnd is SessionsEnd confirmed with the password the person
// signs in to the page with and, when 2FA is connected, a code.
type PortalSessionsEnd struct {
	SessionsEnd
	Current string `json:"current"`
	Code    string `json:"code,omitempty"`
}

// valid reports whether the request names one session or the others.
func (r SessionsEnd) valid() bool { return (r.Session != "") != r.Others }

// names reports whether the request is about x.
func (r SessionsEnd) names(x *session) bool { return r.Others || x.step == "" && x.mark == r.Session }

// markedLocked returns the live session with the name mark; nil without
// one. A call looks its own session up by the name: another call of the
// same browser may have replaced the cookie since.
func (t *sessions) markedLocked(app, mark string) *session {
	for k, s := range t.m {
		if k == s.cur && s.app == app && s.mark == mark {
			return s
		}
	}
	return nil
}

// othersLocked returns the live sessions of the person of me in the same
// application, me excluded.
func (t *sessions) othersLocked(me *session, now time.Time) []*session {
	var out []*session
	for k, s := range t.m {
		if k == s.cur && s != me && s.app == me.app && s.kind == me.kind && s.key == me.key && !t.over(s, now) {
			out = append(out, s)
		}
	}
	return out
}

// over reports a session the next call of its browser would end.
func (t *sessions) over(s *session, now time.Time) bool {
	return t.expired(s, now) || s.app == AppAdmin && now.Sub(s.proved) > t.proof()
}

// own lists the signed-in sessions of the person of the session mark of
// app: that session first, then the others by their last action.
func (t *sessions) own(app, mark string, now time.Time) []OpenSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	me := t.markedLocked(app, mark)
	if me == nil {
		return nil
	}
	out := []OpenSession{me.shown()}
	out[0].ID, out[0].Current = "", true
	for _, s := range t.othersLocked(me, now) {
		if s.step == "" {
			out = append(out, s.shown())
		}
	}
	slices.SortFunc(out[1:], func(a, b OpenSession) int {
		return cmp.Or(b.Seen.Compare(a.Seen), b.Created.Compare(a.Created), cmp.Compare(a.ID, b.ID))
	})
	return out
}

func (s *session) shown() OpenSession {
	return OpenSession{ID: s.mark, Address: s.ip, Browser: s.agent.Browser, System: s.agent.System, Created: s.created.UTC(), Seen: s.seen.UTC()}
}

// ending returns how many sessions the request of the session mark is about
// and, with end, ends them. An unknown name and that of somebody else's
// session are both about none.
func (t *sessions) ending(app, mark string, req SessionsEnd, now time.Time, end bool) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	me := t.markedLocked(app, mark)
	if me == nil {
		return 0
	}
	n := 0
	for _, s := range t.othersLocked(me, now) {
		if req.names(s) {
			n++
			if end {
				t.endLocked(s)
			}
		}
	}
	return n
}

// ownSessions is the list of the account page.
func (s *Server) ownSessions(c *call) []OpenSession {
	return s.sessions.own(c.app, c.sess.mark, s.o.Now())
}

// decodeSessionsEnd reads the request into v, whose SessionsEnd is req; it
// writes the refusal.
func decodeSessionsEnd(w http.ResponseWriter, r *http.Request, v any, req *SessionsEnd) bool {
	if !decode(w, r, v) {
		return false
	}
	if !req.valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "give the session or others")
		return false
	}
	return true
}

// endOwn ends the sessions the request names and reports them.
func (s *Server) endOwn(c *call, req SessionsEnd) {
	n := s.sessions.ending(c.app, c.sess.mark, req, s.o.Now(), true)
	if n == 0 {
		return
	}
	s.log.Info("sessions ended by their person", "app", c.app, "account", c.sess.account, "sessions", n)
	s.o.Events.Emit(events.Event{Event: events.WebSessionEnded, Level: events.LevelLow, ClientIP: c.ip, Account: c.sess.account, Key: c.sess.personKey(), Reason: EndByUser,
		Data: map[string]any{"app": c.app, "kind": c.sess.kind, "count": n}})
}

// handleOwnSessionsEnd ends sessions of the console; the route asks for a
// fresh 2FA code. A session that is gone already is as good as ended.
func (s *Server) handleOwnSessionsEnd(w http.ResponseWriter, r *http.Request, c *call) {
	var req SessionsEnd
	if !decodeSessionsEnd(w, r, &req, &req) {
		return
	}
	s.endOwn(c, req)
	w.WriteHeader(http.StatusNoContent)
}

// handlePortalSessionsEnd ends sessions of the user page once the password
// and the code confirm it. The forms of one session go one after another,
// and a form about sessions that are gone already needs no confirmation:
// the second one of a double press ends nothing and is no error. The
// answer to an unknown name and to that of another person's session is the
// same one, and neither ends anything.
func (s *Server) handlePortalSessionsEnd(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalSessionsEnd
	if !decodeSessionsEnd(w, r, &req, &req.SessionsEnd) {
		return
	}
	select {
	case c.sess.busy <- struct{}{}:
		defer func() { <-c.sess.busy }()
	case <-r.Context().Done():
		return
	}
	if s.sessions.ending(c.app, c.sess.mark, req.SessionsEnd, s.o.Now(), false) > 0 {
		ok := s.userStep(w, c, true, func(p Portal) error {
			return p.PortalConfirm(r.Context(), c.sess.key, c.sess.dirPassword, bounded(req.Current), bounded(req.Code))
		})
		if !ok {
			return
		}
		s.endOwn(c, req.SessionsEnd)
	}
	w.WriteHeader(http.StatusNoContent)
}

// PortalConfirmer is the part of Portal that confirms an action the core
// of the web API makes itself.
type PortalConfirmer interface {
	// PortalConfirm checks the password the person signs in to the page
	// with, that of the directory for a session it opened, and uses up a
	// code of 2FA when it is connected: ErrPassword, ErrCode, ErrLocked
	// and ErrDirectoryDown as in PortalChangePassword.
	PortalConfirm(ctx context.Context, key string, directoryPassword bool, current, code string) error
}

// agentOf reads the names of the browser and its system from the header of
// the web container; anything but a known code is «other».
func agentOf(r *http.Request) useragent.Name {
	return useragent.ParseName(r.Header.Get(HeaderClientAgent))
}
