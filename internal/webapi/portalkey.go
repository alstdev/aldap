package webapi

// This file: the protection of a session of the user page (SPEC §36.6).
// Every extension of the session replaces its cookie (session.go), which
// needs no scripts. An action that acts as a second factor is signed by the
// key the browser created at sign-in and accepted only from the address of
// that sign-in; the rest of the page works without the key and from any
// address. The core checks everything; the web container only passes the
// signature on.

import (
	"crypto/ecdsa"
	"net/http"
	"time"

	"aldap/internal/events"
)

// SignAppPassword is the action of the user page that makes a password
// for an application; its digest is the name of the profile.
const SignAppPassword = "app_password"

// pageActionPrefix starts what the browser signs on the user page, apart
// from the messages of the console.
const pageActionPrefix = "aldap page action\n"

// PageActionMessage is what the browser signs to confirm an action of the
// user page: the challenge of the page, the name of the action and the
// digest of its object.
func PageActionMessage(challenge, action, digest string) []byte {
	return []byte(pageActionPrefix + challenge + "\n" + action + "\n" + digest)
}

// Bounds of the challenges of the user page. A challenge comes with the
// page and waits until the person has typed the password and the code, so
// it lives as long as an idle session does by default.
const (
	pageChallengeTTL  = 10 * time.Minute
	maxPageChallenges = 16
	// challengePage is the action of a challenge of the user page: the
	// signature names the action itself, so one challenge serves every
	// form of a page, once.
	challengePage = "page"
)

// PageChallenge is a one-time challenge of a page of the user page; Key is
// the thumbprint of the key of the session, by which the page finds it.
type PageChallenge struct {
	Challenge string    `json:"challenge"`
	Key       string    `json:"key"`
	Expires   time.Time `json:"expires"`
}

// portalKey reads the form of a sign-in into req, and the key of the
// browser from it: none for a browser without scripts. A malformed key refuses the sign-in before the password
// is looked at; it is not counted as a failure.
func (s *Server) portalKey(w http.ResponseWriter, r *http.Request, c *call, req *PortalLoginRequest) (*ecdsa.PublicKey, string, bool) {
	if !decode(w, r, req) {
		return nil, "", false
	}
	if req.Key == "" {
		return nil, "", true
	}
	pub, keyID, err := parseSessionKey(req.Key)
	if err != nil {
		s.o.Events.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: c.ip, Account: cleanName(req.Username), Reason: ReasonNoSessionKey,
			Data: map[string]any{"app": c.app, "kind": KindUser}})
		writeError(w, http.StatusBadRequest, ReasonNoSessionKey, "the key of the browser is not valid")
		return nil, "", false
	}
	return pub, keyID, true
}

// canSign checks what an action that acts as a second factor needs before
// its signature: a key of the session and the address of the sign-in. It
// writes the refusal; the session goes on.
func (s *Server) canSign(w http.ResponseWriter, c *call) bool {
	switch {
	case !c.sess.guarded():
		writeError(w, http.StatusConflict, ReasonNoSessionKey, "the session has no key of the browser; sign in again with scripts")
	case !c.sess.bound.Contains(c.addr):
		writeError(w, http.StatusConflict, EndAddressChanged, "the address is not the one of the sign-in; sign in again")
	default:
		return true
	}
	return false
}

func (s *Server) handlePortalChallenge(w http.ResponseWriter, r *http.Request, c *call) {
	var req struct{}
	if !decode(w, r, &req) || !s.canSign(w, c) {
		return
	}
	now := s.o.Now()
	expires := now.Add(pageChallengeTTL)
	v, err := s.sessions.addChallenge(c.sid, challenge{action: challengePage, expires: expires}, maxPageChallenges, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return
	}
	writeJSON(w, PageChallenge{Challenge: v, Key: c.sess.keyID, Expires: expires.UTC()})
}

// checkPageAction checks the signature of an action of the user page and
// writes the refusal. Without a signature or a valid challenge the action
// is refused and the page may ask for a new challenge. A signature over a
// valid challenge that does not match was not made by a page of this
// session: it ends the session with an event of level high, as in the
// console.
func (s *Server) checkPageAction(w http.ResponseWriter, c *call, action, digest string, p ActionProof) bool {
	if !s.canSign(w, c) {
		return false
	}
	if p.Signature == "" || digest == "" || len(digest) > maxDigestLen {
		writeError(w, http.StatusForbidden, "action_unsigned", "the action needs a signature of the browser")
		return false
	}
	ch, ok := challenge{}, false
	if !c.grace {
		ch, ok = s.sessions.takeChallenge(c.sid, p.Challenge, s.o.Now())
	}
	if !ok || ch.action != challengePage {
		writeError(w, http.StatusForbidden, "challenge_invalid", "ask for a new challenge")
		return false
	}
	if !verifySignature(c.sess.pub, PageActionMessage(ch.value, action, digest), p.Signature) {
		s.endGuarded(c, c.sess, EndProofFailed)
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return false
	}
	return true
}
