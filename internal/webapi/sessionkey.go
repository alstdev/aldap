package webapi

// This file: the protection of a console session (SPEC §33.7); that of a
// session of the user page is in portalkey.go. At sign-in
// the page creates an ECDSA P-256 key that cannot be exported and sends its
// public half; the session lives only while the browser signs a one-time
// challenge of the core with it, its cookie is replaced at every signature,
// and it ends on a call from another address. An action that needs the
// signature of the browser (a request to the server, the application of a
// draft) carries one over a challenge that names it. The core checks
// everything; the web container only passes the signature on (SPEC §20.2).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"net/netip"
	"time"

	"aldap/internal/events"
)

// Reasons of web_session_ended (SPEC §33.8).
const (
	EndAddressChanged = "address_changed"
	EndProofFailed    = "proof_failed"
	EndProofExpired   = "proof_expired"
	EndOldCookie      = "old_cookie"
)

// ReasonNoSessionKey refuses a console sign-in without a valid key of the
// browser; it is not counted as a failure.
const ReasonNoSessionKey = "no_session_key"

// Messages a key of the browser signs, apart for each use, so a signature
// that extends a session never confirms an action and the other way round.
const (
	proofPrefix  = "aldap console proof\n"
	actionPrefix = "aldap console action\n"
)

// ProofMessage is what the browser signs to extend its session.
func ProofMessage(challenge string) []byte { return []byte(proofPrefix + challenge) }

// ActionMessage is what the browser signs to confirm an action: the
// challenge, the name of the action and the digest of its object.
func ActionMessage(challenge, action, digest string) []byte {
	return []byte(actionPrefix + challenge + "\n" + action + "\n" + digest)
}

// Bounds of the values of the protection.
const (
	// p256PointBytes is an uncompressed point of P-256.
	p256PointBytes = 65
	// p256SigBytes is a signature of Web Crypto: r and s, 32 bytes each.
	p256SigBytes = 64
	maxActionLen = 64
	maxDigestLen = 128
)

// parseSessionKey parses the public key of the browser: an uncompressed
// P-256 point in base64url without padding. It returns the key and its
// thumbprint (base64url of the SHA-256 of the point).
func parseSessionKey(text string) (*ecdsa.PublicKey, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) != p256PointBytes {
		return nil, "", errors.New("webapi: the session key must be an uncompressed P-256 point")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, "", errors.New("webapi: the session key is not a P-256 point")
	}
	sum := sha256.Sum256(raw)
	return pub, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// verifySignature checks a Web Crypto ECDSA signature (r and s, base64url)
// over msg with SHA-256.
func verifySignature(pub *ecdsa.PublicKey, msg []byte, sig string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if pub == nil || err != nil || len(raw) != p256SigBytes {
		return false
	}
	h := sha256.Sum256(msg)
	r, s := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
	return ecdsa.Verify(pub, h[:], r, s)
}

// boundOf is the network of the address of a sign-in: the address itself,
// an IPv6 address as its /64.
func boundOf(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	bits := a.BitLen()
	if a.Is6() {
		bits = 64
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

// guarded reports a session with a key of the browser.
func (s *session) guarded() bool { return s.pub != nil }

// proofDue returns how long the page waits before it signs again: half
// of session_proof after the last signature.
func proofDue(sess *session, window time.Duration, now time.Time) time.Duration {
	if d := sess.proved.Add(window / 2).Sub(now); d > 0 {
		return d
	}
	return 0
}

// checkGuard applies the protection to a call of a console session: the
// address and the age of the last signature. A refusal ends the session
// and is written. A console session without a key never acts: only a
// sign-in with a key creates one. A session of the user page is not held
// to its address or to signatures: a phone changes its address between
// networks, and the page works without scripts (SPEC §36.6).
func (s *Server) checkGuard(w http.ResponseWriter, c *call, now time.Time) bool {
	sess := c.sess
	if sess.app != AppAdmin {
		return true
	}
	if !sess.guarded() {
		s.sessions.endWhere(func(x *session) bool { return x.cur == sess.cur })
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return false
	}
	reason := ""
	switch {
	case !sess.bound.Contains(c.addr):
		reason = EndAddressChanged
	case now.Sub(sess.proved) > c.st.proof:
		reason = EndProofExpired
	default:
		return true
	}
	s.endGuarded(c, sess, reason)
	writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
	return false
}

// endGuarded ends a console session for its protection and reports it.
// A missing signature follows a sleeping computer or a closed browser:
// it is an event of level low, never a notification; every other reason
// points to a session used outside its browser.
func (s *Server) endGuarded(c *call, sess *session, reason string) {
	s.sessions.endWhere(func(x *session) bool { return x.cur == sess.cur })
	s.reportEnded(c, sess, reason)
}

// reportEnded emits web_session_ended for a session that ended.
func (s *Server) reportEnded(c *call, sess *session, reason string) {
	level := events.LevelHigh
	if reason == EndProofExpired {
		level = events.LevelLow
	}
	s.o.Events.Emit(events.Event{Event: events.WebSessionEnded, Level: level, ClientIP: c.ip, Account: sess.account, Reason: reason,
		Data: map[string]any{"app": c.app, "kind": sess.kind}})
}

// ChallengeRequest asks for a one-time challenge: without an action it
// extends the session; with one it confirms that action on the object of
// digest.
type ChallengeRequest struct {
	Action string `json:"action,omitempty"`
	Digest string `json:"digest,omitempty"`
}

// Challenge is a one-time challenge for the key of the session; Key is
// the thumbprint of that key, by which the page finds it.
type Challenge struct {
	Challenge string    `json:"challenge"`
	Key       string    `json:"key"`
	Expires   time.Time `json:"expires"`
	// ProofIn is how many seconds the page may wait before it extends
	// the session; 0 means now.
	ProofIn int `json:"proof_in"`
}

// ProofRequest extends the session with a signature over a challenge.
type ProofRequest struct {
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

// Proof is the answer to a valid signature: the new session identifier
// (the CSRF token does not change) and the seconds until the next one.
type Proof struct {
	Session string `json:"session"`
	ProofIn int    `json:"proof_in"`
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request, c *call) {
	var req ChallengeRequest
	if !decode(w, r, &req) {
		return
	}
	if !c.sess.guarded() {
		writeError(w, http.StatusConflict, "no_session_key", "the session has no key of the browser")
		return
	}
	if len(req.Action) > maxActionLen || len(req.Digest) > maxDigestLen || (req.Action == "") != (req.Digest == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "an action and its digest come together")
		return
	}
	now := s.o.Now()
	v, err := s.sessions.newChallenge(c.sid, req.Action, req.Digest, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return
	}
	writeJSON(w, Challenge{Challenge: v, Key: c.sess.keyID, Expires: now.Add(challengeTTL).UTC(), ProofIn: seconds(proofDue(c.sess, c.st.proof, now))})
}

func (s *Server) handleProof(w http.ResponseWriter, r *http.Request, c *call) {
	var req ProofRequest
	if !decode(w, r, &req) {
		return
	}
	if !c.sess.guarded() {
		writeError(w, http.StatusConflict, "no_session_key", "the session has no key of the browser")
		return
	}
	if c.grace {
		// A replaced cookie still works for a moment but never extends.
		writeError(w, http.StatusConflict, "old_cookie", "the cookie was replaced; call with the new one")
		return
	}
	now := s.o.Now()
	ch, ok := s.sessions.takeChallenge(c.sid, req.Challenge, now)
	if !ok || ch.action != "" {
		writeError(w, http.StatusForbidden, "challenge_invalid", "ask for a new challenge")
		return
	}
	if !verifySignature(c.sess.pub, ProofMessage(ch.value), req.Signature) {
		s.endGuarded(c, c.sess, EndProofFailed)
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return
	}
	id, err := s.sessions.rotate(c.sid, now)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return
	}
	writeJSON(w, Proof{Session: id, ProofIn: seconds(c.st.proof / 2)})
}

// ActionProof is the signature of the browser that confirms an action.
type ActionProof struct {
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

// errActionProof refuses an action without the signature of the browser
// over a challenge that names it.
var errActionProof = errors.New("webapi: the action needs a signature of the browser")

// checkAction checks the signature of an action of a console session: a
// challenge of the session that names action and digest, signed by the
// key of the session. A missing signature, or one for another action or
// object, is refused (errActionProof); a signature the key did not make
// ends the session.
func (s *Server) checkAction(c *call, action, digest string, p ActionProof) error {
	if !c.sess.guarded() || c.grace {
		return errActionProof
	}
	ch, ok := s.sessions.takeChallenge(c.sid, p.Challenge, s.o.Now())
	if !ok || ch.action != action || ch.digest != digest {
		return errActionProof
	}
	if !verifySignature(c.sess.pub, ActionMessage(ch.value, ch.action, ch.digest), p.Signature) {
		s.endGuarded(c, c.sess, EndProofFailed)
		return errSessionEnded
	}
	return nil
}

// errSessionEnded reports an action whose check ended the session.
var errSessionEnded = errors.New("webapi: the session ended")

// seconds rounds d up to whole seconds.
func seconds(d time.Duration) int {
	return int((d + time.Second - 1) / time.Second)
}
