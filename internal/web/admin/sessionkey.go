package admin

// This file: the calls of the script of the console that keep the session
// with the key of the browser (SPEC §33.7). The page asks the core for a
// one-time challenge, signs it with the key it created at sign-in and
// sends the signature; the core checks it and gives the session a new
// cookie. The panel only passes the values on: it holds no key and
// decides nothing.

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"

	"aldap/internal/web/core"
)

// Paths of the calls of the script.
const (
	pathChallenge = "/session/challenge"
	pathProof     = "/session/proof"
)

// Bounds of the values the script sends.
const (
	// maxSessionKeyLen bounds the public key of the sign-in form (a P-256 point
	// in base64url is 87 characters).
	maxSessionKeyLen = 128
	// maxScriptBody bounds the body of a call of the script.
	maxScriptBody = 4 << 10
)

// scriptCall is the body of a call of the script; csrf is the token of
// the session, as the hidden field of a form carries it.
type scriptCall struct {
	CSRF      string `json:"csrf"`
	Action    string `json:"action,omitempty"`
	Digest    string `json:"digest,omitempty"`
	Challenge string `json:"challenge,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// scriptAnswer is the answer to the script; Signin is where an ended
// session leads.
type scriptAnswer struct {
	Challenge string `json:"challenge,omitempty"`
	Key       string `json:"key,omitempty"`
	ProofIn   int    `json:"proof_in"`
	Signin    string `json:"signin,omitempty"`
}

// readScript reads the call of the script and checks the token of the
// session; it writes the refusal.
func (h *Handler) readScript(w http.ResponseWriter, r *http.Request) (core.Caller, scriptCall, bool) {
	var in scriptCall
	who := h.caller(r)
	if who.Session == "" {
		writeScript(w, http.StatusUnauthorized, scriptAnswer{Signin: pathSignIn + "?notice=ended"})
		return who, in, false
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeScript(w, http.StatusUnsupportedMediaType, scriptAnswer{})
		return who, in, false
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxScriptBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || !h.cookies.CheckSessionToken(r, in.CSRF) {
		writeScript(w, http.StatusForbidden, scriptAnswer{})
		return who, in, false
	}
	return who, in, true
}

// sessionChallenge passes a request for a challenge to the core.
func (h *Handler) sessionChallenge(w http.ResponseWriter, r *http.Request) {
	who, in, ok := h.readScript(w, r)
	if !ok {
		return
	}
	ch, err := h.core.AdminChallenge(r.Context(), who, in.Action, in.Digest)
	if err != nil {
		h.scriptRefused(w, r, err)
		return
	}
	writeScript(w, http.StatusOK, scriptAnswer{Challenge: ch.Challenge, Key: ch.Key, ProofIn: ch.ProofIn})
}

// sessionProof passes a signature to the core and gives the browser the
// new cookie of the session.
func (h *Handler) sessionProof(w http.ResponseWriter, r *http.Request) {
	who, in, ok := h.readScript(w, r)
	if !ok {
		return
	}
	p, err := h.core.AdminProof(r.Context(), who, in.Challenge, in.Signature)
	if err != nil {
		h.scriptRefused(w, r, err)
		return
	}
	h.cookies.SetSessionID(w, p.Session)
	writeScript(w, http.StatusOK, scriptAnswer{ProofIn: p.ProofIn})
}

// scriptRefused answers a refusal of the core to the script: an ended
// session leads to the sign-in page, a replaced cookie or a used
// challenge is retried by the script, anything else waits.
func (h *Handler) scriptRefused(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, core.ErrSession):
		h.cookies.ClearSession(w)
		writeScript(w, http.StatusUnauthorized, scriptAnswer{Signin: pathSignIn + "?notice=ended"})
	case errors.Is(err, core.ErrOldCookie), errors.Is(err, core.ErrChallenge):
		writeScript(w, http.StatusConflict, scriptAnswer{})
	case errors.Is(err, core.ErrCSRF), errors.Is(err, core.ErrInvalid):
		writeScript(w, http.StatusForbidden, scriptAnswer{})
	default:
		h.quiet.Warn("the core did not serve a call of the script", "path", r.URL.Path, "err", err)
		writeScript(w, http.StatusServiceUnavailable, scriptAnswer{})
	}
}

func writeScript(w http.ResponseWriter, status int, a scriptAnswer) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(a); err != nil {
		slog.Debug("web: answer to the script not written", "err", err)
	}
}
