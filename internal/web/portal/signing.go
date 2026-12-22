package portal

// This file: the actions of the user page that act as a second factor
// (SPEC §36.6). The script signs the form with the key the browser created
// at sign-in; the core accepts it only from the address of that sign-in.
// The page only passes the signature on. It comes with a one-time
// challenge, so the script makes no request of its own.

import (
	"errors"
	"net/http"

	"aldap/internal/web/core"
)

// Bounds of what the script adds to a form, longer than any valid value.
const (
	maxKey       = 128
	maxChallenge = 128
	maxSignature = 128
)

// signing is what a form needs to be signed.
type signing struct {
	// Challenge is what the browser signs and Key names the key it signs
	// with.
	Challenge, Key string
	// Trouble says why the form cannot be signed and what to do; the page
	// shows it in place of the form.
	Trouble string
}

// status is the status of the page that shows the form.
func (s signing) status() int {
	if s.Trouble != "" {
		return http.StatusForbidden
	}
	return http.StatusOK
}

// signing asks the core for the challenge of a page. ok is false when the
// answer is written.
func (h *Handler) signing(w http.ResponseWriter, r *http.Request, who core.Caller, p *page) (signing, bool) {
	ch, err := h.core.PortalChallenge(r.Context(), who)
	switch {
	case err == nil:
		return signing{Challenge: ch.Challenge, Key: ch.Key}, true
	case errors.Is(err, core.ErrSessionKey):
		return signing{Trouble: p.T("portal.sign.nokey")}, true
	case errors.Is(err, core.ErrAddress):
		return signing{Trouble: p.T("portal.sign.address")}, true
	}
	h.refused(w, r, err)
	return signing{}, false
}

// signed returns the signature of a form.
func signed(r *http.Request) core.ActionProof {
	return core.ActionProof{Challenge: field(r, "challenge", maxChallenge), Signature: field(r, "signature", maxSignature)}
}

// refusedSign reports a refusal of the signature and puts what to do on
// the page: the form again, or a new sign-in.
func (p *page) refusedSign(s *signing, err error) bool {
	switch {
	case errors.Is(err, core.ErrUnsigned):
		p.Error = p.T("portal.sign.unsigned")
	case errors.Is(err, core.ErrChallenge):
		p.Error = p.T("portal.sign.stale")
	case errors.Is(err, core.ErrAddress):
		s.Trouble = p.T("portal.sign.address")
	case errors.Is(err, core.ErrSessionKey):
		s.Trouble = p.T("portal.sign.nokey")
	default:
		return false
	}
	return true
}
