package portal

import (
	"net/http"
	"net/url"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathSessionsEnd is the page that confirms the end of other sessions
// (SPEC §42.14).
const pathSessionsEnd = "/sessions/end"

// maxSession bounds the name of a session in an address and a form.
const maxSession = 64

// Notices of the account page.
const (
	noticeSessionEnded  = "session_ended"
	noticeSessionsEnded = "sessions_ended"
	noticeSessionGone   = "session_gone"
)

// sessionsEndPage asks to confirm the end of one session, or of all but
// that of this browser.
type sessionsEndPage struct {
	confirmPage
	// Session is the session to end; nil for all the others.
	Session *ui.SessionView
}

// sessionsEndOf builds the page for the session named id, or for all the
// others when id is empty. Nothing to end, because the session has ended
// already, its name is unknown or it is that of another person, leads back
// to the account page with the same words.
func (h *Handler) sessionsEndOf(w http.ResponseWriter, r *http.Request, who core.Caller, id string) (sessionsEndPage, bool) {
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return sessionsEndPage{}, false
	}
	var target *core.OpenSession
	for i := range acc.Sessions {
		if s := &acc.Sessions[i]; !s.Current && (id == "" || s.ID == id) {
			target = s
			break
		}
	}
	if target == nil {
		web.Redirect(w, pathHome+"?notice="+noticeSessionGone)
		return sessionsEndPage{}, false
	}
	title, back := "portal.sessions.others.title", pathSessionsEnd
	if id != "" {
		title, back = "portal.sessions.single.title", back+"?"+url.Values{"session": {id}}.Encode()
	}
	cp, ok := h.startConfirm(w, r, who, &acc, title, back)
	if !ok {
		return sessionsEndPage{}, false
	}
	p := sessionsEndPage{confirmPage: cp}
	if id != "" {
		v := p.page.Session(target)
		p.Session = &v
	}
	return p, true
}

// sessionField returns the name of the session of a query or a form.
func sessionField(v url.Values) string {
	id := v.Get("session")
	return id[:min(len(id), maxSession)]
}

func (h *Handler) sessionsEndPage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	if p, ok := h.sessionsEndOf(w, r, who, sessionField(r.URL.Query())); ok {
		h.render.Render(w, http.StatusOK, "sessions_end", p)
	}
}

// sessionsEnd ends the sessions once the password and the code confirm it.
// The form sent twice ends nothing the second time and says the same.
func (h *Handler) sessionsEnd(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	id := sessionField(r.PostForm)
	current, otp := r.PostForm.Get("current"), otpField(r)
	if len(current) > maxPassword {
		current = ""
	}
	err := h.core.PortalSessionsEnd(r.Context(), who, id, current, otp)
	switch {
	case err == nil && id == "":
		web.Redirect(w, pathHome+"?notice="+noticeSessionsEnded)
	case err == nil:
		web.Redirect(w, pathHome+"?notice="+noticeSessionEnded)
	case credentials(err):
		if p, ok := h.sessionsEndOf(w, r, who, id); ok {
			p.refuseConfirm()
			h.render.Render(w, http.StatusUnauthorized, "sessions_end", p)
		}
	default:
		h.refused(w, r, err)
	}
}
