package portal

import (
	"errors"
	"net/http"
	"strconv"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the data processing notice.
const (
	// pathNotice is the notice a signed-in person opens again, linked from
	// every page after the sign-in; without a session there is no such page
	// (SPEC §47.4).
	pathNotice = "/notice"
	// pathNoticeStep is the notice a session reads before the account
	// opens.
	pathNoticeStep = "/sign-in/notice"
	// pathLinkNotice takes the acknowledgement in the password link flow.
	pathLinkNotice = "/set-password/notice"
)

// Kinds of the notice page.
const (
	noticeAgain = "again"
	noticeStep  = "step"
	noticeLink  = "link"
	// noticeAppLink: on the way of a link for connecting 2FA.
	noticeAppLink = "app"
)

// noticePage is the data of a page of the notice.
type noticePage struct {
	*page
	// Kind is noticeAgain, noticeStep, noticeLink or noticeAppLink.
	Kind string
	// Version is the number of the version shown; Date its date.
	Version int
	Date    string
	Doc     core.NoticeDoc
	// Username and Code are the pair of a link (noticeLink,
	// noticeAppLink).
	Username string
	Code     string
}

// loadNotice reads the version in force in the language of the page for the
// session of who; core.ErrNotFound when there is none.
func (h *Handler) loadNotice(r *http.Request, who core.Caller, p *noticePage) error {
	n, err := h.core.PortalNotice(r.Context(), who, p.Lang)
	if err != nil {
		return err
	}
	p.show(&n)
	return nil
}

// show puts a version on the page.
func (p *noticePage) show(n *core.Notice) {
	p.Version, p.Doc = n.Version, n.Doc
	p.Date = p.Catalog().DayYear(n.Published)
}

func (h *Handler) newNotice(w http.ResponseWriter, r *http.Request, kind string) noticePage {
	p := noticePage{page: h.start(w, r, "portal.notice.title"), Kind: kind}
	p.Back = pathNotice
	return p
}

// noticeAgainPage shows the notice in force to a person who signed in.
// Anyone else gets the answer to an unknown address, cookie or not, also
// while the core cannot say whose session it is: nothing tells that the page
// exists (SPEC §47.4).
func (h *Handler) noticeAgainPage(w http.ResponseWriter, r *http.Request) {
	who := h.caller(r)
	if who.Session == "" {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	sess, err := h.core.PortalSession(r.Context(), who)
	if err != nil && !errors.Is(err, core.ErrSession) {
		h.quiet.Warn("the core did not serve a call", "path", r.URL.Path, "err", err)
	}
	if err != nil || sess.Step != "" && sess.Step != core.StepNotice {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.replace(w, sess)
	if sess.Step == core.StepNotice {
		web.Redirect(w, pathNoticeStep)
		return
	}
	p := h.newNotice(w, r, noticeAgain)
	p.CSRF = who.CSRF
	switch err := h.loadNotice(r, who, &p); {
	case errors.Is(err, core.ErrSession): // it ended between the two calls
		h.Fail(w, r, http.StatusNotFound)
		return
	case err != nil:
		h.refused(w, r, err)
		return
	}
	h.render.Render(w, http.StatusOK, "notice", p)
}

// noticeStepPage shows the notice a signed-in person reads before the
// account opens.
func (h *Handler) noticeStepPage(w http.ResponseWriter, r *http.Request) {
	who, sess, ok := h.session(w, r, core.StepNotice)
	if !ok {
		return
	}
	h.renderStep(w, r, who, sess)
}

func (h *Handler) renderStep(w http.ResponseWriter, r *http.Request, who core.Caller, sess core.PortalSession) {
	p := h.newNotice(w, r, noticeStep)
	p.Back = pathNoticeStep
	p.CSRF, p.Trusted = who.CSRF, sess.Trusted
	if err := h.loadNotice(r, who, &p); err != nil {
		h.refused(w, r, err)
		return
	}
	h.render.Render(w, http.StatusOK, "notice", p)
}

// noticeAck records that the person read the version the page showed and
// goes on to the next step. A version published meanwhile is shown
// instead: the person reads it first.
func (h *Handler) noticeAck(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, core.StepNotice)
	if !ok {
		return
	}
	version, err := strconv.Atoi(field(r, "version", 10))
	if err != nil || version <= 0 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	sess, err := h.core.PortalNoticeAck(r.Context(), who, version)
	switch {
	case err == nil:
		web.Redirect(w, stepPath(sess.Step))
	case errors.Is(err, core.ErrNoticeChanged):
		web.Redirect(w, pathNoticeStep)
	default:
		h.refused(w, r, err)
	}
}

// linkNotice shows the notice in the password link flow, after a right
// pair: the form carries the pair on.
func (h *Handler) linkNotice(w http.ResponseWriter, r *http.Request, lp linkPage) {
	h.pairNotice(w, r, lp, noticeLink, func(err error) {
		h.linkRefused(w, lp, err, "portal.link.invalid")
	})
}

// pairNotice shows the notice on the way of a link; refused answers when
// it cannot be read.
func (h *Handler) pairNotice(w http.ResponseWriter, r *http.Request, lp linkPage, kind string, refused func(error)) {
	p := noticePage{page: lp.page, Kind: kind, Username: lp.Username, Code: lp.Code}
	p.setTitle(p.T("portal.notice.title"))
	purpose := core.LinkPassword
	if kind == noticeAppLink {
		purpose = core.LinkTOTP
	}
	n, err := h.core.PortalLinkNoticeText(r.Context(), h.anonymous(r), purpose, lp.Username, lp.Code, p.Lang)
	if err != nil {
		refused(err)
		return
	}
	p.show(&n)
	h.render.Render(w, http.StatusOK, "notice", p)
}

// linkNoticeAck records the acknowledgement of the link flow and opens
// the «New password» page; the link stays valid.
func (h *Handler) linkNoticeAck(w http.ResponseWriter, r *http.Request) {
	p, ok := h.linkForm(w, r)
	if !ok {
		return
	}
	version, err := strconv.Atoi(field(r, "version", 10))
	if err != nil || version <= 0 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	err = h.core.PortalLinkNotice(r.Context(), h.anonymous(r), core.LinkPassword, p.Username, p.Code, version)
	switch {
	case err == nil:
		h.openNew(w, r, p)
	case errors.Is(err, core.ErrNoticeChanged):
		h.linkNotice(w, r, p)
	default:
		h.linkRefused(w, p, err, "portal.link.invalid")
	}
}
