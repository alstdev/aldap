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
	// pathNotice is the notice without sign-in, linked from every page.
	pathNotice = "/notice"
	// pathNoticeStep is the notice a session reads before the account
	// opens.
	pathNoticeStep = "/sign-in/notice"
	// pathLinkNotice takes the acknowledgement in the password link flow.
	pathLinkNotice = "/set-password/notice"
)

// Kinds of the notice page.
const (
	noticePublic = "public"
	noticeStep   = "step"
	noticeLink   = "link"
	// noticeAppLink: on the way of a link for connecting 2FA.
	noticeAppLink = "app"
)

// noticePage is the data of a page of the notice.
type noticePage struct {
	*page
	// Kind is noticePublic, noticeStep, noticeLink or noticeAppLink.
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

// loadNotice reads the version in force in the language of the page;
// core.ErrNotFound when there is none.
func (h *Handler) loadNotice(r *http.Request, p *noticePage) error {
	n, err := h.core.PortalNotice(r.Context(), h.anonymous(r), p.Lang)
	if err != nil {
		return err
	}
	p.Version, p.Doc = n.Version, n.Doc
	p.Date = p.Catalog().DayYear(n.Published)
	return nil
}

func (h *Handler) newNotice(w http.ResponseWriter, r *http.Request, kind string) noticePage {
	p := noticePage{page: h.start(w, r, "portal.notice.title"), Kind: kind}
	p.Back = pathNotice
	return p
}

// noticePublicPage shows the notice in force to anyone (SPEC §27.2).
func (h *Handler) noticePublicPage(w http.ResponseWriter, r *http.Request) {
	p := h.newNotice(w, r, noticePublic)
	if err := h.loadNotice(r, &p); err != nil {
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
	if err := h.loadNotice(r, &p); err != nil {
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
	if err := h.loadNotice(r, &p); err != nil {
		refused(err)
		return
	}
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
		h.render.Render(w, http.StatusOK, "new", h.buildNew(p.page, pathLinkNew, p.Username, p.Code))
	case errors.Is(err, core.ErrNoticeChanged):
		h.linkNotice(w, r, p)
	default:
		h.linkRefused(w, p, err, "portal.link.invalid")
	}
}
