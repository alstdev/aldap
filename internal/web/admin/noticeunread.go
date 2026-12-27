package admin

// This file: the notice in force to print or save for the people who cannot
// sign in, and the people who have not read it (SPEC §47.4, §47.7).

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the version in force and of its readers.
const (
	pathNoticePrint  = "/privacy/notice/print"
	pathNoticeFile   = "/privacy/notice/file"
	pathNoticeUnread = "/privacy/notice/unread"
)

// noticeLangs are the languages of the notice with the names of their tabs.
var noticeLangs = []struct{ code, key string }{{"uk", "privacy.notice.lang_uk"}, {"en", "privacy.notice.lang_en"}}

// printPage is the data of the page of the version in force.
type printPage struct {
	*panelPage
	Crumbs []crumb
	Doc    core.NoticeDoc
	// Heading and Edition (the version of the notice) are in the language of
	// the document: they are printed with it. Version is the one of the
	// program at the bottom of every page.
	Heading  string
	Edition  string
	FileHref string
	// Langs switch the language of the document.
	Langs []navItem
}

// unreadPage is the data of the page of the people who have not read the
// version in force.
type unreadPage struct {
	*panelPage
	Crumbs  []crumb
	Lead    string
	URL     string
	Outside string
	People  []core.NoticeReader
	// Range, Prev and Next page the list.
	Range      string
	Prev, Next string
	CodeError  string
}

func (h *Handler) readerRoutes() {
	h.mux.HandleFunc("GET "+pathNoticePrint, h.noticePrint)
	h.mux.HandleFunc("GET "+pathNoticeFile, h.noticeFile)
	h.mux.HandleFunc("GET "+pathNoticeUnread, h.noticeUnread)
	h.mux.HandleFunc("POST "+pathNoticeUnread, h.noticeUnreadFile)
}

// noticeCrumbs lead from a page of the notice back to it.
func (p *panelPage) noticeCrumbs(last string) []crumb {
	return []crumb{{Href: pathPrivacy, Text: p.T("privacy.title")}, {Href: pathNotice, Text: p.T("privacy.section.notice")}, {Text: last}}
}

// noticeLang is the language of the document the address asks for; without
// one, the language of the page.
func (p *panelPage) noticeLang(r *http.Request) string {
	lang := r.URL.Query().Get("lang")
	for _, l := range noticeLangs {
		if l.code == lang {
			return lang
		}
	}
	return p.Lang
}

// langTabs switch the language of the document of the page path.
func (p *panelPage) langTabs(path, lang string) []navItem {
	out := make([]navItem, 0, len(noticeLangs))
	for _, l := range noticeLangs {
		out = append(out, navItem{Href: path + "?lang=" + l.code, Label: p.T(l.key), Current: l.code == lang})
	}
	return out
}

// noticePrint shows the version in force to print it or save it as a file.
func (h *Handler) noticePrint(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "privacy.print.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return
	}
	lang := p.noticeLang(r)
	n, err := h.core.AdminNoticeCurrent(r.Context(), p.who, lang)
	if err != nil {
		h.noVersion(w, r, err)
		return
	}
	cat := h.render.Bundle().Catalog(lang)
	h.render.Render(w, http.StatusOK, "notice_print", printPage{panelPage: p, Crumbs: p.noticeCrumbs(p.T("privacy.print.title")), Doc: n.Doc,
		Heading: cat.T("portal.notice.title"), Edition: cat.T("portal.notice.version", "n", n.Version, "date", cat.DayYear(n.Published)),
		FileHref: pathNoticeFile + "?lang=" + lang, Langs: p.langTabs(pathNoticePrint, lang)})
}

// noVersion answers a page of the version in force before the first one:
// the page of the notice says what to do. Other errors are refusals.
func (h *Handler) noVersion(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, core.ErrNotFound) {
		web.Redirect(w, pathNotice)
		return
	}
	h.refused(w, r, err)
}

// noticeFile answers with the version in force as an HTML file.
func (h *Handler) noticeFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "privacy.print.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return
	}
	lang := p.noticeLang(r)
	n, err := h.core.AdminNoticeCurrent(r.Context(), p.who, lang)
	if err != nil {
		h.noVersion(w, r, err)
		return
	}
	data, err := h.core.AdminNoticeFile(r.Context(), p.who, lang)
	if err != nil {
		h.noVersion(w, r, err)
		return
	}
	sendFile(w, "text/html; charset=utf-8", "notice-v"+strconv.Itoa(n.Version)+"-"+lang+".html", data)
}

// sendFile answers with data as a file to save.
func sendFile(w http.ResponseWriter, kind, name string, data []byte) {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data) //nolint:errcheck,gosec // an attachment with nosniff, not a page; the client went away
}

// noticeUnread lists the people who have not read the version in force.
func (h *Handler) noticeUnread(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "privacy.unread.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return
	}
	page := 1
	if s := r.URL.Query().Get("page"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			h.Fail(w, r, http.StatusNotFound)
			return
		}
		page = n
	}
	h.unreadPage(w, r, p, http.StatusOK, page, "")
}

func (h *Handler) unreadPage(w http.ResponseWriter, r *http.Request, p *panelPage, status, page int, codeError string) {
	list, err := h.core.AdminNoticeUnread(r.Context(), p.who, page)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	if list.Version == 0 {
		web.Redirect(w, pathNotice)
		return
	}
	out := unreadPage{panelPage: p, Crumbs: p.noticeCrumbs(p.T("privacy.unread.title")), Lead: p.T("privacy.unread.lead", "n", list.Version),
		URL: list.URL, People: list.Items, CodeError: codeError}
	if list.Outside > 0 {
		out.Outside = p.N("privacy.unread.outside", list.Outside)
	}
	if n := len(list.Items); n > 0 {
		href := func(page int) string {
			return pathNoticeUnread + "?" + url.Values{"page": {strconv.Itoa(page)}}.Encode()
		}
		from := (list.Page-1)*list.PerPage + 1
		out.Range = p.T("users.range", "from", p.Num(from), "to", p.Num(from+n-1), "total", p.Num(list.Total))
		if list.Page > 1 {
			out.Prev = href(list.Page - 1)
		}
		if from+n-1 < list.Total {
			out.Next = href(list.Page + 1)
		}
	}
	h.render.Render(w, status, "notice_unread", out)
}

// noticeUnreadFile answers the export of the list with a CSV file.
func (h *Handler) noticeUnreadFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "privacy.unread.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return
	}
	code, codeOK := codeField(r)
	if !codeOK || code == "" {
		h.unreadPage(w, r, p, http.StatusForbidden, 1, p.T("dir.code.refused"))
		return
	}
	data, err := h.core.AdminNoticeUnreadCSV(r.Context(), p.who, code)
	switch {
	case err == nil:
		sendFile(w, "text/csv; charset=utf-8", "notice-unread.csv", data)
	case errors.Is(err, core.ErrCode):
		h.unreadPage(w, r, p, http.StatusForbidden, 1, p.T("dir.code.refused"))
	default:
		h.noVersion(w, r, err)
	}
}
