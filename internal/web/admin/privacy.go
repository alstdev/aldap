package admin

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the personal data section (SPEC §27).
const (
	pathPrivacy         = "/privacy"
	pathNotice          = "/privacy/notice"
	pathNoticeDraft     = "/privacy/notice/draft"
	pathNoticePublish   = "/privacy/notice/publish"
	pathNoticeAcks      = "/privacy/notice/acknowledgements"
	pathNoticePreview   = "/privacy/notice/preview"
	privacyFirstSection = pathRequests
)

// privacySections are the sections of the personal data section in their
// order.
var privacySections = []struct{ href, key string }{
	{pathRequests, "privacy.section.requests"},
	{pathPlanned, "privacy.section.planned"},
	{pathBreaches, "privacy.section.breaches"},
	{pathNotice, "privacy.section.notice"},
	{pathRecipients, "privacy.section.recipients"},
	{pathCompliance, "privacy.section.compliance"},
	{pathLogCheck, "privacy.section.log"},
}

// autoSections are the sections of the notice the core writes, with where
// each one comes from.
var autoSections = []struct{ id, key string }{
	{"who", "privacy.auto.who"}, {"data", "privacy.auto.data"}, {"source", "privacy.auto.source"},
	{"purpose", "privacy.auto.purpose"}, {"recipients", "privacy.auto.recipients"}, {"terms", "privacy.auto.terms"},
	{"rights", "privacy.auto.rights"}, {"automated", "privacy.auto.automated"}, {"changes", "privacy.auto.changes"},
}

// Kinds of an export of acknowledgements.
const (
	acksVersion = "version"
	acksPerson  = "person"
)

// maxAckUser bounds the user name of an export, in bytes.
const maxAckUser = 256

// textPair is a text of the administrator in both languages, as a form
// shows it.
type textPair struct {
	Name   string
	Legend string
	// Hint stands under the legend; empty = none.
	Hint string
	UK   string
	EN   string
	Rows int
}

// autoRow is one row of the table of the sections the core writes.
type autoRow struct {
	Section string
	Source  string
}

// noticePage is the data of the page of the notice.
type noticePage struct {
	*panelPage
	Sections []navItem
	// Banner says why a version is due; empty when the version in force
	// matches.
	BannerTitle string
	BannerText  string
	// Current, Read and URL describe the version in force; empty without
	// one.
	Current string
	Read    string
	URL     string
	Texts   []textPair
	Max     int
	Auto    []autoRow
	// Next is the number of the next version; Publish is true when there
	// is something to publish.
	Next    int
	Publish bool
	// Missing says which settings a version cannot be published without;
	// the banner links the settings then.
	Missing string
	// Versions are the published versions for the export.
	Versions []optionView
	AckKind  string
	AckUser  string
	// The messages of the forms.
	DraftError   string
	PublishError string
	AckError     string
	UserError    string
	// Fixed: the configuration file does not let the console change the
	// texts; they are shown, the next version has the default ones.
	Fixed     bool
	FixedText []textPart
}

// privacyPanel starts a page of the section: only an administrator of a
// core with the section opens it.
func (h *Handler) privacyPanel(w http.ResponseWriter, r *http.Request, p *panelPage) bool {
	switch {
	case !p.sess.Privacy:
		h.Fail(w, r, http.StatusNotFound)
		return false
	case !p.Admin():
		h.Fail(w, r, http.StatusForbidden)
		return false
	}
	return true
}

func (h *Handler) privacyRoutes() {
	h.mux.HandleFunc("GET "+pathPrivacy, h.privacyHome)
	h.mux.HandleFunc("GET "+pathNotice, h.noticeAdmin)
	h.mux.HandleFunc("GET "+pathNoticePreview, h.noticePreview)
	h.mux.HandleFunc("POST "+pathNoticeDraft, h.noticeDraft)
	h.mux.HandleFunc("POST "+pathNoticePublish, h.noticePublish)
	h.mux.HandleFunc("POST "+pathNoticeAcks, h.noticeAcks)
	h.readerRoutes()
	h.requestRoutes()
	h.plannedRoutes()
	h.breachRoutes()
	h.logCheckRoutes()
}

// privacyHome opens the first section.
func (h *Handler) privacyHome(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "privacy.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return
	}
	web.Redirect(w, privacyFirstSection)
}

func (h *Handler) noticeAdmin(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "privacy.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return
	}
	st, err := h.core.AdminNotice(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	h.noticePage(w, p, st, nil, http.StatusOK, func(*noticePage) {})
}

// noticePage writes the page of the notice. texts, when not nil, are the
// texts of a refused draft; change adds the messages of a form.
func (h *Handler) noticePage(w http.ResponseWriter, base *panelPage, st core.NoticeAdmin, texts *core.NoticeTexts, status int, change func(*noticePage)) {
	p := noticePage{panelPage: base, Max: core.NoticeTextMaxLen, Next: st.Next, AckKind: acksVersion}
	for _, s := range privacySections {
		p.Sections = append(p.Sections, navItem{Href: s.href, Label: p.T(s.key), Current: s.href == pathNotice})
	}
	cat := p.Catalog()
	p.banner(st)
	if c := st.Current; c != nil {
		p.Current = p.T("privacy.notice.version", "n", c.N, "date", cat.DayYear(c.Published))
		p.Read = p.Num(st.Read)
		if st.People >= 0 {
			p.Read = p.T("privacy.notice.read_of", "read", p.Num(st.Read), "people", p.Num(st.People))
		}
		p.URL = st.URL
	}
	for _, v := range st.Versions {
		p.Versions = append(p.Versions, optionView{Value: strconv.Itoa(v.N), Label: p.T("privacy.notice.version", "n", v.N, "date", cat.DayYear(v.Published))})
	}
	if len(p.Versions) > 0 {
		p.Versions[0].Checked = true
	}
	t := st.Draft
	if texts != nil {
		t = *texts
	}
	if st.Fixed {
		p.Fixed = true
		key := "privacy.notice.fixed"
		if st.Saved != nil {
			t, key = *st.Saved, "privacy.notice.fixed_saved"
		}
		p.FixedText = p.codeText(key, map[string]string{"value": `"privacy"`, "key": "[web.admin] console_edit"})
	}
	abroad := textPair{Name: "abroad", Legend: p.T("privacy.notice.abroad"), Hint: p.T("privacy.notice.abroad_hint"), UK: t.Abroad.UK, EN: t.Abroad.EN, Rows: 2}
	p.Texts = []textPair{
		{Name: "intro", Legend: p.T("privacy.notice.intro"), UK: t.Intro.UK, EN: t.Intro.EN, Rows: 5},
		{Name: "where", Legend: p.T("privacy.notice.where"), Hint: p.T("privacy.notice.where_hint"), UK: t.Where.UK, EN: t.Where.EN, Rows: 2},
		abroad,
	}
	p.Auto = p.autoRows(st.Preview[p.Lang].Sections)
	change(&p)
	h.render.Render(w, status, "notice", p)
}

// missingNames lists the settings that say who processes the data and are
// not set.
func (p *panelPage) missingNames(missing []string) string {
	names := make([]string, 0, len(missing))
	for _, m := range missing {
		names = append(names, p.T("compliance.missing."+m))
	}
	return strings.Join(names, ", ")
}

// banner says why the notice needs to be published, or why it cannot be.
func (p *noticePage) banner(st core.NoticeAdmin) {
	switch {
	case len(st.Missing) > 0:
		// Nothing is published until the settings name who processes the
		// data.
		names := p.missingNames(st.Missing)
		p.BannerTitle, p.BannerText = p.T("privacy.notice.missing.title"), p.T("privacy.notice.missing.text", "names", names)
		if st.Current != nil {
			p.BannerText += " " + p.T("privacy.notice.missing.in_force", "n", st.Current.N)
		}
		p.Missing = p.T("privacy.notice.missing.publish", "names", names)
	case st.Current == nil:
		p.BannerTitle, p.BannerText, p.Publish = p.T("privacy.notice.none.title"), p.T("privacy.notice.none.text"), true
	case st.Stale:
		var reasons []string
		for _, r := range core.NoticeReasons {
			if slices.Contains(st.Reasons, r) {
				reasons = append(reasons, p.T("privacy.reason."+r))
			}
		}
		p.BannerTitle = p.T("privacy.notice.stale.title")
		p.BannerText = p.T("privacy.notice.stale.text", "reasons", strings.Join(reasons, " "), "n", st.Current.N)
		p.Publish = true
	}
}

// autoRows names the parts of the notice the service fills in, with
// where each comes from, in the order of the next version.
func (p *noticePage) autoRows(sections []core.NoticeSection) []autoRow {
	headings := map[string]string{}
	for _, s := range sections {
		headings[s.ID] = s.Heading
	}
	var out []autoRow
	for _, a := range autoSections {
		if hd := headings[a.id]; hd != "" {
			src := p.T(a.key)
			if a.id == "data" && p.Mode != core.ModeStandalone {
				src = p.T("privacy.auto.data_vault")
			}
			out = append(out, autoRow{Section: hd, Source: src})
		}
	}
	return out
}

// privacyAction starts a form of the page of the notice. It answers the
// refusal and returns false when the form, the session or the role does
// not allow it.
func (h *Handler) privacyAction(w http.ResponseWriter, r *http.Request) (*panelPage, bool) {
	p, ok := h.action(w, r, "privacy.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return nil, false
	}
	return p, true
}

// noticeText reads a text of the draft: line breaks as \n, a tab as a
// space, without the spaces around it.
func noticeText(r *http.Request, name string) string {
	return strings.TrimSpace(strings.NewReplacer("\r\n", "\n", "\r", "\n", "\t", " ").Replace(r.PostForm.Get(name)))
}

// noticeTextOK checks a text as the core does: its length and no control
// characters but line breaks.
func noticeTextOK(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > core.NoticeTextMaxLen {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' {
			return false
		}
	}
	return true
}

func (h *Handler) noticeDraft(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	texts := core.NoticeTexts{
		Intro:  core.NoticeLang{UK: noticeText(r, "intro-uk"), EN: noticeText(r, "intro-en")},
		Where:  core.NoticeLang{UK: noticeText(r, "where-uk"), EN: noticeText(r, "where-en")},
		Abroad: core.NoticeLang{UK: noticeText(r, "abroad-uk"), EN: noticeText(r, "abroad-en")},
	}
	valid := true
	for _, s := range []string{texts.Intro.UK, texts.Intro.EN, texts.Where.UK, texts.Where.EN, texts.Abroad.UK, texts.Abroad.EN} {
		valid = valid && noticeTextOK(s)
	}
	var err error
	if valid {
		_, err = h.core.AdminNoticeDraft(r.Context(), p.who, texts)
		if err == nil {
			web.Redirect(w, withNotice(pathNotice, "notice-saved"))
			return
		}
	}
	if valid && !errors.Is(err, core.ErrInvalid) {
		h.refused(w, r, err)
		return
	}
	st, err := h.core.AdminNotice(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	h.noticePage(w, p, st, &texts, http.StatusUnprocessableEntity, func(np *noticePage) {
		np.DraftError = np.N("privacy.notice.text_error", core.NoticeTextMaxLen)
	})
}

func (h *Handler) noticePublish(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	version, err := strconv.Atoi(r.PostForm.Get("version"))
	if err != nil || version <= 0 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	code, codeOK := codeField(r)
	msg := ""
	status := http.StatusForbidden
	switch {
	case !codeOK || code == "":
		msg = p.T("dir.code.refused")
	default:
		_, err = h.core.AdminNoticePublish(r.Context(), p.who, version, code)
		switch {
		case err == nil:
			web.Redirect(w, withNotice(pathNotice, "notice-published"))
			return
		case errors.Is(err, core.ErrCode):
			msg = p.T("dir.code.refused")
		case errors.Is(err, core.ErrNoticeChanged):
			msg, status = p.T("privacy.notice.changed"), http.StatusConflict
		case errors.Is(err, core.ErrUnchanged):
			msg, status = p.T("privacy.notice.unchanged"), http.StatusConflict
		case errors.Is(err, core.ErrNoticeIncomplete):
			status = http.StatusConflict
		default:
			h.refused(w, r, err)
			return
		}
	}
	st, err := h.core.AdminNotice(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	// The banner of the page says what is missing.
	h.noticePage(w, p, st, nil, status, func(np *noticePage) { np.PublishError = msg })
}

// noticeAcks answers the export of acknowledgements with a CSV file.
func (h *Handler) noticeAcks(w http.ResponseWriter, r *http.Request) {
	p, ok := h.privacyAction(w, r)
	if !ok {
		return
	}
	kind, user := r.PostForm.Get("ack"), field(r, "user")
	version := 0
	switch kind {
	case acksVersion:
		n, err := strconv.Atoi(r.PostForm.Get("ver"))
		if err != nil || n <= 0 {
			h.Fail(w, r, http.StatusBadRequest)
			return
		}
		version, user = n, ""
	case acksPerson:
	default:
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	code, codeOK := codeField(r)
	again := func(status int, change func(*noticePage)) {
		st, err := h.core.AdminNotice(r.Context(), p.who)
		if err != nil {
			h.refused(w, r, err)
			return
		}
		h.noticePage(w, p, st, nil, status, func(np *noticePage) {
			np.AckKind, np.AckUser = kind, user
			for i := range np.Versions {
				np.Versions[i].Checked = np.Versions[i].Value == strconv.Itoa(version)
			}
			change(np)
		})
	}
	switch {
	case kind == acksPerson && (user == "" || len(user) > maxAckUser):
		again(http.StatusUnprocessableEntity, func(np *noticePage) { np.UserError = np.T("privacy.notice.acks_user_error") })
		return
	case !codeOK || code == "":
		again(http.StatusForbidden, func(np *noticePage) { np.AckError = np.T("dir.code.refused") })
		return
	}
	data, err := h.core.AdminAcknowledgements(r.Context(), p.who, version, user, code)
	switch {
	case err == nil:
	case errors.Is(err, core.ErrCode):
		again(http.StatusForbidden, func(np *noticePage) { np.AckError = np.T("dir.code.refused") })
		return
	case errors.Is(err, core.ErrNotFound):
		// The version is gone from the list meanwhile: the page shows the
		// list in force.
		web.Redirect(w, withNotice(pathNotice, "changed"))
		return
	default:
		h.refused(w, r, err)
		return
	}
	sendFile(w, "text/csv; charset=utf-8", core.NoticeFileName(version, user), data)
}

// previewPage is the data of the preview of the next version.
type previewPage struct {
	*panelPage
	Next int
	Doc  core.NoticeDoc
	// Langs switch the language of the document.
	Langs []navItem
}

// noticePreview shows the next version as people will read it.
func (h *Handler) noticePreview(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "privacy.preview.title")
	if !ok || !h.privacyPanel(w, r, p) {
		return
	}
	st, err := h.core.AdminNotice(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	lang := p.noticeLang(r)
	h.render.Render(w, http.StatusOK, "notice_preview",
		previewPage{panelPage: p, Next: st.Next, Doc: st.Preview[lang], Langs: p.langTabs(pathNoticePreview, lang)})
}
