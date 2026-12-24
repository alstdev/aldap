package admin

// This file: the page of the log of actions with personal data (SPEC
// §42.4): the seals of the log and its check. It works with any storage,
// the personal data section being off included.

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Paths of the page of the log of actions with personal data.
const (
	pathLogCheck  = "/privacy/log"
	pathLogVerify = "/privacy/log/verify"
)

// logMismatchRow is one record that does not match.
type logMismatchRow struct {
	Log    string
	Reason string
	// Record says which record it is, Seal the day of the seal.
	Record string
	Seal   string
}

// logCheckPage is the data of the page.
type logCheckPage struct {
	*panelPage
	Sections []navItem
	// WarnTitle and WarnText say why no seal is written.
	WarnTitle string
	WarnText  []textPart
	// Last is the day of the last seal; Checked, State and Count tell of
	// the last check.
	Last    string
	Checked string
	State   ui.Chip
	Count   string
	// Failed says that the last check found a mismatch, or that the one
	// asked for was not made.
	Failed string
	// Compared says that the last check did not read the seals.
	Compared string
	Rows     []logMismatchRow
}

// logNames and logReasons are the texts of a mismatch.
var (
	logNames = map[string]string{
		"actions": "logcheck.log.actions", "directory": "logcheck.log.directory", "seals": "logcheck.log.seals",
	}
	logReasons = map[string]string{
		"changed": "logcheck.reason.changed", "missing": "logcheck.reason.missing", "extra": "logcheck.reason.extra",
		"seal": "logcheck.reason.seal", "short": "logcheck.reason.short", "early": "logcheck.reason.early",
		"damaged": "logcheck.reason.damaged", "gone": "logcheck.reason.gone",
		"unreadable": "logcheck.reason.unreadable",
	}
)

func (h *Handler) logCheckRoutes() {
	h.mux.HandleFunc("GET "+pathLogCheck, h.logCheckView)
	h.mux.HandleFunc("POST "+pathLogVerify, h.logVerify)
}

func (h *Handler) logCheckView(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "privacy.title")
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	h.logCheckShow(w, r, base, http.StatusOK, "")
}

// logCheckShow writes the page; failed is why a check was not made.
func (h *Handler) logCheckShow(w http.ResponseWriter, r *http.Request, base *panelPage, status int, failed string) {
	v, err := h.core.AdminLogSeals(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := logCheckPage{panelPage: base, Last: "—", Checked: "—", State: ui.Chip{Text: base.T("logcheck.state.none")}}
	if base.sess.Privacy {
		p.Sections = base.sections(pathLogCheck)
	} else {
		// A page of its own: nothing else of the section works.
		p.Title = p.T("log.title") + " · " + p.T("brand.name")
	}
	switch v.State {
	case core.SealNotSet:
		p.WarnTitle, p.WarnText = p.T("logcheck.not_set.title"), p.codeText("logcheck.not_set.text", map[string]string{"key": "privacy.seal_dir"})
	case core.SealUnavailable:
		p.WarnTitle, p.WarnText = p.T("logcheck.unavailable.title"), p.codeText("logcheck.unavailable.text", map[string]string{"key": "privacy.seal_dir"})
	}
	if v.Last != "" {
		p.Last = p.sealDay(v.Last)
	}
	if c := v.Check; c != nil {
		p.fill(c)
	}
	if failed != "" {
		p.Failed = failed
	}
	h.render.Render(w, status, "logcheck", p)
}

// fill shows a check.
func (p *logCheckPage) fill(c *core.LogCheck) {
	p.Checked = p.Catalog().DayTime(c.Checked, p.Now)
	p.Count = p.N("logcheck.count", c.Entries+c.History)
	p.State = ui.Chip{Kind: "ok", Text: p.T("logcheck.state.ok")}
	if !c.OK {
		p.State = ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("logcheck.state.bad")}
		p.Failed = p.T("logcheck.mismatch")
	}
	if c.Seals != "" {
		p.Compared = p.T("logcheck.without_seals")
	}
	for i := range c.Mismatches {
		m := &c.Mismatches[i]
		row := logMismatchRow{Log: m.Log, Reason: m.Reason, Record: p.mismatchRecord(m), Seal: "—"}
		if key, ok := logNames[m.Log]; ok {
			row.Log = p.T(key)
		}
		if key, ok := logReasons[m.Reason]; ok {
			row.Reason = p.T(key)
		}
		if m.Seal != "" {
			row.Seal = p.sealDay(m.Seal)
		}
		p.Rows = append(p.Rows, row)
	}
}

// mismatchRecord says which record does not match and whom it is about.
func (p *logCheckPage) mismatchRecord(m *core.LogMismatch) string {
	var parts []string
	switch {
	case m.Number > 0 && m.To > m.Number:
		parts = append(parts, p.T("logcheck.records", "from", m.Number, "to", m.To))
	case m.Number > 0:
		parts = append(parts, p.T("logcheck.record", "n", m.Number))
	}
	if m.Time != nil {
		parts = append(parts, p.Catalog().DayTime(*m.Time, p.Now))
	}
	if m.Account != "" {
		parts = append(parts, m.Account)
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " · ")
}

// sealDay is the day of a seal, which the core counts by UTC.
func (p *logCheckPage) sealDay(day string) string {
	t, err := time.ParseInLocation(dateLayout, day, time.Local)
	if err != nil {
		return day
	}
	return p.Catalog().DayYear(t)
}

func (h *Handler) logVerify(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "privacy.title")
	if !ok {
		return
	}
	if !p.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	c, err := h.core.AdminVerifyLog(r.Context(), p.who)
	switch {
	case errors.Is(err, core.ErrStoreLocked):
		h.logCheckShow(w, r, p, http.StatusServiceUnavailable, p.T("logcheck.locked"))
	case err != nil:
		h.refused(w, r, err)
	case c.OK:
		web.Redirect(w, withNotice(pathLogCheck, "log-matches"))
	default:
		// The page itself says that the log does not match.
		web.Redirect(w, pathLogCheck)
	}
}
