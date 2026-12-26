package admin

// This file: the page of the check of the logs (SPEC §42.4, §43.6): their
// seals and what the last check found. It works with any storage, the
// personal data section being off included.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Paths of the page of the check of the logs.
const (
	pathLogCheck  = "/privacy/log"
	pathLogVerify = "/privacy/log/verify"
)

// logMismatchRow is one record that does not match.
type logMismatchRow struct {
	Log    string
	Reason string
	// Record says which record it is, Seal the time of the seal.
	Record string
	Seal   string
}

// logCheckedRow is one log the last check read.
type logCheckedRow struct {
	Name                      string
	Records, Unfinished, Lost string
	// Noted says how many records were changed later, and when the last.
	Noted string
}

// logCheckPage is the data of the page.
type logCheckPage struct {
	*panelPage
	Sections []navItem
	// WarnTitle and WarnText say why no seal is written.
	WarnTitle string
	WarnText  []textPart
	// Last is the time of the last seal; Checked, State and Logs tell of
	// the last check, Unfinished, Lost and Noted whether one of the logs has
	// such records.
	Last                    string
	Checked                 string
	State                   ui.Chip
	Logs                    []logCheckedRow
	Unfinished, Lost, Noted bool
	// Failed says that the last check found a mismatch, or that the one
	// asked for was not made.
	Failed string
	// Unread names the logs the last check could not read.
	Unread []string
	// Compared says that the last check did not read the seals.
	Compared string
	Rows     []logMismatchRow
}

// logNames and logReasons are the texts of a mismatch.
var (
	logNames = map[string]string{
		"actions": "logcheck.log.actions", "directory": "logcheck.log.directory", "signin_history": "logcheck.log.signin_history", "values": "logcheck.log.values",
		"card_values": "logcheck.log.card_values", "events": "logcheck.log.events", "seals": "logcheck.log.seals",
	}
	logReasons = map[string]string{
		"changed": "logcheck.reason.changed", "missing": "logcheck.reason.missing", "extra": "logcheck.reason.extra",
		"seal": "logcheck.reason.seal", "short": "logcheck.reason.short", "early": "logcheck.reason.early",
		"damaged": "logcheck.reason.damaged", "ahead": "logcheck.reason.ahead", "gone": "logcheck.reason.gone",
		"unreadable": "logcheck.reason.unreadable",
	}
	// unreadableReasons are the texts for a log that is a file, or a record
	// of its own.
	unreadableReasons = map[string]string{"events": "logcheck.reason.unreadable_file", "seals": "logcheck.reason.unreadable_seal"}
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
		p.Title = p.T("logcheck.title") + " · " + p.T("brand.name")
	}
	switch v.State {
	case core.SealNotSet:
		p.WarnTitle, p.WarnText = p.T("logcheck.not_set.title"), p.codeText("logcheck.not_set.text", map[string]string{"key": "privacy.seal_dir"})
	case core.SealUnavailable:
		p.WarnTitle, p.WarnText = p.T("logcheck.unavailable.title"), p.codeText("logcheck.unavailable.text", map[string]string{"key": "privacy.seal_dir"})
	}
	if v.Last != "" {
		p.Last = p.sealTime(v.Last)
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
	for _, l := range c.Logs {
		row := logCheckedRow{Name: p.logName(l.Log), Records: strconv.Itoa(l.Records), Unfinished: strconv.Itoa(l.Unfinished), Lost: strconv.FormatUint(l.Lost, 10), Noted: strconv.Itoa(l.Noted)}
		if l.Noted > 0 && l.NotedAt != nil {
			row.Noted = p.T("logcheck.noted_at", "count", strconv.Itoa(l.Noted), "date", p.Catalog().DayTime(l.NotedAt.In(p.Now.Location()), p.Now))
		}
		p.Logs = append(p.Logs, row)
		p.Unfinished, p.Lost, p.Noted = p.Unfinished || l.Unfinished > 0, p.Lost || l.Lost > 0, p.Noted || l.Noted > 0
	}
	p.State = ui.Chip{Kind: "ok", Text: p.T("logcheck.state.ok")}
	switch {
	case c.OK:
	case len(c.Mismatches) == 0 && len(c.Unchecked) > 0:
		p.State = ui.Chip{Kind: "warn", Icon: "warning", Text: p.T("logcheck.state.unchecked")}
	default:
		p.State = ui.Chip{Kind: "bad", Icon: "warning", Text: p.T("logcheck.state.bad")}
		p.Failed = p.T("logcheck.mismatch")
	}
	for _, log := range c.Unchecked {
		p.Unread = append(p.Unread, p.logName(log))
	}
	if c.Seals != "" {
		p.Compared = p.T("logcheck.without_seals")
	}
	for i := range c.Mismatches {
		m := &c.Mismatches[i]
		row := logMismatchRow{Log: p.logName(m.Log), Reason: m.Reason, Record: p.mismatchRecord(m), Seal: "—"}
		if key, ok := unreadableReasons[m.Log]; ok && m.Reason == "unreadable" {
			row.Reason = p.T(key)
		} else if key, ok := logReasons[m.Reason]; ok {
			row.Reason = p.T(key)
		}
		if m.Seal != "" {
			row.Seal = p.sealTime(m.Seal)
		}
		p.Rows = append(p.Rows, row)
	}
}

// logName is the name of a log; one this version does not know is shown as
// it is.
func (p *panelPage) logName(log string) string {
	if key, ok := logNames[log]; ok {
		return p.T(key)
	}
	return log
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

// sealTime is the time of a seal, or the day of a seal of a former
// version, which the core counted by UTC.
func (p *logCheckPage) sealTime(when string) string {
	if t, err := time.Parse(time.RFC3339, when); err == nil {
		return p.Catalog().DayTime(t, p.Now)
	}
	t, err := time.ParseInLocation(dateLayout, when, time.Local)
	if err != nil {
		return when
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
	longAnswer(w, 0)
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
