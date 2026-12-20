package admin

// This file: the recording of the client searches of an application in
// the console (SPEC §33.3, level 3): its state, its files, a download
// that also asks for a fresh 2FA code, and a replay of a file against
// the application. The core checks the role, the permission of the
// server and the fresh code of every call, and writes the people a file
// names into the log of actions with personal data.

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the recording of an application.
const (
	pathRecord       = "/apps/record"
	pathRecordState  = "/apps/record/state"
	pathRecordFile   = "/apps/record/file"
	pathRecordReplay = "/apps/record/replay"
	// maxRecordIndex bounds the number of a file in a form.
	maxRecordIndex = 1000
)

// recordRoutes adds the page and the forms of the recording.
func (h *Handler) recordRoutes() {
	h.mux.HandleFunc("GET "+pathRecord, h.record)
	h.mux.HandleFunc("POST "+pathRecordState, h.recordState)
	h.mux.HandleFunc("POST "+pathRecordFile, h.recordFile)
	h.mux.HandleFunc("POST "+pathRecordReplay, h.recordReplay)
}

// recordHref writes the address of the recording of an application.
func recordHref(app string) string {
	return pathRecord + "?" + url.Values{"app": {app}}.Encode()
}

// recordFileView is one file of the recording.
type recordFileView struct {
	Index                      int
	Name, Size, Changed, ISO   string
	DownloadLabel, ReplayLabel string
}

// replayDiffView is one search answered otherwise than recorded.
type replayDiffView struct {
	Line, Filter, Base string
	// Notes say what differs; Missing and Extra list DNs, with the count
	// of the ones not shown.
	Notes                  []string
	Missing, Extra         []string
	MissingMore, ExtraMore string
}

// replayView is what a replay found.
type replayView struct {
	File, Summary, More, Hidden string
	Diffs                       []replayDiffView
}

// recordPage is the data of the recording of an application.
type recordPage struct {
	*panelPage
	Name   string
	Crumbs []crumb
	// Locked: the session has no permission of the server; the page
	// shows nothing of the recording.
	Locked bool
	// File: the application has a file for the recording; On: it
	// records now.
	File, On bool
	NoFile   []textPart
	Files    []recordFileView
	Report   *replayView
}

func (h *Handler) record(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "record.title")
	if !ok {
		return
	}
	if !base.Admin() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	name := r.URL.Query().Get("app")
	if !profileOK(name) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.recordPage(w, r, base, name, nil)
}

// recordPage writes the page of the recording, with the report of a
// replay when there is one.
func (h *Handler) recordPage(w http.ResponseWriter, r *http.Request, base *panelPage, name string, rep *core.ReplayReport) {
	p := recordPage{panelPage: base, Name: name,
		Crumbs: []crumb{{Href: pathApps, Text: base.T("apps.title")}, {Href: appHref(name), Text: name}, {Text: base.T("record.title")}}}
	if !base.Permit.Active() {
		p.Locked = true
		h.render.Render(w, http.StatusOK, "record", p)
		return
	}
	rec, err := h.core.AdminRecording(r.Context(), base.who, name)
	switch {
	case errors.Is(err, core.ErrPermit):
		// The permission ended between the two calls.
		p.Locked = true
		h.render.Render(w, http.StatusOK, "record", p)
		return
	case errors.Is(err, core.ErrNotFound):
		h.Fail(w, r, http.StatusNotFound)
		return
	case err != nil:
		h.refused(w, r, err)
		return
	}
	p.File, p.On = rec.File, rec.On
	p.NoFile = p.codeText("record.no_file", map[string]string{"key": "record.file"})
	cat := p.Catalog()
	for _, f := range rec.Files {
		label := recordFileName(p.panelPage, f.Index)
		p.Files = append(p.Files, recordFileView{Index: f.Index, Name: label, Size: sizeText(cat, f.Bytes),
			Changed: cat.DayTime(f.Modified, p.Now), ISO: f.Modified.UTC().Format(time.RFC3339),
			DownloadLabel: p.T("record.action.download_label", "file", label), ReplayLabel: p.T("record.action.replay_label", "file", label)})
	}
	if rep != nil {
		p.Report = replayOf(p.panelPage, rep)
	}
	h.render.Render(w, http.StatusOK, "record", p)
}

// recordFileName names file i of a recording: 0 the one being written.
func recordFileName(p *panelPage, i int) string {
	if i == 0 {
		return p.T("record.file.current")
	}
	return p.T("record.file.older", "n", i)
}

// replayRefusals say why a recorded search was not run.
var replayRefusals = map[string]string{"bad_request": "record.diff.bad", "unavailable": "record.diff.unavailable"}

// replayOf renders what a replay found.
func replayOf(p *panelPage, rep *core.ReplayReport) *replayView {
	v := &replayView{File: recordFileName(p, rep.Index), Summary: p.T("record.replay.summary", "same", rep.Same, "n", rep.Total)}
	if rep.More {
		v.More = p.T("record.replay.more", "n", rep.Total)
	}
	if rep.Hidden > 0 {
		v.Hidden = p.N("record.replay.hidden", rep.Hidden)
	}
	for _, d := range rep.Diffs {
		dv := replayDiffView{Line: p.T("record.diff.line", "line", d.Line), Filter: d.Filter, Base: d.Base, Missing: d.Missing, Extra: d.Extra}
		if key, ok := replayRefusals[d.Refused]; ok {
			dv.Notes = append(dv.Notes, p.T(key))
		}
		if len(d.ResultCode) == 2 {
			dv.Notes = append(dv.Notes, p.T("record.diff.code", "was", d.ResultCode[0], "now", d.ResultCode[1]))
		}
		if len(d.Entries) == 2 {
			dv.Notes = append(dv.Notes, p.T("record.diff.entries", "was", d.Entries[0], "now", d.Entries[1]))
		}
		if n := d.MissingCount - len(d.Missing); n > 0 {
			dv.MissingMore = p.N("record.diff.more", n)
		}
		if n := d.ExtraCount - len(d.Extra); n > 0 {
			dv.ExtraMore = p.N("record.diff.more", n)
		}
		v.Diffs = append(v.Diffs, dv)
	}
	return v
}

// recordForm reads the application and the number of the file of a form
// of the recording; false when the refusal is written.
func (h *Handler) recordForm(w http.ResponseWriter, r *http.Request, withIndex bool) (string, int, bool) {
	name := r.PostForm.Get("app")
	if !profileOK(name) {
		h.Fail(w, r, http.StatusBadRequest)
		return "", 0, false
	}
	if !withIndex {
		return name, 0, true
	}
	i, err := strconv.Atoi(r.PostForm.Get("index"))
	if err != nil || i < 0 || i > maxRecordIndex {
		h.Fail(w, r, http.StatusBadRequest)
		return "", 0, false
	}
	return name, i, true
}

// recordState starts or stops the recording of an application.
func (h *Handler) recordState(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "record.title")
	if !ok {
		return
	}
	name, _, ok := h.recordForm(w, r, false)
	if !ok {
		return
	}
	state := r.PostForm.Get("state")
	if state != "on" && state != "off" {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := recordHref(name)
	notice := "record-" + state
	if h.run(w, r, p, back, func() error {
		err := h.core.AdminRecord(r.Context(), p.who, name, state == "on")
		switch {
		case refusalCode(err) == core.CodeNoRecordFile:
			notice = "record-no-file"
		case errors.Is(err, core.ErrPermit):
			notice = "permit-needed"
		default:
			return err
		}
		return nil
	}) == done {
		web.Redirect(w, withNotice(back, notice))
	}
}

// recordFile hands over a file of the recording as it is, under a policy
// that lets nothing in it run.
func (h *Handler) recordFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "record.title")
	if !ok {
		return
	}
	name, index, ok := h.recordForm(w, r, true)
	if !ok {
		return
	}
	back := recordHref(name)
	var body io.ReadCloser
	if h.run(w, r, p, back, func() error {
		var err error
		body, err = h.core.AdminRecordingFile(r.Context(), p.who, name, index)
		if errors.Is(err, core.ErrPermit) {
			return nil
		}
		return err
	}) != done {
		return
	}
	if body == nil {
		web.Redirect(w, withNotice(back, "permit-needed"))
		return
	}
	defer body.Close() //nolint:errcheck // read only
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="`+core.RecordingFileName(name, index)+`"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, body) //nolint:errcheck // an attachment under a sandbox policy with nosniff, not a page; the client or the core went away
}

// recordReplay replays a file of the recording against the application
// and shows what differs on the page of the recording.
func (h *Handler) recordReplay(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "record.title")
	if !ok {
		return
	}
	name, index, ok := h.recordForm(w, r, true)
	if !ok {
		return
	}
	back := recordHref(name)
	notice := ""
	var rep core.ReplayReport
	if h.run(w, r, p, back, func() error {
		var err error
		rep, err = h.core.AdminReplay(r.Context(), p.who, name, index)
		switch {
		case refusalCode(err) == core.CodeRecordingInvalid:
			notice = "record-invalid"
		case errors.Is(err, core.ErrPermit):
			notice = "permit-needed"
		default:
			return err
		}
		return nil
	}) != done {
		return
	}
	if notice != "" {
		web.Redirect(w, withNotice(back, notice))
		return
	}
	h.recordPage(w, r, p, name, &rep)
}
