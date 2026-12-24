package webapi

// This file: the recording of the client searches of an application in
// the console (SPEC §33.3, §33.8): its state and files, start and stop,
// the download of a file and the replay of a file the core wrote. All of
// it is of level 3; the download asks for a fresh code as well and is
// written into the log of actions with personal data of every person the
// file names. The console never sends a file: it chooses one of the list.

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/record"
)

// Actions of admin_action on the recording (SPEC §33.8).
const (
	ActionRecordStart    = "record_start"
	ActionRecordStop     = "record_stop"
	ActionRecordDownload = "record_download"
	ActionRecordReplay   = "record_replay"
)

// Limits of a replay in the console: the searches of one call and the
// differences and DNs its answer shows.
const (
	ReplayMax      = 500
	replayDiffsMax = 50
	replayDNMax    = 5
)

// WhatRecording names a recording of an application in the log of
// actions with personal data.
const WhatRecording = "recording"

// Recording is the recording of the client searches of an application:
// never the path of a file.
type Recording struct {
	Profile string `json:"profile"`
	// File: the profile has record.file; On: it records now.
	File bool `json:"file"`
	On   bool `json:"on"`
	// Files are the files on the server, the one being written first.
	Files []RecordingFile `json:"files"`
}

// RecordingFile is one file of a recording: Index 0 is the file being
// written, i the rotated file i.
type RecordingFile struct {
	Index    int       `json:"index"`
	Bytes    int64     `json:"bytes"`
	Modified time.Time `json:"modified"`
}

// RecordRequest starts (on) or stops (off) the recording.
type RecordRequest struct {
	State string `json:"state"`
}

// ReplayRequest names the file to replay.
type ReplayRequest struct {
	Index int `json:"index"`
}

// ReplayReport is what a replay found: Total searches replayed, Same of
// them answered as recorded; More says the file holds further searches.
type ReplayReport struct {
	Profile string       `json:"profile"`
	Index   int          `json:"index"`
	Total   int          `json:"total"`
	Same    int          `json:"same"`
	More    bool         `json:"more"`
	Diffs   []ReplayDiff `json:"diffs"`
	// Hidden counts the differences beyond those shown.
	Hidden int `json:"hidden"`
}

// ReplayDiff is one search answered otherwise than recorded; Missing and
// Extra show at most five DNs, MissingCount and ExtraCount count them all.
type ReplayDiff struct {
	Line         int      `json:"line"`
	Filter       string   `json:"filter"`
	Base         string   `json:"base,omitempty"`
	Refused      string   `json:"refused,omitempty"`
	ResultCode   []int    `json:"result_code,omitempty"`
	Entries      []int    `json:"entries,omitempty"`
	Missing      []string `json:"missing,omitempty"`
	Extra        []string `json:"extra,omitempty"`
	MissingCount int      `json:"missing_count"`
	ExtraCount   int      `json:"extra_count"`
}

func (s *Server) handleRecording(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.Recording(r.Context(), c.params["profile"])
	if err != nil {
		s.panelError(w, err)
		return
	}
	if out.Files == nil {
		out.Files = []RecordingFile{}
	}
	writeJSON(w, out)
}

func (s *Server) handleRecord(w http.ResponseWriter, r *http.Request, c *call) {
	var req RecordRequest
	if !decode(w, r, &req) {
		return
	}
	action := ActionRecordStart
	switch req.State {
	case "on":
	case "off":
		action = ActionRecordStop
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "state is on or off")
		return
	}
	profile := c.params["profile"]
	s.change(w, c, action, profile, func(p Panel) error { return p.Record(r.Context(), profile, req.State == "on") })
}

// recordingIndex reads the number of a file from the path.
func recordingIndex(w http.ResponseWriter, c *call) (int, bool) {
	i, err := strconv.Atoi(c.params["index"])
	if err != nil || i < 0 || i > 1000 {
		writeError(w, http.StatusNotFound, "not_found", "no such file of the recording")
		return 0, false
	}
	return i, true
}

// handleRecordingFile sends a file of the recording. The people it names
// are written into the log first, from the same open file.
func (s *Server) handleRecordingFile(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	idx, ok := recordingIndex(w, c)
	if !ok {
		return
	}
	profile := c.params["profile"]
	f, err := p.RecordingOpen(r.Context(), profile, idx)
	if err != nil {
		s.panelError(w, err)
		return
	}
	defer f.Close() //nolint:errcheck // read only
	dns, err := record.DNList(f)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		s.log.Warn("recording not read", "profile", profile, "err", err)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the file of the recording could not be read")
		return
	}
	if err := p.RecordingPeople(r.Context(), profile, dns, privacy.ActExport); err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionRecordDownload, profile+" "+strconv.Itoa(idx))
	name := "aldap-record-" + safeFileName(profile)
	if idx > 0 {
		name += "-" + strconv.Itoa(idx)
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.jsonl"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, f); err != nil {
		s.log.Warn("recording not sent", "profile", profile, "err", err)
	}
}

// handleReplay replays at most ReplayMax searches of a file the core
// wrote against the profile and compares the answers.
func (s *Server) handleReplay(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req ReplayRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Index < 0 || req.Index > 1000 {
		writeError(w, http.StatusBadRequest, "bad_request", "index is the number of a file of the recording")
		return
	}
	profile := c.params["profile"]
	f, err := p.RecordingOpen(r.Context(), profile, req.Index)
	if err != nil {
		s.panelError(w, err)
		return
	}
	recs, lines, more, err := record.ReadLimit(f, ReplayMax)
	_ = f.Close() //nolint:errcheck // read only
	if err != nil {
		writeError(w, http.StatusConflict, "recording_invalid", "the file of the recording does not parse: "+err.Error())
		return
	}
	rep := ReplayReport{Profile: profile, Index: req.Index, Total: len(recs), More: more, Diffs: []ReplayDiff{}}
	var shown []string
	for i := range recs {
		d, differs, err := s.replayOne(r, p, c, profile, &recs[i])
		if err != nil {
			s.panelError(w, err)
			return
		}
		switch {
		case !differs:
			rep.Same++
		case len(rep.Diffs) < replayDiffsMax:
			d.Line = lines[i]
			rep.Diffs = append(rep.Diffs, d)
			shown = append(append(shown, d.Missing...), d.Extra...)
		default:
			rep.Hidden++
		}
	}
	if err := p.RecordingPeople(r.Context(), profile, shown, privacy.ActView); err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionRecordReplay, profile+" "+strconv.Itoa(req.Index))
	writeJSON(w, rep)
}

// replayOne runs one recorded search as the test of the application; a
// refusal of the search itself is a difference, an unknown profile ends
// the replay.
func (s *Server) replayOne(r *http.Request, p Panel, c *call, profile string, rec *record.Search) (ReplayDiff, bool, error) {
	d := ReplayDiff{Filter: rec.Filter, Base: rec.Base}
	tr, ok := api.ParseTest(&api.TestRequest{Base: rec.Base, Scope: rec.Scope, Filter: rec.Filter, Attrs: rec.Attrs, SizeLimit: rec.SizeLimit})
	if !ok {
		d.Refused = "bad_request"
		return d, true, nil
	}
	tr.By, tr.Quiet = c.sess.account, true
	res, err := p.TestProfile(r.Context(), profile, tr)
	switch {
	case errors.Is(err, api.ErrNotFound):
		return d, false, err
	case err != nil:
		s.log.Debug("replay: search not answered", "profile", profile, "err", err)
		d.Refused = "unavailable"
		// A search the core could not answer is a difference of the
		// replay, not its end.
		return d, true, nil
	}
	got := make([]string, 0, len(res.Entries))
	for _, e := range res.Entries {
		got = append(got, e.DN)
	}
	diff, differs := record.Compare(*rec, res.Result.Code, got)
	d.ResultCode, d.Entries = diff.ResultCode, diff.Entries
	d.MissingCount, d.ExtraCount = len(diff.Missing), len(diff.Extra)
	d.Missing, d.Extra = firstOf(diff.Missing, replayDNMax), firstOf(diff.Extra, replayDNMax)
	return d, differs, nil
}

// firstOf returns at most n first values.
func firstOf(v []string, n int) []string {
	if len(v) > n {
		return v[:n]
	}
	return v
}
