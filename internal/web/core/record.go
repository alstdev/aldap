package core

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Codes of the refusals of the recording of an application.
const (
	// CodeNoRecordFile: the application has no file for the recording.
	CodeNoRecordFile = "no_record_file"
	// CodeRecordingInvalid: the file does not parse as a recording.
	CodeRecordingInvalid = "recording_invalid"
)

// Recording is the recording of the client searches of an application:
// File says the application has a file for it, On that it records now.
type Recording struct {
	Profile string          `json:"profile"`
	File    bool            `json:"file"`
	On      bool            `json:"on"`
	Files   []RecordingFile `json:"files"`
}

// RecordingFile is one file of a recording: Index 0 is the file being
// written, i the i-th older one.
type RecordingFile struct {
	Index    int       `json:"index"`
	Bytes    int64     `json:"bytes"`
	Modified time.Time `json:"modified"`
}

// ReplayReport is what a replay of a file found: Same of Total searches
// were answered as recorded; More says the file holds further searches;
// Hidden counts the differences beyond those shown.
type ReplayReport struct {
	Profile string       `json:"profile"`
	Index   int          `json:"index"`
	Total   int          `json:"total"`
	Same    int          `json:"same"`
	More    bool         `json:"more"`
	Diffs   []ReplayDiff `json:"diffs"`
	Hidden  int          `json:"hidden"`
}

// ReplayDiff is one search answered otherwise than recorded: ResultCode
// and Entries are [recorded, now] when they differ; Missing and Extra
// show the first DNs, MissingCount and ExtraCount count them all.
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

// AdminRecording returns the recording of an application; it needs the
// permission of the server (ErrPermit).
func (c *Client) AdminRecording(ctx context.Context, who Caller, app string) (Recording, error) {
	var out Recording
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"apps/"+seg(app)+"/record", nil, &out)
}

// AdminRecord starts (on) or stops the recording of an application; a
// refusal with CodeNoRecordFile: the application has no file for it.
func (c *Client) AdminRecord(ctx context.Context, who Caller, app string, on bool) error {
	in := struct {
		State string `json:"state"`
	}{"off"}
	if on {
		in.State = "on"
	}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"apps/"+seg(app)+"/record", in, nil)
}

// AdminReplay replays a file of the recording of an application against
// it; a refusal with CodeRecordingInvalid: the file does not parse.
func (c *Client) AdminReplay(ctx context.Context, who Caller, app string, index int) (ReplayReport, error) {
	in := struct {
		Index int `json:"index"`
	}{index}
	var out ReplayReport
	return out, c.sendJSON(ctx, c.long, who, http.MethodPost, adminPrefix+"apps/"+seg(app)+"/replay", in, &out)
}

// AdminRecordingFile opens a file of the recording of an application: it
// needs the permission of the server and a fresh 2FA code (ErrStepUp).
// The caller copies the file and closes it; the copy has ImportTimeout.
func (c *Client) AdminRecordingFile(ctx context.Context, who Caller, app string, index int) (io.ReadCloser, error) {
	resp, err := c.open(ctx, c.long, who, http.MethodGet, adminPrefix+"apps/"+seg(app)+"/record/"+strconv.Itoa(index), "", nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// RecordingFileName names a downloaded file of the recording of an
// application; a character of the name outside letters, digits, '-' and
// '_' is written as '_'.
func RecordingFileName(app string, index int) string {
	safe := []byte(app)
	for i, b := range safe {
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '-' && b != '_' {
			safe[i] = '_'
		}
	}
	name := "aldap-record-" + string(safe)
	if index > 0 {
		name += "-" + strconv.Itoa(index)
	}
	return name + ".jsonl"
}
