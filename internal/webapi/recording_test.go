package webapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/privacy"
)

// recordingRoutes are the calls of the recording, with whether each asks
// for a fresh code.
var recordingRoutes = map[string]bool{
	"GET " + adminPrefix + "apps/{profile}/record":         false,
	"POST " + adminPrefix + "apps/{profile}/record":        false,
	"GET " + adminPrefix + "apps/{profile}/record/{index}": true,
	"POST " + adminPrefix + "apps/{profile}/replay":        false,
}

// TestRouteTable_Recording: the recording is of level 3; its download
// asks for a fresh code as well (SPEC §33.8).
func TestRouteTable_Recording(t *testing.T) {
	n := 0
	for _, rt := range Routes() {
		sensitive, ok := recordingRoutes[rt.Method+" "+rt.Path]
		if !ok {
			continue
		}
		n++
		if rt.MinRole != admin || !rt.Session || !rt.Permit || rt.Sensitive != sensitive || rt.App != AppAdmin || rt.Level() != Level3 {
			t.Errorf("%+v", rt)
		}
	}
	if n != len(recordingRoutes) {
		t.Errorf("%d routes of the recording", n)
	}
}

// sampleRecording is a file of three searches: one the fake answers as
// recorded, one whose entry is missing now and one with another result
// code.
const sampleRecording = "# a recording\n" +
	`{"profile":"chat","base":"","scope":"sub","filter":"(uid=nobody)","attrs":[],"result_code":0,"entries":0,"dns":[]}` + "\n" +
	`{"profile":"chat","base":"","scope":"sub","filter":"(uid=dan)","attrs":["mail"],"result_code":0,"entries":1,"dns":["uid=dan,ou=people,dc=example,dc=org"]}` + "\n" +
	`{"profile":"chat","base":"","scope":"sub","filter":"(uid=eve)","attrs":[],"result_code":32,"entries":0,"dns":[]}` + "\n"

// TestRecording_Permit is TESTING.md 284: without the permission of the
// server no call of the recording reaches the core; the role operator is
// refused.
func TestRecording_Permit(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	p.recFiles = map[int]string{0: sampleRecording}
	op := e.sessionAs("op", config.RoleOperator)
	calls := []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "apps/chat/record", nil},
		{http.MethodPost, "apps/chat/record", RecordRequest{State: "on"}},
		{http.MethodGet, "apps/chat/record/0", nil},
		{http.MethodPost, "apps/chat/replay", ReplayRequest{}},
	}
	for _, c := range calls {
		if r := e.as(op, c.method, c.path, c.body); r.status != http.StatusForbidden || r.code() != "forbidden" {
			t.Errorf("operator %s %s: %d %s", c.method, c.path, r.status, r.body)
		}
		if r := e.as(ls[0], c.method, c.path, c.body); r.status != http.StatusForbidden || r.code() != "permit_required" {
			t.Errorf("without the permission %s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	if len(p.noted()) != 0 || len(p.people) != 0 {
		t.Fatalf("the core was asked: %v %v", p.noted(), p.people)
	}
}

// TestRecording_StateAndSwitch: the page reads the state and the files
// of the recording, starts and stops it; every switch is an admin action.
func TestRecording_StateAndSwitch(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	// Without record.file there are no files and nothing to start.
	r := e.as(ls[0], http.MethodGet, "apps/chat/record", nil)
	var rec Recording
	if r.status != http.StatusOK || json.Unmarshal(r.body, &rec) != nil || rec.File || rec.Files == nil || len(rec.Files) != 0 {
		t.Fatalf("without a file: %d %s", r.status, r.body)
	}
	if r := e.as(ls[0], http.MethodPost, "apps/chat/record", RecordRequest{State: "on"}); r.status != http.StatusConflict || r.code() != "no_record_file" {
		t.Fatalf("start without a file: %d %s", r.status, r.body)
	}
	p.mu.Lock()
	p.recFiles = map[int]string{0: sampleRecording, 1: "", 2: sampleRecording}
	p.mu.Unlock()
	if r := e.as(ls[0], http.MethodPost, "apps/chat/record", RecordRequest{State: "maybe"}); r.status != http.StatusBadRequest {
		t.Fatalf("a wrong state: %d %s", r.status, r.body)
	}
	for _, state := range []string{"on", "off", "on"} {
		if r := e.as(ls[0], http.MethodPost, "apps/chat/record", RecordRequest{State: state}); r.status != http.StatusNoContent {
			t.Fatalf("%s: %d %s", state, r.status, r.body)
		}
	}
	r = e.as(ls[0], http.MethodGet, "apps/chat/record", nil)
	if r.status != http.StatusOK || json.Unmarshal(r.body, &rec) != nil || !rec.File || !rec.On || len(rec.Files) != 3 || rec.Files[2].Index != 2 || strings.Contains(string(r.body), "/") {
		t.Fatalf("the recording: %d %s", r.status, r.body)
	}
	if len(e.actionsOf(ActionRecordStart)) != 2 || len(e.actionsOf(ActionRecordStop)) != 1 || e.actionsOf(ActionRecordStart)[0].Data["target"] != "chat" {
		t.Fatalf("admin_action: %+v %+v", e.actionsOf(ActionRecordStart), e.actionsOf(ActionRecordStop))
	}
}

// TestRecording_Download is TESTING.md 284: the file comes with the
// permission of the server and a fresh code; every person it names gets
// an export in the log of actions with personal data; the download is an
// admin action.
func TestRecording_Download(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	p.recFiles = map[int]string{0: sampleRecording, 1: "not json\n"}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	e.pass(ls[0], e.web.Admin.StepUpAfter.D()+1)
	if r := e.as(ls[0], http.MethodGet, "apps/chat/record/0", nil); r.status != http.StatusForbidden || r.code() != "step_up_required" || len(p.people) != 0 {
		t.Fatalf("without a fresh code: %d %s", r.status, r.body)
	}
	if r := e.as(ls[0], http.MethodPost, "step-up", StepUpRequest{Code: e.codeOf(aliceSecret)}); r.status != http.StatusOK {
		t.Fatalf("step-up: %d %s", r.status, r.body)
	}
	r := e.as(ls[0], http.MethodGet, "apps/chat/record/0", nil)
	if r.status != http.StatusOK || string(r.body) != sampleRecording || !strings.Contains(r.header.Get("Content-Disposition"), `filename="aldap-record-chat.jsonl"`) {
		t.Fatalf("download: %d %q %v", r.status, r.body, r.header)
	}
	if len(p.people) != 1 || p.people[0] != privacy.ActExport+" chat uid=dan,ou=people,dc=example,dc=org" {
		t.Fatalf("the log of personal data: %q", p.people)
	}
	if got := e.actionsOf(ActionRecordDownload); len(got) != 1 || got[0].Data["target"] != "chat 0" {
		t.Fatalf("admin_action record_download: %+v", got)
	}
	// A file without DNs is sent as it is; no file, no answer.
	if r := e.as(ls[0], http.MethodGet, "apps/chat/record/1", nil); r.status != http.StatusOK || string(r.body) != "not json\n" ||
		!strings.Contains(r.header.Get("Content-Disposition"), `filename="aldap-record-chat-1.jsonl"`) {
		t.Fatalf("a rotated file: %d %q", r.status, r.body)
	}
	for _, idx := range []string{"7", "-1", "x", "1001"} {
		if r := e.as(ls[0], http.MethodGet, "apps/chat/record/"+idx, nil); r.status != http.StatusNotFound {
			t.Errorf("file %s: %d %s", idx, r.status, r.body)
		}
	}
}

// TestRecording_Replay is TESTING.md 284: a file the core wrote is
// replayed against the application; the answer counts the searches
// answered as recorded and shows the others; the DNs shown are a view in
// the log; at most ReplayMax searches run in one call.
func TestRecording_Replay(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	var many strings.Builder
	for i := range ReplayMax + 3 {
		fmt.Fprintf(&many, `{"filter":"(uid=u%d)","base":"","scope":"sub","attrs":[],"result_code":0,"entries":0,"dns":[]}`+"\n", i)
	}
	p.recFiles = map[int]string{0: sampleRecording, 1: many.String(), 2: `{"base":""}` + "\n"}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	r := e.as(ls[0], http.MethodPost, "apps/chat/replay", ReplayRequest{Index: 0})
	var rep ReplayReport
	if r.status != http.StatusOK || json.Unmarshal(r.body, &rep) != nil {
		t.Fatalf("replay: %d %s", r.status, r.body)
	}
	if rep.Total != 3 || rep.Same != 1 || rep.More || len(rep.Diffs) != 2 || rep.Diffs[0].Line != 3 || rep.Diffs[0].MissingCount != 1 ||
		len(rep.Diffs[0].Missing) != 1 || len(rep.Diffs[1].ResultCode) != 2 || rep.Diffs[1].ResultCode[0] != 32 {
		t.Fatalf("report: %+v", rep)
	}
	if q := p.lastTest; !q.Quiet || q.By != "admin0" {
		t.Errorf("the replay is not a quiet search of the administrator: %+v", q)
	}
	if len(p.people) != 1 || p.people[0] != privacy.ActView+" chat uid=dan,ou=people,dc=example,dc=org" {
		t.Fatalf("the log of personal data: %q", p.people)
	}
	if got := e.actionsOf(ActionRecordReplay); len(got) != 1 || got[0].Data["target"] != "chat 0" {
		t.Fatalf("admin_action record_replay: %+v", got)
	}
	p.reset()
	r = e.as(ls[0], http.MethodPost, "apps/chat/replay", ReplayRequest{Index: 1})
	if r.status != http.StatusOK || json.Unmarshal(r.body, &rep) != nil || rep.Total != ReplayMax || !rep.More || rep.Same != ReplayMax {
		t.Fatalf("a long file: %d %+v", r.status, rep)
	}
	if n := len(p.noted()); n != ReplayMax+1 {
		t.Errorf("%d calls of the core for %d searches", n, ReplayMax)
	}
	if r := e.as(ls[0], http.MethodPost, "apps/chat/replay", ReplayRequest{Index: 2}); r.status != http.StatusConflict || r.code() != "recording_invalid" {
		t.Errorf("a file that does not parse: %d %s", r.status, r.body)
	}
	if r := e.as(ls[0], http.MethodPost, "apps/chat/replay", ReplayRequest{Index: 9}); r.status != http.StatusNotFound {
		t.Errorf("no such file: %d %s", r.status, r.body)
	}
	if r := e.as(ls[0], http.MethodPost, "apps/chat/replay", ReplayRequest{Index: -1}); r.status != http.StatusBadRequest {
		t.Errorf("a negative index: %d %s", r.status, r.body)
	}
	p.mu.Lock()
	p.err = fmt.Errorf("profile: %w", api.ErrNotFound)
	p.mu.Unlock()
	if r := e.as(ls[0], http.MethodPost, "apps/nope/replay", ReplayRequest{}); r.status != http.StatusNotFound {
		t.Errorf("an unknown application: %d %s", r.status, r.body)
	}
}
