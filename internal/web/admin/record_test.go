package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// sampleRecording is a file of the recording as the fake hands it over.
const sampleRecording = `{"profile":"wiki","filter":"(uid=dan)","base":"","scope":"sub","attrs":[],"result_code":0,"entries":1,"dns":["uid=dan,ou=people,dc=example,dc=org"]}` + "\n"

// recordEnv is a console of the role admin with the permission of the
// server: wiki records into two files, chat has no file for it.
func recordEnv(t *testing.T) *env {
	t.Helper()
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute)}
		f.rec = map[string]*fakeRecording{
			"wiki": {files: map[int]string{0: sampleRecording, 1: "{}\n"}},
			"chat": {},
		}
	})
	return e
}

// TestRecord_Roles is TESTING.md 284: the recording is for the role
// admin only; the page of an application offers it to that role alone.
func TestRecord_Roles(t *testing.T) {
	for _, role := range []string{core.RoleViewer, core.RoleOperator} {
		e := actionEnv(t, role)
		if r := e.get(recordHref("wiki")); r.Code != http.StatusForbidden {
			t.Errorf("%s: the page %d", role, r.Code)
		}
		r := e.get(appHref("wiki"))
		e.hasNot(r, "apps.record.open")
		if strings.Contains(r.body, `href="/apps/record?`) {
			t.Errorf("%s: the page of the application links the recording", role)
		}
		if n := e.core.called("recording"); n != 0 {
			t.Errorf("%s: the core was asked for the recording %d times", role, n)
		}
	}
	e := actionEnv(t, core.RoleAdmin)
	r := e.get(appHref("wiki"))
	e.has(r, "apps.record.text", "apps.record.open")
	if !strings.Contains(r.body, `href="/apps/record?app=wiki"`) {
		t.Error("the page of the application does not link the recording")
	}
}

// TestRecord_Permit is TESTING.md 284: without the permission of the
// server the page shows nothing of the recording and asks for the
// permission; a form sent from an older page changes nothing.
func TestRecord_Permit(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) {
			f.rec = map[string]*fakeRecording{"wiki": {files: map[int]string{0: sampleRecording}}}
		})
		r := e.get(recordHref("wiki"))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" record", r.body)
		e.has(r, "record.title", "permit.need.title", "permit.need.ask")
		e.hasNot(r, "record.files.title", "record.action.start")
		if e.core.called("recording") != 0 || !strings.Contains(r.body, `name="back" value="/apps/record?app=wiki"`) {
			t.Fatalf("%s: the page asked the core, or the request does not come back to it", lang)
		}
		for _, form := range []struct {
			path string
			v    url.Values
		}{
			{pathRecordState, url.Values{"app": {"wiki"}, "state": {"on"}}},
			{pathRecordFile, url.Values{"app": {"wiki"}, "index": {"0"}}},
			{pathRecordReplay, url.Values{"app": {"wiki"}, "index": {"0"}}},
		} {
			r := e.act(form.path, form.v)
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/apps/record?app=wiki&notice=permit-needed" {
				t.Errorf("%s %s: %d %q", lang, form.path, r.Code, r.Header().Get("Location"))
			}
		}
		e.has(e.get("/apps/record?app=wiki&notice=permit-needed"), "done.permit_needed")
	}
}

// TestRecord_State is TESTING.md 284: the page shows the state and the
// files of the recording and starts or stops it; an application without
// a file for it says how to set one.
func TestRecord_State(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		e := recordEnv(t)
		e.lang = langHeader[lang]
		r := e.get(recordHref("wiki"))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" record", r.body)
		e.has(r, "record.state.off", "record.action.start", "record.files.title", "record.files.people", "record.file.current", "record.action.replay", "record.action.download")
		if !strings.Contains(r.body, e.text("record.file.older", "n", 1)) || strings.Count(r.body, `action="/apps/record/file"`) != 2 {
			t.Fatalf("%s: the files are not listed", lang)
		}
		r = e.act(pathRecordState, url.Values{"app": {"wiki"}, "state": {"on"}})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/apps/record?app=wiki&notice=record-on" || !e.core.calledWith("record wiki true") {
			t.Fatalf("%s: start %d %q", lang, r.Code, r.Header().Get("Location"))
		}
		r = e.get(r.Header().Get("Location"))
		e.has(r, "done.record_on", "record.state.on", "record.action.stop")
		r = e.act(pathRecordState, url.Values{"app": {"wiki"}, "state": {"off"}})
		if r.Header().Get("Location") != "/apps/record?app=wiki&notice=record-off" || !e.core.calledWith("record wiki false") {
			t.Fatalf("%s: stop %d %q", lang, r.Code, r.Header().Get("Location"))
		}

		r = e.get(recordHref("chat"))
		e.has(r, "record.files.none")
		e.hasNot(r, "record.action.start", "record.action.stop")
		if !strings.Contains(r.body, "record.file") {
			t.Errorf("%s: the page does not name the key of the file", lang)
		}
		r = e.act(pathRecordState, url.Values{"app": {"chat"}, "state": {"on"}})
		if r.Header().Get("Location") != "/apps/record?app=chat&notice=record-no-file" {
			t.Fatalf("%s: start without a file %d %q", lang, r.Code, r.Header().Get("Location"))
		}
		e.has(e.get(r.Header().Get("Location")), "done.record_no_file")
	}
	e := recordEnv(t)
	if r := e.get(recordHref("gone")); r.Code != http.StatusNotFound {
		t.Errorf("an unknown application: %d", r.Code)
	}
	if r := e.get(pathRecord); r.Code != http.StatusNotFound {
		t.Errorf("no application: %d", r.Code)
	}
	for _, v := range []url.Values{{"app": {"wiki"}, "state": {"maybe"}}, {"state": {"on"}}, {"app": {"wiki"}, "index": {"-1"}}, {"app": {"wiki"}, "index": {"x"}},
		{"app": {"wiki"}, "index": {"1001"}}, {"app": {strings.Repeat("a", 129)}, "index": {"0"}}} {
		path := pathRecordFile
		if v.Has("state") {
			path = pathRecordState
		}
		if r := e.act(path, v); r.Code != http.StatusBadRequest {
			t.Errorf("%s %v: %d", path, v, r.Code)
		}
	}
	if n := e.core.called("record ") + e.core.called("recording-file"); n != 0 {
		t.Errorf("the core was asked %d times for broken forms", n)
	}
}

// TestRecord_Download is TESTING.md 284: a file comes with a fresh 2FA
// code, as it is, as an attachment that nothing in it can run from; a
// file gone meanwhile is said so.
func TestRecord_Download(t *testing.T) {
	e := recordEnv(t)
	e.core.set(func(f *fakeCore) { f.stale = true })
	form := url.Values{"app": {"wiki"}, "index": {"1"}}
	r := e.act(pathRecordFile, form)
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="otp"`) || e.core.called("stale recording-file") != 1 || e.core.called("recording-file") != 0 {
		t.Fatalf("without a fresh code: %d", r.Code)
	}
	fields := stepUpFields(t, r.body)
	fields.Set("otp", testCode)
	r = e.act(pathRecordFile, fields)
	if r.Code != http.StatusOK || r.body != "{}\n" {
		t.Fatalf("after the code: %d %q", r.Code, r.body)
	}
	for name, want := range map[string]string{
		"Content-Disposition": `attachment; filename="aldap-record-wiki-1.jsonl"`, "Content-Security-Policy": "sandbox; default-src 'none'",
		"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Type": "application/x-ndjson",
	} {
		if got := r.Header().Get(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	r = e.act(pathRecordFile, url.Values{"app": {"wiki"}, "index": {"0"}})
	if r.body != sampleRecording || r.Header().Get("Content-Disposition") != `attachment; filename="aldap-record-wiki.jsonl"` {
		t.Fatalf("the current file: %q %q", r.body, r.Header().Get("Content-Disposition"))
	}
	r = e.act(pathRecordFile, url.Values{"app": {"wiki"}, "index": {"4"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/apps/record?app=wiki&notice=changed" {
		t.Fatalf("a file gone: %d %q", r.Code, r.Header().Get("Location"))
	}
	if got := core.RecordingFileName(`a b/"c`, 2); got != "aldap-record-a_b__c-2.jsonl" {
		t.Errorf("the name of the file: %q", got)
	}
}

// TestRecord_Replay is TESTING.md 284: a replay shows how many searches
// were answered as recorded and what differs in each of the others; a
// file that is not a recording is said so.
func TestRecord_Replay(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		e := recordEnv(t)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) {
			f.replay = core.ReplayReport{Total: 500, Same: 497, More: true, Hidden: 1, Diffs: []core.ReplayDiff{
				{Line: 4, Filter: "(uid=dan)", ResultCode: []int{0, 32}, Entries: []int{1, 0}, Missing: []string{"uid=dan,ou=people,dc=example,dc=org"}, MissingCount: 1},
				{Line: 9, Filter: "(mail=*)", Base: "ou=people,dc=example,dc=org", Extra: []string{"uid=eve,ou=people,dc=example,dc=org"}, ExtraCount: 6},
				{Line: 12, Filter: "(uid=x)", Refused: "unavailable"},
			}}
			f.recBroken = map[int]bool{1: true}
		})
		r := e.act(pathRecordReplay, url.Values{"app": {"wiki"}, "index": {"0"}})
		if r.Code != http.StatusOK || !e.core.calledWith("replay wiki 0") {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" replay", r.body)
		for _, want := range []string{
			e.text("record.replay.title", "file", e.text("record.file.current")), e.text("record.replay.summary", "same", "497", "n", "500"),
			e.text("record.replay.more", "n", "500"), e.text("record.diff.line", "line", "4"), e.text("record.diff.code", "was", "0", "now", "32"),
			e.text("record.diff.entries", "was", "1", "now", "0"), e.text("record.diff.missing"), e.text("record.diff.extra"), e.text("record.diff.base"),
			e.text("record.diff.unavailable"), "(uid=dan)", "uid=eve,ou=people,dc=example,dc=org", "ou=people,dc=example,dc=org",
		} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the report lacks %q", lang, want)
			}
		}
		if !strings.Contains(r.body, e.textN("record.diff.more", 5)) || !strings.Contains(r.body, e.textN("record.replay.hidden", 1)) {
			t.Errorf("%s: the counts of what is not shown are missing", lang)
		}
		e.has(r, "record.files.title")

		r = e.act(pathRecordReplay, url.Values{"app": {"wiki"}, "index": {"1"}})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/apps/record?app=wiki&notice=record-invalid" {
			t.Fatalf("%s: a file that is not a recording %d %q", lang, r.Code, r.Header().Get("Location"))
		}
		e.has(e.get(r.Header().Get("Location")), "done.record_invalid")
	}
}

// textN is the plural text of a key for n in the language of the test.
func (e *env) textN(key string, n int) string {
	e.t.Helper()
	return e.h.Renderer().Bundle().Catalog(ui.PickLang("", e.lang)).N(key, n)
}
