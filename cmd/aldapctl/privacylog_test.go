package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/events"
)

// TestLogVerify covers TESTING.md 453 and 482 for the CLI: the check says
// what it read of each log and names what does not match; a mismatch is exit
// code 1, so a scheduled job notices it. The former name of the command
// answers the same.
func TestLogVerify(t *testing.T) {
	var body atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/privacy/log/verify" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	t.Cleanup(srv.Close)
	for _, tt := range []struct {
		name, body string
		args       []string
		code       int
		want       []string
	}{
		{"match", `{"checked":"2026-12-24T01:00:00Z","ok":true,"entries":41,"history":7,"seal_days":30,"last_seal":"2026-12-24T01:00:00Z","mismatches":[],
			"logs":[{"log":"actions","records":41},{"log":"signin_history","records":900,"unfinished":12,"lost":3,"noted":7,"noted_at":"2026-12-20T10:00:00Z"},{"log":"a_later_one","records":1}]}`, nil, 0,
			[]string{"actions with personal data 41 - -", "sign-in history 900 12 3", "a_later_one 1 - -", "seals: 30, the last of 2026-12-24T01:00:00Z", "the logs match",
				"changed later: sign-in history, records: 7, the last at 2026-12-20T10:00:00Z the server changes records"}},
		{"no seals", `{"checked":"2026-12-24T01:00:00Z","ok":true,"entries":1,"seals":"not_set","mismatches":[]}`, nil, 0,
			[]string{"without seals: privacy.seal_dir is not set"}},
		{"volume", `{"checked":"2026-12-24T01:00:00Z","ok":true,"entries":1,"seals":"unavailable","mismatches":[]}`, nil, 0,
			[]string{"without seals: the directory of privacy.seal_dir cannot be read"}},
		{"mismatch", `{"checked":"2026-12-24T01:00:00Z","ok":false,"entries":41,"seal_days":2,"last_seal":"2026-12-24","mismatches":[
			{"log":"actions","reason":"changed","number":17,"time":"2026-12-20T10:00:00Z","action":"view","account":"o.koval","seal":"2026-12-21"},
			{"log":"directory","reason":"missing","number":3,"to":9},{"log":"seals","reason":"ahead"},{"log":"events","reason":"early"}]}`, nil, exitError,
			[]string{"actions with personal data the record was changed 17", "view o.koval 2026-12-21", "changes of the own directory a record is missing 3-9",
				"file of the seals the time of the seal is later than it can be", "file of events records were deleted before their term", "copy the store"}},
		{"unread", `{"checked":"2026-12-24T01:00:00Z","ok":false,"entries":41,"seal_days":2,"last_seal":"2026-12-24","unchecked":["values"],"mismatches":[],"logs":[{"log":"actions","records":41}]}`, nil, exitError,
			[]string{"not checked: values of settings cannot be read", "the other logs match"}},
		{"unread and mismatch", `{"checked":"2026-12-24T01:00:00Z","ok":false,"entries":41,"seal_days":2,"last_seal":"2026-12-24","unchecked":["values"],"mismatches":[
			{"log":"events","reason":"unreadable"},{"log":"seals","reason":"unreadable"},{"log":"actions","reason":"unreadable"}]}`, nil, exitError,
			[]string{"not checked: values of settings", "file of events a file is damaged or cannot be read", "file of the seals the record of the last seal cannot be read",
				"actions with personal data the links of the records cannot be read"}},
		{"json", `{"checked":"2026-12-24T01:00:00Z","ok":false,"entries":2,"mismatches":[{"log":"seals","reason":"gone","seal":"2026-12-23"}]}`, []string{"--json"}, exitError,
			[]string{`"reason": "gone"`, `"ok": false`}},
	} {
		for _, command := range [][]string{{"log", "verify"}, {"privacy", "log", "verify"}} {
			body.Store(tt.body)
			args := append([]string{"--url", srv.URL, "--token-file", tokenFile(t)}, command...)
			res := runApp(t, "", false, append(args, tt.args...)...)
			if res.code != tt.code {
				t.Errorf("%s: exit code %d, want %d: %+v", tt.name, res.code, tt.code, res)
			}
			got := strings.Join(strings.Fields(res.stdout), " ")
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("%s: %q is missing in %q", tt.name, want, res.stdout)
				}
			}
		}
	}
}

// TestLogVerify_Waits: the check reads every record, so its call waits
// longer than others unless --timeout says how long.
func TestLogVerify_Waits(t *testing.T) {
	hold := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("a call without the token")
		}
		<-hold
		_, _ = io.WriteString(w, `{"ok":true,"mismatches":[]}`)
	}))
	t.Cleanup(srv.Close)
	at := []string{"--url", srv.URL, "--token-file", tokenFile(t), "log", "verify"}
	if res := runApp(t, "", false, append([]string{"--timeout", "50ms"}, at...)...); res.code == 0 {
		t.Errorf("--timeout 50ms: %+v", res)
	}
	close(hold)
	for given, want := range map[time.Duration]time.Duration{0: verifyTimeout, time.Hour: time.Hour} {
		s := &session{app: &app{stdout: io.Discard, stderr: io.Discard, now: time.Now}, base: context.Background(),
			o: &opts{conn: connOpts{url: srv.URL, tokenFile: tokenFile(t), timeout: given}}}
		if err := cmdLogVerify(s, nil); err != nil || s.o.conn.timeout != want {
			t.Errorf("timeout %v: %v, %v", given, s.o.conn.timeout, err)
		}
	}
}

// eventFiles writes a file of events with one rotated and compressed, and
// the seals of its end.
func eventFiles(t *testing.T) (names []string, seals string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	s, err := events.NewFileSink(path, 1, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	s.MaxBytes = 900
	for i := range 5 {
		at := fixedNow.Add(time.Duration(i-10) * time.Hour)
		if err := s.Write(context.Background(), []events.Record{{Schema: events.SchemaID, TS: at.Format(time.RFC3339), Time: at, ID: "01J" + strings.Repeat("0", 20),
			Seq: uint64(i + 1), Event: events.Unlock, Level: events.LevelLow, Host: "h", Data: map[string]any{"target": "ip", "key": strings.Repeat("k", 100)}}}); err != nil {
			t.Fatal(err)
		}
	}
	f, err := chain.OpenSeals(dir, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	h, term := s.End()
	if err := f.Add(chain.NewSeal(fixedNow, []chain.End{{Log: s.SealName(), Head: h, Term: term}})); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if names, err = filepath.Glob(path + "*"); err != nil || len(names) < 2 || !strings.HasSuffix(names[1], ".gz") {
		t.Fatalf("the files %q, %v", names, err)
	}
	return names, filepath.Join(dir, chain.SealsFile)
}

// TestLogVerify_Files: files of events taken from a server are checked
// without one, in any order, rotated and compressed too, alone or against
// a copy of the seals; a change is exit code 1.
func TestLogVerify_Files(t *testing.T) {
	names, seals := eventFiles(t)
	run := func(t *testing.T, code int, args ...string) string {
		t.Helper()
		res := runApp(t, "", false, append([]string{"log", "verify"}, args...)...)
		if res.code != code {
			t.Errorf("%q: exit code %d, want %d: %+v", args, res.code, code, res)
		}
		return res.stdout + res.stderr
	}
	has := func(t *testing.T, got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%q is missing in %q", w, got)
			}
		}
	}
	files := func(names ...string) (args []string) {
		for _, n := range names {
			args = append(args, "--file", n)
		}
		return args
	}
	has(t, run(t, 0, files(names...)...), "checked: 5 lines, No. 1-5", "without seals", "the lines match")
	has(t, run(t, 0, append(files(names...), "--seals", seals)...), "checked: 5 lines, No. 1-5", "the lines match")
	if out := run(t, 0, append(files(names...), "--seals", seals)...); strings.Contains(out, "seal") {
		t.Errorf("compared with the seals: %q", out)
	}
	var v filesCheck
	if out := run(t, 0, append(files(names...), "--seals", seals, "--json")...); json.Unmarshal([]byte(out), &v) != nil || !v.OK || !v.Compared || v.Records != 5 {
		t.Errorf("--json: %q", out)
	}
	// A part of the files is no mismatch; the seal is of their end.
	has(t, run(t, 0, append(files(names[len(names)-1]), "--seals", seals)...), "no seal is about these lines", "the lines match")
	has(t, run(t, exitUsage, "--seals", seals), "--seals needs --file")
	has(t, run(t, exitError, "--file", filepath.Join(t.TempDir(), "none.jsonl")), "none.jsonl")
	has(t, run(t, exitError, append(files(names...), "--seals", filepath.Join(t.TempDir(), "none.seals"))...), "none.seals")

	raw, err := os.ReadFile(names[0])
	if err != nil {
		t.Fatal(err)
	}
	put := func(t *testing.T, b string) {
		t.Helper()
		if err := os.WriteFile(names[0], []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A line of the file that is not its last: the next one tells.
	put(t, strings.Replace(string(raw), `"level":"low"`, `"level":"high"`, 1))
	if n := strings.Count(string(raw), "\n"); n > 1 {
		has(t, run(t, exitError, files(names...)...), "file of events, the record was changed, No. ", "the logs do not match")
	} else {
		has(t, run(t, exitError, append(files(names...), "--seals", seals)...), "file of events", "the logs do not match")
	}
	// A file older than the chain has nothing to check.
	put(t, `{"schema":"aldap.event.v1","event":"unlock"}`+"\n")
	has(t, run(t, 0, "--file", names[0]), "no line has a number: 1 lines")
	put(t, string(raw))

	b, err := os.ReadFile(seals)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seals, append(b, "not a seal\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	out := run(t, exitError, append(files(names...), "--seals", seals, "--json")...)
	has(t, out, `"log": "seals"`, `"reason": "damaged"`)
}
