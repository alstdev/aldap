package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

// cliPrivacy is the personal data section behind the API of the tests:
// the service of the daemon over a store of its own.
type cliPrivacy struct {
	s   *privacy.Service
	cfg config.Privacy
	mu  sync.Mutex
	org string
}

func (p *cliPrivacy) NoticeAdmin(ctx context.Context) (api.PrivacyNotice, error) {
	st, err := p.s.Notice(ctx)
	if err != nil {
		return api.PrivacyNotice{}, err
	}
	out := api.PrivacyNotice{NoticeState: st}
	out.Versions, err = p.s.Versions()
	return out, err
}

func (p *cliPrivacy) SetNoticeDraft(t privacy.Texts) error {
	_, err := p.s.SetDraft(t)
	return err
}

func (p *cliPrivacy) PublishNotice(ctx context.Context, by string, n int) (privacy.VersionInfo, error) {
	return p.s.Publish(ctx, by, n)
}

func (p *cliPrivacy) Acknowledgements(ctx context.Context, version int, account string) ([]byte, int, error) {
	return p.s.AcksCSV(ctx, privacy.AckFilter{Version: version, Account: account})
}

// cliReaders are the people of the tests who can open the user page.
var cliReaders = []privacy.Reader{{Key: "key-koval", Account: "o.koval", Name: "Olena Koval"}, {Key: "key-adams", Account: "alice", Name: "Alice Adams"}}

func (p *cliPrivacy) NoticeUnreadCSV(ctx context.Context) ([]byte, int, error) {
	return p.s.UnreadCSV(ctx, cliReaders)
}

func (p *cliPrivacy) NoticeFile(lang string) ([]byte, int, error) { return p.s.NoticeFile(lang) }

func (p *cliPrivacy) PrivacySettings() (api.PrivacySettings, error) {
	stored, err := p.s.TermsOverride()
	return api.NewPrivacySettings(p.cfg, stored, true), err
}

func (p *cliPrivacy) SetPrivacySettings(o privacy.TermsOverride, _, _ string) (api.PrivacySettings, []string, error) {
	if err := o.Validate(); err != nil {
		return api.PrivacySettings{}, nil, fmt.Errorf("%w: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	if err := p.s.SetTermsOverride(o); err != nil {
		return api.PrivacySettings{}, nil, err
	}
	s, err := p.PrivacySettings()
	return s, nil, err
}

func (p *cliPrivacy) DataRequests(_ context.Context, state string) (api.DataRequests, error) {
	all, err := p.s.Requests()
	out := api.DataRequests{Items: []api.DataRequest{}}
	for i := range all {
		if all[i].Open() {
			out.Open++
		} else {
			out.Closed++
		}
		if all[i].Open() == (state == api.RequestsOpen) {
			out.Items = append(out.Items, api.DataRequest{Request: all[i]})
		}
	}
	return out, err
}

func (p *cliPrivacy) DataRequest(_ context.Context, id string) (api.DataRequest, error) {
	r, err := p.s.Request(id)
	return api.DataRequest{Request: r}, err
}

func (p *cliPrivacy) RegisterRequest(_ context.Context, in api.DataRequestNew, by string) (api.DataRequest, error) {
	r, err := p.s.CreateRequest(privacy.NewRequest{Key: "key-" + in.Account, Account: in.Account, Type: in.Type, Source: privacy.SourceLetter,
		Comment: in.Comment, Note: in.Note, Received: in.Received, By: by})
	return api.DataRequest{Request: r}, err
}

func (p *cliPrivacy) CloseRequest(_ context.Context, id string, in api.DataRequestClose, by string) (api.DataRequest, error) {
	r, err := p.s.CloseRequest(id, privacy.Decision{Outcome: in.Outcome, Answer: in.Answer, By: by})
	return api.DataRequest{Request: r}, err
}

func (p *cliPrivacy) FormCopy(ctx context.Context, id, lang, by string) (api.DataRequest, error) {
	r, err := p.s.FormCopy(ctx, id, lang, by, privacy.CopyData{Name: "Olena Koval", Access: privacy.AccessActive,
		Fields: []privacy.CopyField{{Attr: "uid", Values: []string{"o.koval"}}}})
	return api.DataRequest{Request: r}, err
}

func (p *cliPrivacy) CopyFile(ctx context.Context, id, by string) ([]byte, error) {
	return p.s.ReadCopy(ctx, id, by)
}

// newPrivacyAPI is the real API with the personal data section of a core
// in standalone; org is the name of the organization of the user page. With
// a name the notice has the address and the contact it needs as well.
func newPrivacyAPI(t *testing.T, org string) (*realAPI, *cliPrivacy) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	var halves [2][]byte
	for i := range halves {
		text, err := store.NewHalf()
		if err != nil {
			t.Fatal(err)
		}
		if halves[i], err = store.ParseHalf(text); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Init(dir, halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Unlock(halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	p := &cliPrivacy{cfg: config.DefaultPrivacy(), org: org}
	if org != "" {
		p.cfg.ControllerAddress, p.cfg.Contact = "1 Example Street, Kyiv", "privacy@example.org"
	}
	basis := func(context.Context) (privacy.Basis, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return privacy.Basis{OrgName: p.org, Fields: []privacy.Field{{Attr: "uid"}, {Attr: "mail"}},
			Recipients: []privacy.Recipient{{Name: "Mail", Fields: []privacy.Field{{Attr: "uid"}, {Attr: "mail"}}}}, People: 2}, nil
	}
	p.s, err = privacy.New(privacy.Options{Store: st, Events: events.Discard, Basis: basis}, privacy.Config{Mode: privacy.ModeStandalone, Terms: p.cfg})
	if err != nil {
		t.Fatal(err)
	}
	return newRealAPIWith(t, func(o *api.Options) { o.Privacy = p }), p
}

// TestPrivacyCommands runs the privacy commands against the real API
// over IPC and TCP: the notice is drafted, published and read; the
// export needs a version or a user; a changed term makes the notice out
// of date (SPEC §29.9).
func TestPrivacyCommands(t *testing.T) {
	r, p := newPrivacyAPI(t, "Example Org")
	texts := filepath.Join(t.TempDir(), "texts.json")
	if err := os.WriteFile(texts, []byte(`{"intro":{"uk":"Вступ.","en":"Introduction."},"where":{"uk":"В Україні.","en":"In Ukraine."},"abroad":{"uk":"","en":""}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"intro":{"uk":"x"},"other":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	conns := r.conns(t)
	var first []string
	for _, name := range []string{"ipc", "tcp"} {
		conn, ok := conns[name]
		if !ok {
			continue
		}
		run := func(want int, args ...string) string {
			t.Helper()
			res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
			if res.code != want {
				t.Fatalf("%s %v: exit %d (want %d)\nstdout %s\nstderr %s", name, args, res.code, want, res.stdout, res.stderr)
			}
			return res.stdout + res.stderr
		}
		if first == nil {
			first = conn
			if out := run(0, "privacy", "notice"); !strings.Contains(out, "version in force: none published") || strings.Contains(out, "notification channels") {
				t.Fatalf("notice before publishing: %s", out)
			}
			if out := run(exitUsage, "privacy", "notice", "draft", "--yes"); !strings.Contains(out, "--texts FILE is required") {
				t.Errorf("draft without texts: %s", out)
			}
			if out := run(exitError, "privacy", "notice", "draft", "--texts", bad, "--yes"); !strings.Contains(out, "unknown field") {
				t.Errorf("draft with an unknown key: %s", out)
			}
			if out := run(exitAborted, "privacy", "notice", "publish"); !strings.Contains(out, "pass --yes") {
				t.Errorf("publish without --yes: %s", out)
			}
			run(0, "privacy", "notice", "draft", "--texts", texts, "--yes")
			if out := run(0, "privacy", "notice", "publish", "--yes"); !strings.Contains(out, "version 1 published") {
				t.Fatalf("publish: %s", out)
			}
			if err := p.s.Acknowledge(privacy.Account{Key: "key-koval", Name: "o.koval"}, 1); err != nil {
				t.Fatal(err)
			}
		}
		if out := run(0, "privacy", "notice"); !strings.Contains(out, "version in force: 1") || !strings.Contains(out, "read by: 1 of 2") ||
			!strings.Contains(out, "up to date") {
			t.Errorf("%s: notice after publishing: %s", name, out)
		}
		if out := run(exitError, "privacy", "notice", "publish", "--yes"); !strings.Contains(out, "nothing to publish") {
			t.Errorf("%s: publish of an unchanged notice: %s", name, out)
		}
		if out := run(0, "privacy", "notice", "unread"); !strings.Contains(out, "alice,Alice Adams") || strings.Contains(out, "o.koval") {
			t.Errorf("%s: who has not read: %s", name, out)
		}
		if out := run(exitUsage, "privacy", "notice", "file"); !strings.Contains(out, "--lang en or uk") {
			t.Errorf("%s: the page to print without a language: %s", name, out)
		}
		for lang, want := range map[string]string{"en": "Data processing notice", "uk": "Повідомлення про обробку даних"} {
			if out := run(0, "privacy", "notice", "file", "--lang", lang); !strings.Contains(out, `<html lang="`+lang+`">`) || !strings.Contains(out, want) ||
				!strings.Contains(out, "1 Example Street, Kyiv") {
				t.Errorf("%s: the page to print in %s: %.300s", name, lang, out)
			}
		}
		if out := run(exitUsage, "privacy", "acknowledgements"); !strings.Contains(out, "give --version N or --user NAME") {
			t.Errorf("%s: export without a filter: %s", name, out)
		}
		if out := run(exitUsage, "privacy", "acknowledgements", "--version", "1", "--user", "o.koval"); !strings.Contains(out, "one of them") {
			t.Errorf("%s: export with both filters: %s", name, out)
		}
		for _, args := range [][]string{{"--version", "1"}, {"--user", "o.koval"}} {
			if out := run(0, append([]string{"privacy", "acknowledgements"}, args...)...); !strings.Contains(out, "o.koval") {
				t.Errorf("%s: export %v: %s", name, args, out)
			}
		}
	}

	// A changed term: the notice is out of date.
	if out := runApp(t, "", false, append(first, "privacy", "settings", "set", "--set", "grace_days=45", "--yes")...); out.code != 0 {
		t.Fatalf("settings set: %d %s", out.code, out.stderr)
	}
	if out := runApp(t, "", false, append(first, "privacy", "notice")...); !strings.Contains(out.stdout, "out of date: grace_days; publish version 2") {
		t.Errorf("notice after a changed term: %s", out.stdout)
	}
	if out := runApp(t, "", false, append(first, "privacy", "settings", "set", "--set", "grace_days=5", "--yes")...); out.code != exitError {
		t.Errorf("a term out of bounds: %d %s", out.code, out.stderr)
	}
}

// TestPrivacyCommands_Incomplete: a notice that would not say who processes
// the data is not published, and the CLI names what to set; the commands
// that set it are enough (SPEC §47.4).
func TestPrivacyCommands_Incomplete(t *testing.T) {
	r, _ := newPrivacyAPI(t, "")
	conn := r.conns(t)["ipc"]
	res := runApp(t, "", false, append(conn, "privacy", "notice")...)
	if res.code != 0 || !strings.Contains(res.stdout, "set privacy.controller_name, privacy.controller_address, privacy.contact before publishing") {
		t.Fatalf("notice: %d %s %s", res.code, res.stdout, res.stderr)
	}
	res = runApp(t, "", false, append(conn, "privacy", "notice", "publish", "--yes")...)
	if res.code != exitError || !strings.Contains(res.stderr, "set privacy.controller_name, privacy.controller_address, privacy.contact") {
		t.Errorf("publish: %d %s %s", res.code, res.stdout, res.stderr)
	}
	for _, args := range [][]string{
		{"privacy", "notice", "unread"}, {"privacy", "notice", "file", "--lang", "en"},
	} {
		if res := runApp(t, "", false, append(append([]string{}, conn...), args...)...); res.code != exitError || !strings.Contains(res.stderr, "no version") {
			t.Errorf("%v without a version: %d %s %s", args, res.code, res.stdout, res.stderr)
		}
	}
	res = runApp(t, "", false, append(append([]string{}, conn...), "privacy", "settings", "set", "--set", "controller_name=Example Org",
		"--set", "controller_address=1 Example Street, Kyiv", "--set", "contact=privacy@example.org", "--yes")...)
	if res.code != 0 || !strings.Contains(res.stdout, "1 Example Street, Kyiv") {
		t.Fatalf("settings: %d %s %s", res.code, res.stdout, res.stderr)
	}
	if res = runApp(t, "", false, append(append([]string{}, conn...), "privacy", "notice", "publish", "--yes")...); res.code != 0 {
		t.Errorf("publish with everything set: %d %s %s", res.code, res.stdout, res.stderr)
	}
	// An empty value goes back to the configuration, which has none.
	res = runApp(t, "", false, append(append([]string{}, conn...), "privacy", "settings", "set", "--set", "controller_address=", "--yes")...)
	if res.code != 0 || strings.Contains(res.stdout, "1 Example Street") {
		t.Errorf("the address cleared: %d %s %s", res.code, res.stdout, res.stderr)
	}
}

// TestPrivacyCommands_NotVault: without the section the commands say so.
func TestPrivacyCommands_NotVault(t *testing.T) {
	r := newRealAPI(t)
	res := runApp(t, "", false, append(r.conns(t)["ipc"], "privacy", "notice")...)
	if res.code != exitError || res.stderr == "" {
		t.Errorf("notice without the section: %d %s %s", res.code, res.stdout, res.stderr)
	}
}

// TestPrivacyRequestCommands registers, lists, shows and closes a written
// request over IPC: the flags are checked before the call, a second open
// request of the same type is refused, and a copy is not closed as done
// (SPEC §27.4, §29.9).
func TestPrivacyRequestCommands(t *testing.T) {
	r, _ := newPrivacyAPI(t, "Example Org")
	conn := r.conns(t)["ipc"]
	run := func(want int, args ...string) string {
		t.Helper()
		res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
		}
		return res.stdout + res.stderr
	}
	if out := run(0, "privacy", "requests"); !strings.Contains(out, "waiting for an answer: 0, closed: 0") {
		t.Fatalf("empty list: %s", out)
	}
	if out := run(exitUsage, "privacy", "request", "add", "--user", "o.koval", "--type", "copy", "--yes"); !strings.Contains(out, "--note") {
		t.Errorf("add without a note: %s", out)
	}
	if out := run(exitUsage, "privacy", "request", "add", "--user", "o.koval", "--type", "all", "--note", "Letter", "--yes"); !strings.Contains(out, "copy, rectify, erase or object") {
		t.Errorf("add of an unknown type: %s", out)
	}
	if out := run(exitAborted, "privacy", "request", "add", "--user", "o.koval", "--type", "copy", "--note", "Letter"); !strings.Contains(out, "pass --yes") {
		t.Errorf("add without --yes: %s", out)
	}
	out := run(0, "privacy", "request", "add", "--user", "o.koval", "--type", "copy", "--note", "Letter of 3 March", "--json", "--yes")
	var created struct {
		ID string `json:"id"`
	}
	start := strings.Index(out, "{")
	if start < 0 {
		t.Fatalf("add: no object: %s", out)
	}
	if err := json.Unmarshal([]byte(out[start:]), &created); err != nil || created.ID == "" {
		t.Fatalf("add: %v %s", err, out)
	}
	if out := run(exitError, "privacy", "request", "add", "--user", "o.koval", "--type", "copy", "--note", "Again", "--yes"); !strings.Contains(out, "already") {
		t.Errorf("a second open request of the type: %s", out)
	}
	run(0, "privacy", "request", "add", "--user", "o.koval", "--type", "rectify", "--note", "Letter", "--comment", "The surname is wrong.", "--yes")
	if out := run(0, "privacy", "requests"); !strings.Contains(out, "copy of my data") || !strings.Contains(out, "correct data") ||
		!strings.Contains(out, "waiting for an answer: 2, closed: 0") {
		t.Errorf("list: %s", out)
	}
	if out := run(0, "privacy", "request", created.ID); !strings.Contains(out, "Letter of 3 March") || !strings.Contains(out, "o.koval") ||
		!strings.Contains(out, "consider by") {
		t.Errorf("show: %s", out)
	}
	if out := run(exitUsage, "privacy", "request", "close", created.ID, "--yes"); !strings.Contains(out, "--outcome") {
		t.Errorf("close without an outcome: %s", out)
	}
	if out := run(exitError, "privacy", "request", "close", created.ID, "--outcome", "done", "--yes"); out == "" {
		t.Errorf("a copy closed as done: %s", out)
	}
	if out := run(0, "privacy", "request", "close", created.ID, "--outcome", "refused", "--yes"); !strings.Contains(out, "closed: refused") {
		t.Errorf("close: %s", out)
	}
	if out := run(exitError, "privacy", "request", "close", created.ID, "--outcome", "refused", "--yes"); !strings.Contains(out, "closed") {
		t.Errorf("close of a closed request: %s", out)
	}
	if out := run(0, "privacy", "requests", "--closed"); !strings.Contains(out, created.ID) || !strings.Contains(out, "refused") ||
		!strings.Contains(out, "waiting for an answer: 1, closed: 1") {
		t.Errorf("closed list: %s", out)
	}
	if out := run(exitError, "privacy", "request", "nothing"); !strings.Contains(out, "not_found") {
		t.Errorf("an unknown request: %s", out)
	}
}

// TestPrivacyCopyCommands forms the copy of a written request for a copy
// and saves it: the language is required, a formed copy closes the
// request, and only a written request's copy is downloaded (SPEC §27.3,
// §29.9).
func TestPrivacyCopyCommands(t *testing.T) {
	r, _ := newPrivacyAPI(t, "Example Org")
	conn := r.conns(t)["ipc"]
	run := func(want int, args ...string) string {
		t.Helper()
		res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
		}
		return res.stdout + res.stderr
	}
	id := func(out string) string {
		t.Helper()
		var created struct {
			ID string `json:"id"`
		}
		start := strings.Index(out, "{")
		if start < 0 || json.Unmarshal([]byte(out[start:]), &created) != nil || created.ID == "" {
			t.Fatalf("no request: %s", out)
		}
		return created.ID
	}
	copyID := id(run(0, "privacy", "request", "add", "--user", "o.koval", "--type", "copy", "--note", "Letter", "--json", "--yes"))
	rectID := id(run(0, "privacy", "request", "add", "--user", "o.koval", "--type", "rectify", "--note", "Letter", "--json", "--yes"))
	file := filepath.Join(t.TempDir(), "copy.html")
	if out := run(exitError, "privacy", "request", "download", copyID, "--out", file); !strings.Contains(out, "no_copy") {
		t.Errorf("download before the copy: %s", out)
	}
	if out := run(exitUsage, "privacy", "request", "copy", copyID, "--yes"); !strings.Contains(out, "--lang") {
		t.Errorf("copy without a language: %s", out)
	}
	if out := run(exitAborted, "privacy", "request", "copy", copyID, "--lang", "uk"); !strings.Contains(out, "pass --yes") {
		t.Errorf("copy without --yes: %s", out)
	}
	if out := run(exitError, "privacy", "request", "copy", rectID, "--lang", "uk", "--yes"); !strings.Contains(out, "bad_request") {
		t.Errorf("copy of a request to correct data: %s", out)
	}
	if out := run(0, "privacy", "request", "copy", copyID, "--lang", "uk", "--yes"); !strings.Contains(out, "closed: copy ready; download it with") {
		t.Errorf("copy: %s", out)
	}
	if out := run(0, "privacy", "request", copyID); !strings.Contains(out, "decision") || !strings.Contains(out, "privacy request download "+copyID) {
		t.Errorf("show: %s", out)
	}
	if out := run(exitError, "privacy", "request", "copy", copyID, "--lang", "uk", "--yes"); !strings.Contains(out, "closed") {
		t.Errorf("second copy: %s", out)
	}
	if out := run(0, "privacy", "request", "download", copyID, "--out", file); !strings.Contains(out, "wrote "+file) {
		t.Errorf("download: %s", out)
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.HasPrefix(string(b), "<!doctype html>") || !strings.Contains(string(b), "Olena Koval") || !strings.Contains(string(b), `lang="uk"`) {
		t.Fatalf("file: %v %.200s", err, b)
	}
	if out := run(exitError, "privacy", "request", "download", copyID, "--out", file); !strings.Contains(out, "--force") {
		t.Errorf("download over a file: %s", out)
	}
	run(0, "privacy", "request", "download", copyID, "--out", file, "--force")
}

// TestPrivacyLogCommand reads every page of the log of a person: the CLI
// asks for the next page until it has the total.
func TestPrivacyLogCommand(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/privacy/log" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		entry := `{"t":"2026-12-01T09:30:00Z","a":"view","by":"admin","role":"admin","p":"account"}`
		switch r.URL.Query().Get("offset") {
		case "0":
			_, _ = io.WriteString(w, `{"account":"o.koval","total":3,"entries":[`+entry+`,`+entry+`]}`)
		default:
			_, _ = io.WriteString(w, `{"account":"o.koval","total":3,"entries":[{"t":"2026-11-30T08:00:00Z","a":"change","w":["mail","title"],"p":"request","r":{"id":"r1","type":"rectify","created":"2026-11-29T12:00:00Z"}}]}`)
		}
	}))
	t.Cleanup(srv.Close)
	res := runApp(t, "", false, "--url", srv.URL, "--token-file", tokenFile(t), "privacy", "log", "o.koval")
	if res.code != 0 {
		t.Fatalf("log: %+v", res)
	}
	for _, want := range []string{"3 entries of o.koval", "change: mail, title", "request «correct data» of 2026-11-29", "system", "admin"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("log: %q is missing in %q", want, res.stdout)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != 2 || !strings.Contains(queries[0], "offset=0") || !strings.Contains(queries[1], "offset=2") || !strings.Contains(queries[0], "limit=500") {
		t.Errorf("queries: %q", queries)
	}
	if res := runApp(t, "", false, "--url", srv.URL, "--token-file", tokenFile(t), "privacy", "log"); res.code != exitUsage {
		t.Errorf("log without a user: %+v", res)
	}
}
