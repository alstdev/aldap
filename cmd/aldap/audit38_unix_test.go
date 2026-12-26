//go:build unix

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
)

// TestAudit38_DraftReadsFilesOnly: the checks of a draft read regular
// files of a bounded size. A pipe nobody writes to, a device or a huge
// file named in it is an error of the draft, and the drafts stay usable.
func TestAudit38_DraftReadsFilesOnly(t *testing.T) {
	l := startLevels(t, "proxy", "", "")
	l.permitFor(t, l.sock, l.em)
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	huge := filepath.Join(dir, "huge")
	if err := os.WriteFile(huge, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(huge, 1<<40); err != nil {
		t.Skipf("no sparse files here: %v", err)
	}
	// The path of a stored draft becomes a pipe later.
	later := filepath.Join(dir, "later")
	if err := os.WriteFile(later, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.save(t, "tls.mode", `"external"`, "tls.key", `"/nonexistent"`, "tls.cert", strconv.Quote(later))
	if err := os.Remove(later); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pipe, later); err != nil {
		t.Fatal(err)
	}
	inTime := func(what string, call func() (int, string, api.DraftView)) {
		t.Helper()
		type answer struct {
			status int
			raw    string
			d      api.DraftView
		}
		done := make(chan answer, 1)
		go func() {
			s, raw, d := call()
			done <- answer{s, raw, d}
		}()
		select {
		case a := <-done:
			if a.status != http.StatusOK || len(a.d.Errors) == 0 {
				t.Errorf("%s: %d %s", what, a.status, a.raw)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no answer for 10 seconds", what)
		}
	}
	read := func(method string, in any) func() (int, string, api.DraftView) {
		return func() (int, string, api.DraftView) {
			var d api.DraftView
			status, raw := l.do(t, method, "draft", l.em, in, &d)
			return status, raw, d
		}
	}
	inTime("the draft opened again", read(http.MethodGet, nil))
	for _, file := range []string{pipe, "/dev/zero", huge} {
		inTime(file, read(http.MethodPut, api.DraftValue{Key: "tls.cert", Value: strconv.Quote(file)}))
	}
}

// TestStage38d_DraftReadsNamedFiles: a draft reads the files it names the
// way the core does once the change is confirmed: a pipe, a device and a
// file without the right content are errors of the draft that show nothing
// of the content, and a file that changes after the check does not stop the
// core.
func TestStage38d_DraftReadsNamedFiles(t *testing.T) {
	l := startLevels(t, "proxy", "", "")
	l.permitFor(t, l.sock, l.em)
	const word = "S3CR3T-line-of-another-file"
	dir := t.TempDir()
	pipe, other, templates := filepath.Join(dir, "pipe.csv"), filepath.Join(dir, "other.pem"), filepath.Join(dir, "templates")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(other, []byte(word+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(templates, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(templates, "default.tmpl")); err != nil {
		t.Fatal(err)
	}
	certFiles(t, dir, "files")
	cert, key := strconv.Quote(filepath.Join(dir, "api.crt")), strconv.Quote(filepath.Join(dir, "api.key"))
	const retry = `"retry":{"max":1,"backoff":"1s","max_backoff":"1s"}`
	hook := func(ca string) string {
		return `[{"name":"w","url":"https://hooks.example.org/e","tls_ca_file":` + ca + `,"batch_size":10,"batch_interval":"1s","timeout":"5s","queue_size":100,"on_overflow":"drop_oldest",` + retry + `}]`
	}
	channel := func(kv string) string {
		return `[{"name":"n","type":"webhook","url":"https://hooks.example.org/n","min_level":"high","parse_mode":"MarkdownV2","api_base":"https://api.telegram.org","smtp_port":587,"tls":"starttls","method":"POST","timeout":"10s",` + kv + `,` + retry + `}]`
	}
	discard := func() {
		t.Helper()
		status, raw := l.do(t, http.MethodDelete, "draft", l.em, nil, nil)
		want(t, "delete", status, raw, http.StatusNoContent, "")
	}
	q := strconv.Quote
	for name, tc := range map[string]struct {
		kv   []string
		path string // "" for a draft without an error of a file
	}{
		"CA of a directory, a pipe":     {[]string{"upstream.ad.tls_ca_file", q(pipe)}, "upstream.ad.tls_ca_file"},
		"CA of a directory, a device":   {[]string{"upstream.ad.tls_ca_file", `"/dev/zero"`}, "upstream.ad.tls_ca_file"},
		"CA of a directory, no file":    {[]string{"upstream.ad.tls_ca_file", `"/nonexistent/ca.pem"`}, "upstream.ad.tls_ca_file"},
		"CA of a directory, other text": {[]string{"upstream.ad.tls_ca_file", q(other)}, "upstream.ad.tls_ca_file"},
		"CA of a directory":             {[]string{"upstream.ad.tls_ca_file", cert}, ""},
		"CA of a webhook":               {[]string{"events.webhook", hook(q(pipe))}, "events.webhook[0].tls_ca_file"},
		"CA of a channel":               {[]string{"notify.channel", channel(`"tls_ca_file":` + q(pipe))}, "notify.channel[0].tls_ca_file"},
		"templates of a channel":        {[]string{"notify.channel", channel(`"template_dir":` + q(templates))}, "notify.channel[0].template_dir"},
		"CA of the clients":             {[]string{"tls.client_auth", `"request"`, "tls.client_ca", q(pipe)}, "tls.client_ca"},
		"key, a device":                 {[]string{"tls.mode", `"external"`, "tls.cert", cert, "tls.key", `"/dev/zero"`}, "tls.key"},
		"key of another file":           {[]string{"tls.mode", `"external"`, "tls.cert", cert, "tls.key", q(other)}, "tls.key"},
		"invented users":                {[]string{"profile.app.mock.file", q(pipe)}, "profile.app.mock.file"},
		"certificate and key":           {[]string{"tls.mode", `"external"`, "tls.cert", cert, "tls.key", key}, ""},
	} {
		done := make(chan api.DraftView, 1)
		go func() {
			l.save(t, tc.kv...)
			done <- l.draftNow(t, l.em)
		}()
		select {
		case d := <-done:
			found := slices.ContainsFunc(d.Errors, func(is config.Issue) bool { return is.Path == tc.path })
			if found != (tc.path != "") || !found && len(d.Errors) != 0 {
				t.Errorf("%s: %v", name, d.Errors)
			}
			for _, is := range d.Errors {
				if strings.Contains(is.String(), word) {
					t.Errorf("%s shows the content of the file: %v", name, is)
				}
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no answer for 10 seconds", name)
		}
		discard()
	}

	// The file becomes a pipe between the check and the confirmation.
	later := filepath.Join(dir, "later.pem")
	pem, err := os.ReadFile(filepath.Join(dir, "api.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(later, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	rq := l.ask(t, l.save(t, "upstream.ad.tls_ca_file", q(later)))
	if err := os.Remove(later); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pipe, later); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		status, _ := ipcCall(t, l.sock, http.MethodPost, "/v1/requests/"+rq.Code+"/approve", api.ApproveRequest{}, nil)
		done <- status
	}()
	select {
	case status := <-done:
		if status == http.StatusOK || l.ctl.daemon().cfg.Upstreams["ad"].TLSCAFile == later {
			t.Errorf("a change with a pipe applied: %d", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the confirmation waits for the pipe")
	}
}
