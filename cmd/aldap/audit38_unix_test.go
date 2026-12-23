//go:build unix

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"aldap/internal/api"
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
