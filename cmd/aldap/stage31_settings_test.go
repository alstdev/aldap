package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/secret"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// ipcCall sends one request to the API of the daemon as the IPC socket
// serves it, the way aldapctl on the host calls it.
func ipcCall(t *testing.T, h http.Handler, method, path string, in, out any) (int, string) {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req := httptest.NewRequestWithContext(context.Background(), method, path, body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if out != nil && w.Code < 300 {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, w.Body.String())
		}
	}
	return w.Code, w.Body.String()
}

// TestStage31_SettingsCoreMatchesConsole is TESTING.md 188 through the
// daemon: /v1/settings (aldapctl settings) and the console read the same
// set, refuse the same values, and a change gives settings_changed with
// the same keys; a value changed by one client is in force for the other.
func TestStage31_SettingsCoreMatchesConsole(t *testing.T) {
	p := startPanel(t, "vault", consoleEdit)
	srv := api.New(apiOptions(p.r.d, p.ctl, nil))
	if err := srv.Configure(p.r.d.cfg.API, p.r.d.opts.Secrets); err != nil {
		t.Fatal(err)
	}
	sock := srv.IPCHandler()
	em := p.rescue(t)
	var core, console webapi.Settings
	status, body := ipcCall(t, sock, http.MethodGet, "/v1/settings", nil, &core)
	want(t, "core settings", status, body, http.StatusOK, "")
	status, body = p.do(t, http.MethodGet, "settings", em, nil, &console)
	want(t, "admin panel settings", status, body, http.StatusOK, "")
	if !reflect.DeepEqual(core, console) {
		t.Fatalf("the core and the admin panel read different settings:\ncore    %+v\nconsole %+v", core, console)
	}

	minLen, ttl, tooShort, org := 30, int64(2*3600), int64(1), "Example Org"
	bad := webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen}, LinkTTLS: &tooShort}
	status, body = ipcCall(t, sock, http.MethodPut, "/v1/settings", bad, nil)
	want(t, "core: link lifetime out of bounds", status, body, http.StatusBadRequest, "bad_request")
	status, body = p.do(t, http.MethodPut, "settings", em, bad, nil)
	want(t, "console: link lifetime out of bounds", status, body, http.StatusBadRequest, "bad_request")
	if got, _ := p.r.d.state.vault.pw.PolicyOverride(); !got.Empty() {
		t.Fatalf("a refused change stored a part of it: %+v", got)
	}
	status, body = ipcCall(t, sock, http.MethodPut, "/v1/settings", map[string]any{"link_ttl": 7200}, nil)
	want(t, "core: unknown key", status, body, http.StatusBadRequest, "bad_request")

	change := webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen}, LinkTTLS: &ttl, Page: &vault.PageOverride{OrgName: &org}}
	status, body = ipcCall(t, sock, http.MethodPut, "/v1/settings", change, &core)
	want(t, "core: change", status, body, http.StatusOK, "")
	if core.Policy.Effective.MinLength != minLen || core.Link.EffectiveS != ttl || core.Page.Effective.OrgName != org {
		t.Fatalf("settings after the change: %s", body)
	}
	waitFor(t, func() bool { return len(p.events(events.SettingsChanged, nil)) > 0 })
	ev := p.events(events.SettingsChanged, nil)[0]
	if fmt.Sprint(ev.Data["keys"]) != "[vault.policy.min_length vault.link.ttl web.portal.org_name]" || ev.Data["by"] != "ipc" || len(ev.Data) != 2 {
		t.Fatalf("settings_changed of the core: %+v", ev)
	}
	// The console sees the change and the same values again from it
	// change nothing.
	status, body = p.do(t, http.MethodGet, "settings", em, nil, &console)
	want(t, "console after the core", status, body, http.StatusOK, "")
	if !reflect.DeepEqual(core, console) {
		t.Fatalf("the admin panel does not see the change of the core:\ncore    %+v\nconsole %+v", core, console)
	}
	status, body = p.do(t, http.MethodPut, "settings", em, change, nil)
	want(t, "console: the same values", status, body, http.StatusOK, "")
	// Back to the configuration from the console: the core reads it.
	status, body = p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{}, nil)
	want(t, "console: reset", status, body, http.StatusOK, "")
	waitFor(t, func() bool { return len(p.events(events.SettingsChanged, nil)) == 2 })
	ev = p.events(events.SettingsChanged, nil)[1]
	if fmt.Sprint(ev.Data["keys"]) != "[vault.policy.min_length vault.link.ttl web.portal.org_name]" || ev.Data["by"] != tRescueUser {
		t.Fatalf("settings_changed of the admin panel: %+v", ev)
	}
	var after webapi.Settings
	status, body = ipcCall(t, sock, http.MethodGet, "/v1/settings", nil, &after)
	want(t, "core after the admin panel", status, body, http.StatusOK, "")
	if after.Link.StoredS != nil || !after.Policy.Stored.Empty() || !after.Page.Stored.Empty() {
		t.Fatalf("the core still has stored values: %s", body)
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestReadOnly_Errors: a write refused by a read-only file system or by
// the permissions of the directory is config_read_only; other errors
// keep their meaning.
func TestReadOnly_Errors(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"read-only file system": {&fs.PathError{Op: "open", Path: "/etc/aldap/aldap.toml", Err: syscall.EROFS}, true},
		"no permission":         {&fs.PathError{Op: "open", Path: "/etc/aldap/aldap.toml", Err: syscall.EACCES}, true},
		"not permitted":         {&fs.PathError{Op: "open", Path: "/etc/aldap/aldap.toml", Err: syscall.EPERM}, true},
		"disk full":             {&fs.PathError{Op: "write", Path: "/etc/aldap/aldap.toml", Err: syscall.ENOSPC}, false},
	} {
		if got := errors.Is(readOnly(tc.err), api.ErrConfigReadOnly); got != tc.want {
			t.Errorf("%s: config_read_only = %v, want %v", name, got, tc.want)
		}
	}
}

// TestConfigSet_ReadOnlyDir is TESTING.md 193: with the configuration in
// a directory the daemon cannot write, PUT /v1/config (aldapctl config
// set) answers 409 config_read_only and changes nothing, while the view
// and the check of a draft work.
func TestConfigSet_ReadOnlyDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	if os.Geteuid() == 0 {
		t.Skip("root writes into a directory without write permission")
	}
	ctl, r, path := testController(t, func() error { return nil })
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	o := apiOptions(r.d, ctl, nil)
	srv := api.New(o)
	if err := srv.Configure(r.d.cfg.API, secret.Default); err != nil {
		t.Fatal(err)
	}
	h := srv.IPCHandler()
	body := string(orig) + "\n# changed\n"
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/config", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "config_read_only") {
		t.Fatalf("PUT /v1/config into a read-only directory: %d %s", w.Code, w.Body.String())
	}
	if now, _ := os.ReadFile(path); string(now) != string(orig) {
		t.Fatal("the refused change wrote the file")
	}
	req = httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/v1/config?dry_run=true", strings.NewReader(body))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("check of a draft: %d %s", w.Code, w.Body.String())
	}
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/config", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "[server]") {
		t.Errorf("view: %d %s", w.Code, w.Body.String())
	}
}
