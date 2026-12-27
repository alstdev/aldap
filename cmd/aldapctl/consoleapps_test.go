package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
)

// ctlAppSecret is the technical password the fake core gives; it must
// leave aldapctl on standard output only, once.
const ctlAppSecret = "S3CR3T-tech-pw-9b2e7d41c6a85f03e1d7"

// ctlLinkCode is the code of a link the fake core gives.
const ctlLinkCode = "S3CR3T-link-4f8a2c6e1b9d"

// fakeConsole implements api.ConsoleApps and api.AdminLinks for the CLI:
// it keeps the requests and refuses as the controller does.
type fakeConsole struct {
	mu      sync.Mutex
	created []api.AppRequest
	patches map[string]api.AppPatch
	by      []string
	// refuse is the error of every change ("" = none).
	refuse error
}

func (f *fakeConsole) note(by string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.by = append(f.by, by)
	return f.refuse
}

func (f *fakeConsole) CreateApp(_ context.Context, req api.AppRequest, by, _ string) (api.AppPassword, error) {
	if err := f.note(by); err != nil {
		return api.AppPassword{}, err
	}
	f.mu.Lock()
	f.created = append(f.created, req)
	f.mu.Unlock()
	return api.AppPassword{Name: req.Name, BindDN: req.BindDN, Password: ctlAppSecret}, nil
}

func (f *fakeConsole) PatchApp(_ context.Context, name string, req api.AppPatch, by, _ string) error {
	if err := f.note(by); err != nil {
		return err
	}
	if name == "nothing" {
		return fmt.Errorf("application %q: %w", name, api.ErrNotFound)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.patches == nil {
		f.patches = map[string]api.AppPatch{}
	}
	f.patches[name] = req
	return nil
}

func (f *fakeConsole) DeleteApp(_ context.Context, _, by, _ string) error { return f.note(by) }

func (f *fakeConsole) ReissueApp(_ context.Context, name, by, _ string) (api.AppPassword, error) {
	if err := f.note(by); err != nil {
		return api.AppPassword{}, err
	}
	return api.AppPassword{Name: name, BindDN: "cn=helpdesk,ou=apps,dc=example,dc=org", Password: ctlAppSecret}, nil
}

func (f *fakeConsole) ExportApp(name string) (api.AppExport, error) {
	return api.AppExport{Name: name, TOML: "[profile." + name + "]\ntitle = \"Help desk\"\n"}, nil
}

func (f *fakeConsole) AdminLink(_ context.Context, account, by string) (api.UserLink, error) {
	if err := f.note(by); err != nil {
		return api.UserLink{}, err
	}
	if account == "nobody" {
		return api.UserLink{}, fmt.Errorf("administrator %q: %w", account, api.ErrNotFound)
	}
	return api.UserLink{Account: account, Code: ctlLinkCode, Purpose: "console", Expires: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}, nil
}

func (f *fakeConsole) AdminLinkRevoke(_ context.Context, _, by string) error { return f.note(by) }

func newConsoleAPI(t *testing.T) (*realAPI, *fakeConsole) {
	t.Helper()
	f := &fakeConsole{}
	r := newRealAPIWith(t, func(o *api.Options) { o.Apps, o.AdminLinks = f, f })
	return r, f
}

// TestAppCommands: aldapctl app add, set, password, delete and export over
// the IPC socket and over TCP; every change asks first; app set sends the
// values given only; the refusal of the core reaches the administrator.
func TestAppCommands(t *testing.T) {
	r, f := newConsoleAPI(t)
	for name, conn := range r.conns(t) {
		t.Run(name, func(t *testing.T) {
			run := func(want int, args ...string) cliResult {
				t.Helper()
				res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
				if res.code != want {
					t.Fatalf("%v: exit %d (want %d) %+v", args, res.code, want, res)
				}
				return res
			}
			add := []string{"app", "add", "helpdesk", "--title", "Help desk", "--listen", "127.0.0.1:3890", "--base", "OU=Office,DC=example,DC=org",
				"--attrs", "cn, mail,,displayName", "--bind-dn", "cn=helpdesk,ou=apps,dc=example,dc=org", "--second-factor", "on", "--data-location", "JP", "--transfer-basis", "contract 7"}
			if res := run(exitAborted, add...); strings.Contains(res.stdout+res.stderr, ctlAppSecret) {
				t.Fatalf("not confirmed: %+v", res)
			}
			res := run(0, append(add, "--yes")...)
			if !strings.Contains(res.stdout, "technical password: "+ctlAppSecret+"\n") || strings.Contains(res.stderr, ctlAppSecret) {
				t.Fatalf("add: %+v", res)
			}
			f.mu.Lock()
			got := f.created[len(f.created)-1]
			f.mu.Unlock()
			if got.Name != "helpdesk" || got.Title != "Help desk" || strings.Join(got.Attrs, ",") != "cn,mail,displayName" || !got.SecondFactor || got.Group != "" || got.DataLocation != "JP" || got.TransferBasis != "contract 7" {
				t.Errorf("create request %+v", got)
			}
			if res := run(exitUsage, "app", "add", "x", "--title", "X", "--yes"); !strings.Contains(res.stderr, "--listen, --base, --attrs, --bind-dn required") {
				t.Errorf("add without values: %+v", res)
			}
			if res := run(exitUsage, append(add, "--second-factor", "yes", "--yes")...); !strings.Contains(res.stderr, "on or off") {
				t.Errorf("add with --second-factor yes: %+v", res)
			}

			run(0, "app", "set", "helpdesk", "--title", "Service desk", "--group", "", "--app-password-max-age", "2160h", "--yes")
			f.mu.Lock()
			p := f.patches["helpdesk"]
			f.mu.Unlock()
			if p.Title == nil || *p.Title != "Service desk" || p.Group == nil || *p.Group != "" || p.AppPasswordMaxAgeS == nil || *p.AppPasswordMaxAgeS != 2160*3600 ||
				p.Listen != nil || p.Base != nil || p.Attrs != nil || p.SecondFactor != nil || p.Reset {
				t.Errorf("set request %+v", p)
			}
			run(0, "app", "set", "wiki", "--inactive-after", "2160h", "--inactive-warning", "off", "--inactive-restore", "admin", "--yes")
			f.mu.Lock()
			p = f.patches["wiki"]
			f.mu.Unlock()
			if p.InactiveAfter == nil || *p.InactiveAfter != "2160h" || p.InactiveWarning == nil || *p.InactiveWarning != "off" ||
				p.InactiveRestore == nil || *p.InactiveRestore != "admin" || p.Title != nil || p.AppPasswordMaxAgeS != nil {
				t.Errorf("set request of the lock for inactivity %+v", p)
			}
			run(0, "app", "set", "wiki", "--inactive-after", "", "--yes")
			f.mu.Lock()
			p = f.patches["wiki"]
			f.mu.Unlock()
			if p.InactiveAfter == nil || *p.InactiveAfter != "" || p.InactiveWarning != nil || p.InactiveRestore != nil {
				t.Errorf("an empty --inactive-after: %+v", p)
			}
			if res := run(exitUsage, "app", "set", "wiki", "--inactive-restore", "user", "--yes"); !strings.Contains(res.stderr, "--inactive-restore: self or admin") {
				t.Errorf("--inactive-restore user: %+v", res)
			}
			run(0, "app", "set", "wiki", "--reset", "--yes")
			if f.patches["wiki"] != (api.AppPatch{Reset: true}) {
				t.Errorf("reset request %+v", f.patches["wiki"])
			}
			if res := run(exitUsage, "app", "set", "helpdesk", "--yes"); !strings.Contains(res.stderr, "give a value to change") {
				t.Errorf("set without a value: %+v", res)
			}
			if res := run(exitError, "app", "set", "nothing", "--title", "X", "--yes"); !strings.Contains(res.stderr, "not_found") {
				t.Errorf("set of an unknown application: %+v", res)
			}

			res = run(0, "app", "password", "helpdesk", "--yes")
			if strings.Count(res.stdout, ctlAppSecret) != 1 || strings.Contains(res.stderr, ctlAppSecret) {
				t.Fatalf("password: %+v", res)
			}
			if res := run(0, "app", "export", "helpdesk"); res.stdout != "[profile.helpdesk]\ntitle = \"Help desk\"\n" {
				t.Errorf("export: %+v", res)
			}
			out := filepath.Join(t.TempDir(), "helpdesk.toml")
			run(0, "app", "export", "helpdesk", "--out", out)
			if b, err := os.ReadFile(out); err != nil || !strings.HasPrefix(string(b), "[profile.helpdesk]") {
				t.Errorf("export --out: %q %v", b, err)
			}
			if fi, err := os.Stat(out); err == nil && fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
				t.Errorf("export --out: mode %v", fi.Mode().Perm())
			}
			run(exitError, "app", "export", "helpdesk", "--out", out)
			run(exitAborted, "app", "delete", "helpdesk")
			if res := run(0, "app", "delete", "helpdesk", "--yes"); res.stdout != "application helpdesk deleted\n" {
				t.Errorf("delete: %+v", res)
			}

			// The refusal of the core names the key of the file.
			f.mu.Lock()
			f.refuse = fmt.Errorf("%w: [web.admin] console_read_only = true", api.ErrNotAllowed)
			f.mu.Unlock()
			for _, args := range [][]string{add, {"app", "set", "helpdesk", "--title", "X"}, {"app", "password", "helpdesk"}, {"app", "delete", "helpdesk"}} {
				res := run(exitError, append(append([]string{}, args...), "--yes")...)
				if !strings.Contains(res.stderr, "not_allowed") || !strings.Contains(res.stderr, "console_read_only = true") {
					t.Errorf("%v with console_read_only: %+v", args, res)
				}
			}
			f.mu.Lock()
			f.refuse = nil
			f.mu.Unlock()
		})
	}
	// The core names the caller: the IPC socket or the token.
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := map[string]bool{}
	for _, by := range f.by {
		seen[by] = true
	}
	if !seen["ops"] || (r.socket != "" && !seen["ipc"]) || len(seen) > 2 {
		t.Errorf("callers %v", seen)
	}
}

// TestAdminLinkCommands is TESTING.md 264 in the CLI: admin link and
// link-revoke work over the IPC socket only; the code is printed once,
// with how to use it on the link page of the console; over TCP the CLI
// refuses before a call, and the core refuses an admin token itself.
func TestAdminLinkCommands(t *testing.T) {
	r, f := newConsoleAPI(t)
	tcp := []string{"--url", r.url, "--token-file", tokenFile(t)}
	for _, cmd := range [][]string{{"admin", "link", "alice"}, {"admin", "link-revoke", "alice"}} {
		res := runApp(t, "", false, append(append(append([]string{}, tcp...), cmd...), "--yes")...)
		if res.code != exitUsage || !strings.Contains(res.stderr, "IPC socket only") {
			t.Errorf("%v over TCP: %+v", cmd, res)
		}
	}
	c, err := newClient(connOpts{url: r.url, tokenFile: tokenFile(t), timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AdminLink(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "ipc_only") {
		t.Errorf("the core over TCP with an admin token: %v", err)
	}
	if err := c.AdminLinkRevoke(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "ipc_only") {
		t.Errorf("revoke over TCP with an admin token: %v", err)
	}
	if len(f.by) != 0 {
		t.Fatalf("a call over TCP reached the core: %v", f.by)
	}
	if r.socket == "" {
		t.Skip("no IPC socket on this platform in the test")
	}
	ipc := []string{"--socket", r.socket}
	run := func(want int, args ...string) cliResult {
		t.Helper()
		res := runApp(t, "", false, append(append([]string{}, ipc...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d) %+v", args, res.code, want, res)
		}
		return res
	}
	if res := run(exitAborted, "admin", "link", "alice"); strings.Contains(res.stdout+res.stderr, ctlLinkCode) {
		t.Fatalf("not confirmed: %+v", res)
	}
	res := run(0, "admin", "link", "alice", "--yes")
	want := "code for alice: " + ctlLinkCode + "\nvalid until 2026-12-20T12:00:00Z, for one use; it is not shown again\n" +
		"give it to alice: open <address of the admin console>/connect#" + ctlLinkCode + ",\n" +
		"or open /connect of the admin console and enter the user name alice and the code\n"
	if res.stdout != want || strings.Contains(res.stderr, ctlLinkCode) {
		t.Errorf("link:\n%s\nwant:\n%s\nstderr %s", res.stdout, want, res.stderr)
	}
	if res := run(exitError, "admin", "link", "nobody", "--yes"); !strings.Contains(res.stderr, "nobody has no role in the admin console") {
		t.Errorf("link of an account without a role: %+v", res)
	}
	if res := run(0, "admin", "link-revoke", "alice", "--yes"); res.stdout != "console link of alice revoked\n" {
		t.Errorf("revoke: %+v", res)
	}
	for _, by := range f.by {
		if by != "ipc" {
			t.Errorf("caller %q, want ipc", by)
		}
	}
}

// TestNoSecretsInOutput_ConsoleApps: the technical password and the code
// of a link are printed once on standard output and are in no event of
// the core.
func TestNoSecretsInOutput_ConsoleApps(t *testing.T) {
	r, _ := newConsoleAPI(t)
	for name, conn := range r.conns(t) {
		t.Run(name, func(t *testing.T) {
			for _, args := range [][]string{
				{"app", "add", "helpdesk", "--title", "Help desk", "--listen", "127.0.0.1:3890", "--base", "DC=example,DC=org", "--attrs", "cn", "--bind-dn", "cn=h,dc=example,dc=org", "--yes"},
				{"app", "password", "helpdesk", "--yes"},
			} {
				res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
				if res.code != 0 || strings.Count(res.stdout, ctlAppSecret) != 1 || strings.Contains(res.stderr, ctlAppSecret) {
					t.Fatalf("%v: %+v", args, res)
				}
			}
			if name == "ipc" {
				res := runApp(t, "", false, append(append([]string{}, conn...), "admin", "link", "alice", "--yes")...)
				if res.code != 0 || strings.Count(res.stdout, ctlLinkCode) != 2 || strings.Contains(res.stderr, ctlLinkCode) {
					t.Fatalf("admin link: %+v", res)
				}
			}
		})
	}
	r.bus.Flush()
	calls := 0
	for _, rec := range r.bus.Since(0, 0) {
		raw := string(rec.JSON())
		if strings.Contains(raw, ctlAppSecret) || strings.Contains(raw, ctlLinkCode) || strings.Contains(raw, testToken) {
			t.Fatalf("a secret in an event: %s", raw)
		}
		if rec.Event == events.APICall {
			calls++
		}
	}
	if calls == 0 {
		t.Error("no api_call events")
	}
}
