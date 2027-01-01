package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
)

// ctlDraftSecret is a value of a secret the fake core holds in a draft:
// it never reaches the output of the CLI.
const ctlDraftSecret = "draft-secret-Qx7vR2mK9pLw"

// fakeDrafts answers the drafts and the values of the console as the
// daemon does: the values of secrets stay out of every answer.
type fakeDrafts struct {
	mu     sync.Mutex
	calls  []string
	values []api.ConsoleValue
	closes []api.ResetCloses
}

func (f *fakeDrafts) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeDrafts) view() api.DraftView {
	started, changed := fixedNow.Add(-time.Hour), fixedNow.Add(-time.Minute)
	return api.DraftView{Exists: true, Account: "acct-1", Name: "alice", Changes: 3, Started: &started, Changed: &changed, Digest: "d1",
		Critical: true, Entries: []api.DraftEntry{
			{Key: "server.log_level", Type: "string", Value: `"debug"`, Current: `"info"`, Origin: "file"},
			{Key: "notify.channels.ops.token", Type: "secret", Secret: true, Critical: true},
			{Key: "server.timeout", Type: "duration", Remove: true, Current: `"30s"`, Origin: "console", Restart: true},
		}}
}

func (f *fakeDrafts) DraftList() ([]api.DraftView, error) {
	f.note("list")
	d := f.view()
	d.Entries = nil
	return []api.DraftView{d}, nil
}

func (f *fakeDrafts) DraftShow(account string) (api.DraftView, error) {
	f.note("show " + account)
	if account != "alice" && account != "acct-1" {
		return api.DraftView{}, fmt.Errorf("draft: %w", api.ErrNotFound)
	}
	return f.view(), nil
}

func (f *fakeDrafts) DraftDelete(account, by string) error {
	f.note("delete " + account + " " + by)
	return nil
}

func (f *fakeDrafts) ConsoleValues() ([]api.ConsoleValue, error) {
	f.note("values")
	return f.values, nil
}

func (f *fakeDrafts) ResetConsoleValues(req api.ResetRequest, by string) (api.ResetResult, error) {
	out := api.ResetResult{Keys: req.Keys}
	if req.All {
		for _, v := range f.values {
			out.Keys = append(out.Keys, v.Key)
		}
	}
	if req.Check {
		out.Closes, out.Confirm = f.closes, "the list"
		return out, nil
	}
	f.note(fmt.Sprintf("reset %v %v %s", req.Keys, req.All, by))
	if len(f.closes) > 0 && req.Confirm != "the list" {
		return api.ResetResult{}, &api.ResetConfirmError{Check: out}
	}
	return out, nil
}

// TestDraftCommands is TESTING.md 268 and 286 in the CLI: the commands of
// the drafts and of the values of the console work over the IPC socket
// only, never show the value of a secret and ask before they change
// anything.
func TestDraftCommands(t *testing.T) {
	f := &fakeDrafts{values: []api.ConsoleValue{
		{Key: "server.log_level", Value: `"debug"`, Changed: fixedNow.Add(-time.Hour), By: "alice", Applies: true, Given: "file"},
		{Key: "notify.channels.ops.token", Secret: true, Changed: fixedNow.Add(-time.Hour), By: "alice"},
	}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Drafts = f })
	tcp := []string{"--url", r.url, "--token-file", tokenFile(t)}
	for _, cmd := range [][]string{{"draft", "list"}, {"draft", "show", "alice"}, {"draft", "delete", "alice", "--yes"},
		{"console", "values"}, {"console", "reset", "server.log_level", "--yes"}, {"console", "reset", "--all", "--yes"}, {"config", "changes"}} {
		res := runApp(t, "", false, append(append([]string{}, tcp...), cmd...)...)
		if res.code != exitUsage || !strings.Contains(res.stderr, "IPC socket only") {
			t.Errorf("%v over TCP: %+v", cmd, res)
		}
	}
	c, err := newClient(connOpts{url: r.url, tokenFile: tokenFile(t), timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Draft(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "ipc_only") {
		t.Errorf("the core over TCP with an admin token: %v", err)
	}
	if _, err := c.ResetConsoleValues(context.Background(), resetRequest{All: true}); err == nil || !strings.Contains(err.Error(), "ipc_only") {
		t.Errorf("reset over TCP with an admin token: %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("a call over TCP reached the core: %v", f.calls)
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
		if strings.Contains(res.stdout+res.stderr, ctlDraftSecret) {
			t.Fatalf("%v shows the value of a secret: %+v", args, res)
		}
		return res
	}
	res := run(0, "draft", "list")
	for _, want := range []string{"ACCOUNT", "alice", "acct-1", "3"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("list lacks %q: %s", want, res.stdout)
		}
	}
	res = run(0, "draft", "show", "alice")
	for _, want := range []string{"draft of alice (acct-1): 3 changes", "server.log_level", `"info"`, `"debug"`,
		"(secret)", "(replaced)", "critical", "(value of the file)", "after a restart"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("show lacks %q: %s", want, res.stdout)
		}
	}
	if res := run(exitError, "draft", "show", "bob"); res.stderr == "" {
		t.Errorf("show of an unknown account: %+v", res)
	}
	if res := run(exitAborted, "draft", "delete", "alice"); !strings.Contains(res.stderr+res.stdout, "delete the draft of alice with 3 changes") {
		t.Errorf("delete without a confirmation: %+v", res)
	}
	if res := run(0, "draft", "delete", "alice", "--yes"); res.stdout != "draft of alice deleted\n" {
		t.Errorf("delete: %+v", res)
	}
	res = run(0, "console", "values")
	if !strings.Contains(res.stdout, `"debug"`) || !strings.Contains(res.stdout, "(secret)") || !strings.Contains(res.stdout, "no") ||
		!strings.Contains(res.stdout, "ALSO SET IN") || strings.Count(res.stdout, "configuration file") != 1 {
		t.Errorf("values: %s", res.stdout)
	}
	run(exitUsage, "console", "reset", "--yes")
	run(exitUsage, "console", "reset", "server.log_level", "--all", "--yes")
	run(exitAborted, "console", "reset", "server.log_level")
	if res := run(0, "console", "reset", "server.log_level", "--yes"); res.stdout != "server.log_level: the value of the configuration file applies\n" {
		t.Errorf("reset: %+v", res)
	}
	if res := run(0, "console", "reset", "--all", "--yes"); strings.Count(res.stdout, "the value of the configuration file applies") != 2 {
		t.Errorf("reset --all: %+v", res)
	}
	want := []string{"list", "show alice", "show bob", "show alice", "show alice", "delete acct-1 ipc", "values",
		"reset [server.log_level] false ipc", "reset [] true ipc"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Errorf("calls:\n%v\nwant\n%v", f.calls, want)
	}
}

// TestSafeValue: a value the file writes in quotes keeps them as they are;
// whatever could move the cursor is quoted like every other field.
func TestSafeValue(t *testing.T) {
	for in, want := range map[string]string{
		`"Example Org (panel)"`: `"Example Org (panel)"`, `"48h0m0s"`: `"48h0m0s"`, `12`: `12`,
		`["a", "b"]`: `["a", "b"]`, `a b`: `"a b"`, "\"a\x1b[2J\"": `"\"a\x1b[2J\""`, `"`: `"`, "": "",
	} {
		if got := safeValue(in); got != want {
			t.Errorf("safeValue(%q) = %s, want %s", in, got, want)
		}
	}
}

// TestDraftCommands_JSON is the JSON output of the drafts: a secret has no
// value there either.
func TestDraftCommands_JSON(t *testing.T) {
	f := &fakeDrafts{values: []api.ConsoleValue{{Key: "notify.channels.ops.token", Secret: true, Changed: fixedNow, By: "alice", Applies: true}}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Drafts = f })
	if r.socket == "" {
		t.Skip("no IPC socket on this platform in the test")
	}
	for _, cmd := range [][]string{{"draft", "show", "alice"}, {"draft", "list"}, {"console", "values"}} {
		res := runApp(t, "", false, append([]string{"--socket", r.socket, "--json"}, cmd...)...)
		if res.code != 0 || !strings.HasPrefix(strings.TrimSpace(res.stdout), "[") && !strings.HasPrefix(strings.TrimSpace(res.stdout), "{") {
			t.Errorf("%v: %+v", cmd, res)
		}
		if strings.Contains(res.stdout, ctlDraftSecret) {
			t.Errorf("%v shows the value of a secret: %s", cmd, res.stdout)
		}
	}
}
