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

// ctlRequestCode is the code of the request the fake core knows.
const ctlRequestCode = "ABCD2345"

// fakeServerRequests answers the requests of the admin console as the
// web API of the daemon does.
type fakeServerRequests struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeServerRequests) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeServerRequests) view(full bool) api.ServerRequest {
	v := api.ServerRequest{Prefix: "AB", Kind: api.RequestSession, State: api.RequestPending, Account: "alice", Role: "admin", ClientIP: "198.51.100.7",
		SignedIn: fixedNow.Add(-time.Hour), Created: fixedNow.Add(-time.Minute), Expires: fixedNow.Add(9 * time.Minute)}
	if full {
		v.Code = ctlRequestCode
	}
	return v
}

func (f *fakeServerRequests) known(code string) error {
	if code != ctlRequestCode {
		return fmt.Errorf("request: %w", api.ErrNotFound)
	}
	return nil
}

func (f *fakeServerRequests) ServerRequests() []api.ServerRequest {
	f.note("list")
	return []api.ServerRequest{f.view(false)}
}

func (f *fakeServerRequests) ServerRequest(code string) (api.ServerRequest, error) {
	f.note("show " + code)
	return f.view(true), f.known(code)
}

func (f *fakeServerRequests) ApproveRequest(code string, d time.Duration, by string) (api.ServerRequest, error) {
	f.note(fmt.Sprintf("approve %s %s %s", code, d, by))
	if err := f.known(code); err != nil {
		return api.ServerRequest{}, err
	}
	v := f.view(true)
	until := fixedNow.Add(d)
	if d == 0 {
		until = fixedNow.Add(time.Hour)
	}
	v.State, v.Until = api.RequestApproved, &until
	return v, nil
}

func (f *fakeServerRequests) RejectRequest(code, by string) error {
	f.note("reject " + code + " " + by)
	return f.known(code)
}

func (f *fakeServerRequests) RevokePermit(code, by string) error {
	f.note("revoke " + code + " " + by)
	return f.known(code)
}

func (f *fakeServerRequests) RevokeAll(by string) int {
	f.note("revoke-all " + by)
	return 2
}

// TestRequestCommands is TESTING.md 267 and 268 in the CLI: the commands
// work over the IPC socket only; the list shows two characters of a code;
// approve needs the full code, shows the request and asks first.
func TestRequestCommands(t *testing.T) {
	f := &fakeServerRequests{}
	r := newRealAPIWith(t, func(o *api.Options) { o.Requests = f })
	tcp := []string{"--url", r.url, "--token-file", tokenFile(t)}
	for _, cmd := range [][]string{{"request", "list"}, {"request", "show", ctlRequestCode}, {"request", "approve", ctlRequestCode, "--yes"},
		{"request", "reject", ctlRequestCode, "--yes"}, {"request", "revoke", ctlRequestCode, "--yes"}, {"request", "revoke", "--all", "--yes"}} {
		res := runApp(t, "", false, append(append([]string{}, tcp...), cmd...)...)
		if res.code != exitUsage || !strings.Contains(res.stderr, "IPC socket only") {
			t.Errorf("%v over TCP: %+v", cmd, res)
		}
	}
	c, err := newClient(connOpts{url: r.url, tokenFile: tokenFile(t), timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApproveRequest(context.Background(), ctlRequestCode, 0); err == nil || !strings.Contains(err.Error(), "ipc_only") {
		t.Errorf("the core over TCP with an admin token: %v", err)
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
		return res
	}
	res := run(0, "request", "list")
	if !strings.Contains(res.stdout, "AB…") || strings.Contains(res.stdout, ctlRequestCode) || !strings.Contains(res.stdout, "198.51.100.7") || !strings.Contains(res.stdout, "alice") {
		t.Errorf("list: %q", res.stdout)
	}
	for _, short := range []string{"AB", "ABCD234", "ABCD23456"} {
		if res := run(exitUsage, "request", "approve", short, "--yes"); !strings.Contains(res.stderr, "full code of 8 characters") {
			t.Errorf("approve %s: %+v", short, res)
		}
	}
	res = run(0, "request", "show", "abcd-2345")
	for _, want := range []string{"request " + ctlRequestCode + ": pending", "account:    alice (admin)", "address:    198.51.100.7", "level 3 of the admin console"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("show lacks %q: %s", want, res.stdout)
		}
	}
	if res := run(exitAborted, "request", "approve", ctlRequestCode); !strings.Contains(res.stdout, "address:    198.51.100.7") {
		t.Errorf("approve without a confirmation does not show the request: %+v", res)
	}
	if res := run(exitUsage, "request", "approve", ctlRequestCode, "--for", "30s", "--yes"); !strings.Contains(res.stderr, "--for is at least 1m") {
		t.Errorf("--for 30s: %+v", res)
	}
	if res := run(0, "request", "approve", ctlRequestCode, "--for", "30m", "--yes"); !strings.Contains(res.stdout, "approved: the permission of alice lasts until") {
		t.Errorf("approve: %+v", res)
	}
	if res := run(exitError, "request", "approve", "ZZZZ2345", "--yes"); !strings.Contains(res.stderr, "no request with the code ZZZZ2345") {
		t.Errorf("unknown code: %+v", res)
	}
	if res := run(0, "request", "reject", ctlRequestCode, "--yes"); res.stdout != "request "+ctlRequestCode+" rejected\n" {
		t.Errorf("reject: %+v", res)
	}
	if res := run(0, "request", "revoke", ctlRequestCode, "--yes"); res.stdout != "permission of request "+ctlRequestCode+" ended\n" {
		t.Errorf("revoke: %+v", res)
	}
	run(exitUsage, "request", "revoke", ctlRequestCode, "--all", "--yes")
	run(exitUsage, "request", "revoke", "--yes")
	if res := run(0, "request", "revoke", "--all", "--yes"); res.stdout != "2 permissions and requests ended\n" {
		t.Errorf("revoke --all: %+v", res)
	}
	want := []string{"list", "show " + ctlRequestCode, "show " + ctlRequestCode, "show " + ctlRequestCode, "approve " + ctlRequestCode + " 30m0s ipc",
		"show ZZZZ2345", "reject " + ctlRequestCode + " ipc", "revoke " + ctlRequestCode + " ipc", "revoke-all ipc"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Errorf("calls:\n%v\nwant\n%v", f.calls, want)
	}
}
