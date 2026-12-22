package main

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
)

// cliApprovals are the requests to confirm a sign-in behind the real API
// of the tests. The CLI has no call of a trusted system, so those stay
// without an implementation.
type cliApprovals struct {
	api.TrustedSystems

	mu   sync.Mutex
	list []api.Approval
}

// ApprovalsChanged: no change wakes a call, and the CLI waits for none.
func (*cliApprovals) ApprovalsChanged() <-chan struct{} { return nil }

func (f *cliApprovals) Approvals() []api.Approval {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.list)
}

func (f *cliApprovals) ApprovalCancel(id string) (api.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.list, func(a api.Approval) bool { return a.ID == id })
	if i < 0 {
		return api.Approval{}, fmt.Errorf("request: %w", api.ErrNotFound)
	}
	a := f.list[i]
	f.list = slices.Delete(f.list, i, i+1)
	return a, nil
}

// TestApproval_Commands: aldapctl lists the sign-ins that wait for their
// person and cancels them; there is no command that approves one, not even
// over the IPC socket (SPEC §36.3, §29.9, TESTING 313).
func TestApproval_Commands(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	at := time.Now().UTC().Truncate(time.Second)
	f := &cliApprovals{list: []api.Approval{{ID: id, Account: "o.koval", Profile: "chat", ClientIP: "198.51.100.7", Requested: at, Expires: at.Add(time.Hour)}}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Approvals = f })
	conn := r.conns(t)["ipc"]
	run := func(code int, args ...string) string {
		t.Helper()
		out := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if out.code != code {
			t.Fatalf("%v: exit %d, want %d\n%s%s", args, out.code, code, out.stdout, out.stderr)
		}
		return out.stdout + out.stderr
	}
	out := run(0, "approval", "list")
	if row := settingRowOf(out, id); !strings.HasPrefix(row, "o.koval chat 198.51.100.7 ") {
		t.Errorf("list:\n%s", out)
	}
	if out = run(0, "approval", "list", "--json"); !strings.Contains(out, `"id": "`+id+`"`) || !strings.Contains(out, `"client_ip": "198.51.100.7"`) {
		t.Errorf("--json:\n%s", out)
	}
	for _, word := range []string{"approve", "accept", "confirm", "decide"} {
		run(exitUsage, "approval", word, id)
	}
	if len(f.Approvals()) != 1 {
		t.Fatal("a command that does not exist ended the request")
	}
	if out = run(0, "approval", "cancel", id, "--yes"); !strings.Contains(out, "the sign-in is refused") {
		t.Errorf("cancel:\n%s", out)
	}
	if out = run(exitError, "approval", "cancel", id, "--yes"); !strings.Contains(out, "it was answered, its term ended, or the id is mistyped") {
		t.Errorf("the second cancel:\n%s", out)
	}
	if out = run(0, "approval", "list"); !strings.Contains(out, "no requests") {
		t.Errorf("an empty list:\n%s", out)
	}
}
