package main

import (
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
)

// audit38Requests is one request of an account whose name in the directory
// has control characters.
type audit38Requests struct {
	*fakeServerRequests
	diff *api.ChangeDiff
}

func (f audit38Requests) ServerRequest(code string) (api.ServerRequest, error) {
	v, err := f.fakeServerRequests.ServerRequest(code)
	v.Account = "CN=eve\r\x1b[2KApprove request ABCD2345 of alice,DC=example,DC=org"
	if f.diff != nil {
		v.Kind, v.Diff = api.RequestChange, f.diff
	}
	return v, err
}

// TestAudit38_ControlCharacters: a name of the directory does not write
// control characters to the terminal, the question included.
func TestAudit38_ControlCharacters(t *testing.T) {
	r := newRealAPIWith(t, func(o *api.Options) { o.Requests = audit38Requests{fakeServerRequests: &fakeServerRequests{}} })
	res := runApp(t, "n\n", true, "--socket", r.socket, "request", "approve", ctlRequestCode)
	if strings.ContainsAny(res.stdout+res.stderr, "\x1b\r") || !strings.Contains(res.stderr, "CN=eve") {
		t.Errorf("stdout %q, stderr %q", res.stdout, res.stderr)
	}
}

// TestAudit38_ShownDifference: the person sees how many changes are
// critical first, the marks before the values, and every replaced secret
// of a list by its name.
func TestAudit38_ShownDifference(t *testing.T) {
	diff := &api.ChangeDiff{Critical: 1, Changes: []api.ChangeEntry{
		{Key: "server.shutdown_timeout", From: `"5s"`, To: `"7s"`, Origin: config.OriginFile},
		{Key: "api.token", From: `[{"name":"mon","token":"***"}]`, To: `[{"name":"mon","token":"***"}]`, Secrets: true, Critical: true, Origin: config.OriginFile,
			Items: []config.ItemDiff{{Item: "mon", State: config.DiffChanged, Keys: []config.ItemKeyDiff{{Key: "token", Secret: config.DiffReplaced}}},
				{Item: "old", State: config.DiffRemoved, Keys: []config.ItemKeyDiff{{Key: "scopes", From: `["admin"]`}}},
				{Item: "new", State: config.DiffAdded, Keys: []config.ItemKeyDiff{{Key: "scopes", To: `["status:read"]`}}}}}}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Requests = audit38Requests{&fakeServerRequests{}, diff} })
	res := runApp(t, "", true, "--socket", r.socket, "request", "show", ctlRequestCode)
	for _, want := range []string{"critical:   1 of 2 changes\n", "  [critical] api.token: a list", "    changed: mon\n      token: secret, replaced\n",
		"    removed: old\n      scopes: ", "    added: new\n"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("no %q in:\n%s", want, res.stdout)
		}
	}
	if strings.Index(res.stdout, "critical:") > strings.Index(res.stdout, "difference:") {
		t.Errorf("the number of critical changes is not first:\n%s", res.stdout)
	}
}

// TestAudit38_ShownPermission: a request for the permission lists what it
// lets the session see and do.
func TestAudit38_ShownPermission(t *testing.T) {
	r := newRealAPIWith(t, func(o *api.Options) { o.Requests = &fakeServerRequests{} })
	res := runApp(t, "", true, "--socket", r.socket, "request", "show", ctlRequestCode)
	for _, want := range []string{"trap accounts", "not critical", "recordings", "diagnostics", "unlock the store"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("no %q in:\n%s", want, res.stdout)
		}
	}
}
