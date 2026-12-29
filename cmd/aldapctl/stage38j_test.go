package main

import (
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
)

// TestConsoleReset_NamesRecipients is TESTING.md 643 in the CLI: the
// recipients of data a reset closes are named in the question it asks, and
// nothing is reset without the answer of a person: --yes is none.
func TestConsoleReset_NamesRecipients(t *testing.T) {
	f := &fakeDrafts{values: []api.ConsoleValue{{Key: "events.syslog.data_location"}, {Key: "profile.crm.data_location"}},
		closes: []api.ResetCloses{{Kind: "events", Name: "syslog", Problem: "no_place", Key: "events.syslog.data_location"},
			{Kind: "app", Name: "crm", Problem: "no_place", Key: "profile.crm.data_location"}}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Drafts = f })
	if r.socket == "" {
		t.Skip("no IPC socket on this platform in the test")
	}
	cmd := []string{"--socket", r.socket, "console", "reset", "--all"}
	named := func(res cliResult) bool {
		return strings.Contains(res.stderr, "2 recipients of data get none after it") &&
			strings.Contains(res.stderr, "receiver of events syslog: events.syslog.data_location\n") && strings.Contains(res.stderr, "application crm: profile.crm.data_location\n")
	}
	for _, tt := range []struct {
		name, stdin string
		interactive bool
		args        []string
		done        bool
	}{
		{"no terminal", "", false, nil, false},
		{"no terminal, --yes", "", false, []string{"--yes"}, false},
		{"no", "n\n", true, nil, false},
		{"--yes answers nothing", "\n", true, []string{"--yes"}, false},
		{"yes", "y\n", true, nil, true},
	} {
		f.calls = nil
		res := runApp(t, tt.stdin, tt.interactive, slices.Concat(cmd, tt.args)...)
		if !named(res) {
			t.Errorf("%s: the recipients are not named: %+v", tt.name, res)
		}
		if tt.done {
			if res.code != 0 || !slices.Equal(f.calls, []string{"reset [] true ipc"}) {
				t.Errorf("%s: %+v, calls %v", tt.name, res, f.calls)
			}
			continue
		}
		if res.code != exitAborted || len(f.calls) != 0 {
			t.Errorf("%s: %+v, calls %v", tt.name, res, f.calls)
		}
	}
}
