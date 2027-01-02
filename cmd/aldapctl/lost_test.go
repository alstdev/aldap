package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
)

// realLost is the controller of the accounts that lost their role.
type realLost struct {
	lost  []api.LostAdmin
	calls []string
	err   error
}

func (r *realLost) Admins() ([]api.Admin, error)         { return nil, nil }
func (r *realLost) LostAdmins() ([]api.LostAdmin, error) { return r.lost, nil }

func (r *realLost) ConfirmLost(_ context.Context, keys []string, by string) ([]string, error) {
	r.calls = append(r.calls, fmt.Sprintf("%v %s", keys, by))
	return []string{"name of " + keys[0]}, r.err
}

// TestAdminsConfirmLoss_RealAPI is TESTING 683: the command finds who waits,
// shows it, asks, and confirms exactly that against the real API.
func TestAdminsConfirmLoss_RealAPI(t *testing.T) {
	since := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	lost := &realLost{lost: []api.LostAdmin{
		{Account: "jdoe", Key: "k-1", Role: "admin", Group: "cn=admins", Waiting: true, Since: since},
		{Account: "twin", Key: "k-2", Role: "viewer", Waiting: true, Since: since}, {Account: "twin", Key: "k-3", Role: "viewer", Waiting: true, Since: since},
		{Account: "gone", Key: "k-4", Role: "viewer", State: api.LostGone, Since: since},
	}}
	r := newRealAPIWith(t, func(o *api.Options) { o.Admins = lost })
	for name, conn := range r.conns(t) {
		t.Run(name, func(t *testing.T) {
			run := func(stdin string, want int, args ...string) string {
				t.Helper()
				res := runApp(t, stdin, stdin != "", append(append([]string{}, conn...), args...)...)
				if res.code != want {
					t.Fatalf("%v: exit %d (want %d)\n%s%s", args, res.code, want, res.stdout, res.stderr)
				}
				return res.stdout + res.stderr
			}
			if out := run("", 0, "admins", "lost"); strings.Count(out, "waits for a confirmation") != 3 || strings.Contains(out, "k-1") {
				t.Errorf("the list:\n%s", out)
			}
			for _, tc := range []struct {
				name, call string
				args       []string
			}{
				{"by the name", "[k-1]", []string{"JDOE"}},
				{"by the key", "[k-3]", []string{"k-3"}},
				{"several, one twice", "[k-1 k-2]", []string{"jdoe", "k-2", "k-1"}},
			} {
				lost.calls = nil
				out := run("", 0, append([]string{"admins", "confirm-loss", "--yes"}, tc.args...)...)
				if len(lost.calls) != 1 || !strings.HasPrefix(lost.calls[0], tc.call+" ") || !strings.Contains(out, "confirmed: name of ") {
					t.Errorf("%s: %v\n%s", tc.name, lost.calls, out)
				}
			}
			lost.calls = nil
			for _, tc := range []struct {
				name, stdin string
				args        []string
				code        int
				want        string
			}{
				{"no confirmation", "", []string{"jdoe"}, exitAborted, "not confirmed"},
				{"refused", "n\n", []string{"jdoe"}, exitAborted, ""},
				{"two accounts of a name", "", []string{"twin", "--yes"}, exitUsage, "2 accounts named twin wait"},
				{"lost for good", "", []string{"gone", "--yes"}, exitUsage, "gone does not wait"},
				{"nobody", "", []string{"jdoe", "nobody", "--yes"}, exitUsage, "nobody does not wait"},
				{"no name", "", []string{"--yes"}, exitUsage, ""},
			} {
				if out := run(tc.stdin, tc.code, append([]string{"admins", "confirm-loss"}, tc.args...)...); !strings.Contains(out, tc.want) {
					t.Errorf("%s:\n%s", tc.name, out)
				}
			}
			if len(lost.calls) != 0 {
				t.Errorf("a refused command confirmed: %v", lost.calls)
			}
			lost.err = api.ErrLossKnown
			if out := run("", exitError, "admins", "confirm-loss", "jdoe", "--yes"); !strings.Contains(out, "not_waiting") {
				t.Errorf("confirmed by another meanwhile:\n%s", out)
			}
			lost.err = nil
		})
	}
}
