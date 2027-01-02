package main

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
)

// realNames is the controller of the accounts that wait.
type realNames struct {
	names []api.HeldName
	calls []string
	// gone are the keys another administrator decided about meanwhile.
	gone []string
}

func (r *realNames) HeldNames() ([]api.HeldName, error) { return r.names, nil }

func (r *realNames) DecideNames(_ context.Context, d api.NameDecision, by, source string) (api.NamesDecided, error) {
	r.calls = append(r.calls, fmt.Sprintf("%s %v %s %s", d.As, d.Names, by, source))
	out := api.NamesDecided{As: d.As, Decided: []api.NameDecided{}, Waiting: []string{}, Links: []string{}}
	for _, p := range d.Names {
		if slices.Contains(r.gone, p.Key) {
			continue
		}
		out.Decided = append(out.Decided, api.NameDecided{Account: "name of " + p.Key, Key: p.Key, Former: p.Former})
		if p.Key == "new-1" {
			out.Links = append(out.Links, p.Key)
		}
		if p.Key == "new-2" && len(d.Names) == 1 {
			out.Waiting = append(out.Waiting, p.Key)
		}
	}
	if len(out.Decided) == 0 {
		return out, api.ErrNotWaiting
	}
	return out, nil
}

func sampleHeldNames() []api.HeldName {
	since, until := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC), time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	return []api.HeldName{
		{Account: "jdoe", Key: "new-1", DN: "CN=jdoe,DC=example,DC=org", Upstream: "corp", Since: since, Former: []api.FormerEntry{
			{Key: "old-1", Account: "john.doe", Blocked: true, Reason: "left", Until: &until, Inactive: true, Password: true, TOTP: true, Role: "operator"}}},
		{Account: "asmith", Key: "new-2", DN: "CN=asmith,DC=example,DC=org", Upstream: "corp", Since: since, Former: []api.FormerEntry{
			{Key: "old-2", Unasked: true, Erased: true}, {Key: "old-3"}}},
		{Account: "twin", Key: "new-3", DN: "CN=twin,OU=A,DC=example,DC=org", Upstream: "corp", Since: since, Former: []api.FormerEntry{{Key: "old-4"}}},
		{Account: "twin", Key: "new-4", DN: "CN=twin,OU=B,DC=example,DC=org", Upstream: "corp", Since: since, Former: []api.FormerEntry{{Key: "old-4"}}},
	}
}

// TestUserHeld_RealAPI is TESTING 680: the list and the decision against the
// real API, over the socket and over TCP.
func TestUserHeld_RealAPI(t *testing.T) {
	names := &realNames{names: sampleHeldNames()}
	r := newRealAPIWith(t, func(o *api.Options) { o.Names = names })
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
			out := run("", 0, "user", "held")
			for _, want := range []string{"jdoe", "new-1", "john.doe", "old-1", "blocked until 2027-01-20", "(left)", "locked for inactivity; Insigno password; 2FA; role operator",
				"no answer yet", "deleted when its term ended", "gone"} {
				if !strings.Contains(out, want) {
					t.Errorf("the list lacks %q:\n%s", want, out)
				}
			}
			if out := run("", 0, "user", "held", "--json"); !strings.Contains(out, `"key": "new-2"`) {
				t.Errorf("the list as JSON:\n%s", out)
			}
			for _, tc := range []struct {
				name string
				args []string
				call string
				want string
			}{
				{"same, by the name", []string{"jdoe", "--as", "same"}, "same [{new-1 old-1}]", "jdoe: the same person, starts with a link"},
				{"other, by the key", []string{"new-3", "--as", "other"}, "other [{new-3 old-4}]", "twin: another person, may sign in"},
				{"every entry", []string{"asmith", "--as", "other"}, "other [{new-2 old-2} {new-2 old-3}]", "asmith: another person, may sign in"},
				{"one entry", []string{"asmith", "--as", "same", "--former", "old-3"}, "same [{new-2 old-3}]", "asmith: the same person, still waits because of another entry"},
				{"several, one twice", []string{"jdoe", "new-4", "JDOE", "--as", "other"}, "other [{new-1 old-1} {new-4 old-4}]", "twin: another person"},
			} {
				names.calls = nil
				out := run("", 0, append([]string{"user", "admit", "--yes"}, tc.args...)...)
				if len(names.calls) != 1 || !strings.HasPrefix(names.calls[0], tc.call+" ") || !strings.Contains(out, tc.want) {
					t.Errorf("%s: %v\n%s", tc.name, names.calls, out)
				}
			}
			names.calls, names.gone = nil, []string{"new-1"}
			if out := run("", 0, "user", "admit", "jdoe", "new-3", "--as", "same", "--yes"); !strings.Contains(out, "jdoe: nothing was done") || !strings.Contains(out, "twin: the same person") {
				t.Errorf("decided by another meanwhile:\n%s", out)
			}
			if out := run("", exitError, "user", "admit", "jdoe", "--as", "same", "--yes"); !strings.Contains(out, "not_held") {
				t.Errorf("nobody waits any more:\n%s", out)
			}
			names.gone = nil
			// What decides nothing: no confirmation, no decision, a name
			// that means two accounts, somebody who does not wait.
			names.calls = nil
			for _, tc := range []struct {
				name  string
				stdin string
				args  []string
				code  int
				want  string
			}{
				{"no confirmation", "", []string{"jdoe", "--as", "same"}, exitAborted, "not confirmed"},
				{"refused", "n\n", []string{"jdoe", "--as", "same"}, exitAborted, ""},
				{"no decision", "", []string{"jdoe", "--yes"}, exitUsage, "--as same"},
				{"another decision", "", []string{"jdoe", "--as", "both", "--yes"}, exitUsage, "--as same"},
				{"two accounts of a name", "", []string{"twin", "--as", "same", "--yes"}, exitUsage, "2 accounts named twin wait"},
				{"nobody", "", []string{"nobody", "--as", "same", "--yes"}, exitUsage, "nobody does not wait"},
				{"another entry", "", []string{"jdoe", "--as", "same", "--former", "old-9", "--yes"}, exitUsage, "does not wait because of the key old-9"},
				{"one entry of several", "", []string{"jdoe", "asmith", "--as", "same", "--former", "old-1", "--yes"}, exitUsage, "--former goes with one account"},
				{"no name", "", []string{"--as", "same", "--yes"}, exitUsage, ""},
			} {
				if out := run(tc.stdin, tc.code, append([]string{"user", "admit"}, tc.args...)...); !strings.Contains(out, tc.want) {
					t.Errorf("%s:\n%s", tc.name, out)
				}
			}
			if len(names.calls) != 0 {
				t.Errorf("a refused command decided: %v", names.calls)
			}
		})
	}
	names.names = []api.HeldName{}
	for _, conn := range r.conns(t) {
		if res := runApp(t, "", false, append(append([]string{}, conn...), "user", "held")...); res.code != 0 || !strings.Contains(res.stdout, "no account waits") {
			t.Errorf("an empty list: %+v", res)
		}
		break
	}
}

// TestUserAdmit_Many: two hundred accounts that wait because of two entries
// each are decided about with one command, and nobody is left out or split.
func TestUserAdmit_Many(t *testing.T) {
	const n = 200
	names := &realNames{}
	args := append(make([]string, 0, n+5), "user", "admit", "--as", "other", "--yes")
	for i := range n {
		key := fmt.Sprintf("key-%03d", i)
		names.names = append(names.names, api.HeldName{Account: fmt.Sprintf("user%03d", i), Key: key, Former: []api.FormerEntry{{Key: "a"}, {Key: "b"}}})
		args = append(args, key)
	}
	r := newRealAPIWith(t, func(o *api.Options) { o.Names = names })
	for name, conn := range r.conns(t) {
		t.Run(name, func(t *testing.T) {
			names.calls = nil
			res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
			if res.code != 0 || strings.Count(res.stdout, "may sign in") != n {
				t.Errorf("exit %d, %d decided\n%s", res.code, strings.Count(res.stdout, "may sign in"), res.stderr)
			}
			if len(names.calls) != 2 || strings.Count(strings.Join(names.calls, ""), "key-") != 2*n {
				t.Errorf("%d requests", len(names.calls))
			}
		})
	}
}

// TestHeldNames_Mirror: the types of aldapctl have every field the API sends.
func TestHeldNames_Mirror(t *testing.T) {
	for _, p := range [][2]any{{heldName{}, api.HeldName{}}, {formerEntry{}, api.FormerEntry{}}, {namePair{}, api.NamePair{}}, {namesDecided{}, api.NamesDecided{}}, {nameDecided{}, api.NameDecided{}}} {
		got, want := reflect.TypeOf(p[0]), reflect.TypeOf(p[1])
		if got.NumField() != want.NumField() {
			t.Fatalf("%s has %d fields, the API sends %d", got, got.NumField(), want.NumField())
		}
		for i := range want.NumField() {
			if got.Field(i).Name != want.Field(i).Name || got.Field(i).Tag != want.Field(i).Tag {
				t.Errorf("%s: field %s %s, the API has %s %s", got, got.Field(i).Name, got.Field(i).Tag, want.Field(i).Name, want.Field(i).Tag)
			}
		}
	}
}
