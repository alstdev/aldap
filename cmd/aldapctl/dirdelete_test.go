package main

import (
	"strings"
	"testing"

	"aldap/internal/directory"
)

// TestDirCommands_DeleteRestore marks users and a group for deletion,
// lists and restores them, and runs mass actions over more accounts than
// privacy.mass_guard: those need the list confirmed on a terminal, and
// --yes does not confirm it.
func TestDirCommands_DeleteRestore(t *testing.T) {
	r := newDirAPIWith(t, directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, MassGuard: 2})
	for name, conn := range r.conns(t) {
		t.Run(name, func(t *testing.T) {
			sfx := "-" + name
			call := func(stdin string, interactive bool, want int, args ...string) string {
				t.Helper()
				res := runApp(t, stdin, interactive, append(append([]string{}, conn...), args...)...)
				if res.code != want {
					t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
				}
				return res.stdout + res.stderr
			}
			run := func(want int, args ...string) string {
				t.Helper()
				return call("", false, want, args...)
			}
			a, b, c, g := "ann"+sfx, "bob"+sfx, "cat"+sfx, "team"+sfx
			for _, u := range []string{a, b, c} {
				run(0, "dir", "user", "add", u, "--parent", "", "--attr", "sn=Example", "--yes")
			}
			run(0, "dir", "group", "add", g, "--parent", "", "--member", a, "--yes")

			// One user: a prompt, then a mark that hides it from the list.
			if out := run(exitAborted, "dir", "user", "delete", a); !strings.Contains(out, "pass --yes") {
				t.Errorf("delete without --yes: %s", out)
			}
			if out := run(0, "dir", "user", "delete", a, "--yes"); !strings.Contains(out, "marked uid="+a+",dc=example,dc=org for deletion") ||
				!strings.Contains(out, "dir user restore "+a) {
				t.Fatalf("delete: %s", out)
			}
			if out := run(0, "dir", "user", "list"); strings.Contains(out, "uid="+a+",") {
				t.Errorf("a marked user is listed: %s", out)
			}
			if out := run(0, "dir", "user", "list", "--deleted"); !strings.Contains(out, "uid="+a+",") || strings.Contains(out, "uid="+b+",") ||
				!strings.Contains(out, "marked for deletion") {
				t.Errorf("list --deleted: %s", out)
			}
			if out := run(0, "dir", "user", "show", a); !strings.Contains(out, "marked for deletion") {
				t.Errorf("show of a marked user: %s", out)
			}
			// A marked user is not changed, deleted again or replaced.
			if out := run(exitError, "dir", "user", "set", a, "--attr", "title=Lead", "--yes"); !strings.Contains(out, "no such entry") {
				t.Errorf("set of a marked user: %s", out)
			}
			if out := run(exitError, "dir", "user", "delete", a, "--yes"); !strings.Contains(out, "no such entry") {
				t.Errorf("second delete: %s", out)
			}
			if out := run(exitError, "dir", "user", "add", a, "--parent", "", "--attr", "sn=Other", "--yes"); !strings.Contains(out, "another user has this login") {
				t.Errorf("the name of a marked user is reused: %s", out)
			}
			if out := run(exitError, "dir", "user", "restore", b, "--yes"); !strings.Contains(out, "no such entry") {
				t.Errorf("restore of a user not marked: %s", out)
			}
			if out := run(0, "dir", "user", "restore", a, "--yes"); !strings.Contains(out, "restored uid="+a+",") {
				t.Fatalf("restore: %s", out)
			}
			if out := run(0, "dir", "group", "show", g); !strings.Contains(out, "uid="+a+",") {
				t.Errorf("the restored user lost its group: %s", out)
			}

			// Mass actions above privacy.mass_guard (2 here).
			users := []string{"dir", "user", "disable", a, b, c, a, "--yes"}
			if out := run(exitAborted, users...); !strings.Contains(out, "confirm the list on a terminal") {
				t.Errorf("mass disable without a terminal: %s", out)
			}
			if out := run(0, "dir", "user", "list"); strings.Contains(out, "disabled") {
				t.Errorf("a refused mass action changed users: %s", out)
			}
			if out := call("n\n", true, exitAborted, users...); !strings.Contains(out, "changes 3 accounts") || !strings.Contains(out, "uid="+c+",") {
				t.Errorf("declined list: %s", out)
			}
			if out := call("y\n", true, 0, users...); !strings.Contains(out, "3 disabled, 0 unchanged") {
				t.Errorf("mass disable: %s", out)
			}
			if out := run(0, users...); !strings.Contains(out, "0 disabled, 3 unchanged") {
				t.Errorf("mass disable of disabled users: %s", out)
			}
			del := []string{"dir", "user", "delete", a, b, c}
			if out := call("y\nn\n", true, exitAborted, del...); !strings.Contains(out, "aborted") {
				t.Errorf("declined mass delete: %s", out)
			}
			if out := call("y\ny\n", true, 0, del...); !strings.Contains(out, "3 marked for deletion, 0 unchanged") {
				t.Errorf("mass delete: %s", out)
			}
			if out := run(0, "dir", "user", "list", "--deleted", "--search", sfx); strings.Count(out, "marked for deletion") != 3 {
				t.Errorf("list after mass delete: %s", out)
			}

			// A group: marked with its membership kept, then restored.
			if out := run(0, "dir", "group", "delete", g, "--yes"); !strings.Contains(out, "marked cn="+g+",dc=example,dc=org for deletion") {
				t.Fatalf("group delete: %s", out)
			}
			if out := run(0, "dir", "group", "list", "--deleted"); !strings.Contains(out, "cn="+g+",") {
				t.Errorf("group list --deleted: %s", out)
			}
			if out := run(0, "dir", "group", "restore", g, "--yes"); !strings.Contains(out, "restored cn="+g+",") {
				t.Errorf("group restore: %s", out)
			}
		})
	}
}
