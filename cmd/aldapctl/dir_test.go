package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/store"
)

// newDirAPI is the real API with the own directory over a real store.
func newDirAPI(t *testing.T) *realAPI {
	t.Helper()
	return newDirAPIWith(t, directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true})
}

// newDirAPIWith is newDirAPI with the directory settings ds.
func newDirAPIWith(t *testing.T, ds directory.Settings) *realAPI {
	t.Helper()
	return newDirAPIWithMod(t, ds, nil)
}

// newDirAPIWithMod is newDirAPIWith with the API options changed by mod.
func newDirAPIWithMod(t *testing.T, ds directory.Settings, mod func(*api.Options, *directory.Directory)) *realAPI {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	var halves [2][]byte
	for i := range halves {
		text, err := store.NewHalf()
		if err != nil {
			t.Fatal(err)
		}
		if halves[i], err = store.ParseHalf(text); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Init(dir, halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	d := directory.New(st, directory.Options{Settings: ds})
	if err := d.Load(); err != nil {
		t.Fatal(err)
	}
	return newRealAPIWith(t, func(o *api.Options) {
		o.Directory = d
		if mod != nil {
			mod(o, d)
		}
	})
}

// TestDirCommands runs dir ou|user|group against the real API over IPC
// and TCP: names, DNs and entryUUIDs all find an entry.
func TestDirCommands(t *testing.T) {
	r := newDirAPI(t)
	for name, conn := range r.conns(t) {
		t.Run(name, func(t *testing.T) {
			run := func(want int, args ...string) string {
				t.Helper()
				res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
				if res.code != want {
					t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
				}
				return res.stdout + res.stderr
			}
			sfx := "-" + name
			if out := run(0, "dir", "ou", "list"); !strings.Contains(out, "ou=people,dc=example,dc=org") || !strings.Contains(out, "ou=groups,dc=example,dc=org") {
				t.Fatalf("ou list: %s", out)
			}
			run(0, "dir", "ou", "add", "sales"+sfx, "--parent", "people", "--yes")
			run(0, "dir", "ou", "add", "staff"+sfx, "--parent", "ou=sales"+sfx+",ou=people,dc=example,dc=org", "--yes")
			out := run(0, "dir", "user", "add", "olena"+sfx, "--parent", "sales"+sfx, "--attr", "givenName=Olena", "--attr", "sn=Kovalenko",
				"--attr", "mail=olena"+sfx+"@example.org", "--attr", "telephoneNumber=+380 44 000 0001", "--attr", "telephoneNumber=+380 44 000 0002", "--yes")
			if !strings.Contains(out, "created uid=olena"+sfx+",ou=sales"+sfx+",ou=people,dc=example,dc=org") {
				t.Fatalf("user add: %s", out)
			}
			run(0, "dir", "user", "add", "petro"+sfx, "--parent", "", "--attr", "sn=Bondar", "--yes")
			// Refusals name the field.
			if out := run(exitError, "dir", "user", "add", "Bad"+sfx, "--parent", "", "--attr", "sn=X", "--yes"); !strings.Contains(out, "uid") || !strings.Contains(out, "invalid") {
				t.Errorf("bad uid: %s", out)
			}
			if out := run(exitUsage, "dir", "user", "add", "x"+sfx, "--attr", "sn=X", "--yes"); !strings.Contains(out, "--parent is required") {
				t.Errorf("no parent: %s", out)
			}
			if out := run(exitUsage, "dir", "user", "add", "x"+sfx, "--parent", "", "--attr", "password=x", "--yes"); !strings.Contains(out, "NAME one of") {
				t.Errorf("unknown attribute: %s", out)
			}
			if out := run(exitUsage, "dir", "user", "add", "x"+sfx, "--parent", "", "--attr", "uid=y", "--yes"); !strings.Contains(out, "the name is the argument") {
				t.Errorf("uid as --attr: %s", out)
			}
			run(0, "dir", "group", "add", "inner"+sfx, "--parent", "groups", "--member", "olena"+sfx, "--yes")
			if out := run(0, "dir", "group", "add", "outer"+sfx, "--parent", "groups", "--member", "inner"+sfx, "--member", "uid=petro"+sfx+",dc=example,dc=org", "--attr", "description=All staff", "--yes"); !strings.Contains(out, "with 2 members") {
				t.Fatalf("group add: %s", out)
			}
			if out := run(exitError, "dir", "group", "set", "inner"+sfx, "--member", "outer"+sfx, "--yes"); !strings.Contains(out, "cycle") {
				t.Errorf("cycle: %s", out)
			}
			// Rename and move: the entryUUID stays.
			var before directory.User
			if err := json.Unmarshal([]byte(run(0, "dir", "user", "show", "olena"+sfx, "--json")), &before); err != nil {
				t.Fatal(err)
			}
			run(0, "dir", "user", "set", "olena"+sfx, "--attr", "uid=okovalenko"+sfx, "--attr", "telephoneNumber=", "--attr", "disabled=true", "--yes")
			run(0, "dir", "user", "move", before.ID, "--parent", "staff"+sfx, "--yes")
			out = run(0, "dir", "user", "show", "okovalenko"+sfx)
			for _, want := range []string{"uid=okovalenko" + sfx + ",ou=staff" + sfx, before.ID, "disabled", "cn=inner" + sfx + ",ou=groups,dc=example,dc=org", "history (newest first):", "move", "rename", "disable"} {
				if !strings.Contains(out, want) {
					t.Errorf("user show lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, "+380") {
				t.Errorf("cleared phones shown:\n%s", out)
			}
			if out := run(0, "dir", "user", "list", "--search", "kovalenko", "--parent", "staff"+sfx); !strings.Contains(out, "okovalenko"+sfx) || strings.Contains(out, "petro") {
				t.Errorf("user list: %s", out)
			}
			if out := run(0, "dir", "user", "list", "--parent", ""); !strings.Contains(out, "petro"+sfx) {
				t.Errorf("users of the root: %s", out)
			}
			run(0, "dir", "group", "set", "outer"+sfx, "--remove-member", "inner"+sfx, "--attr", "cn=everyone"+sfx, "--yes")
			run(0, "dir", "group", "move", "everyone"+sfx, "--parent", "", "--yes")
			if out := run(0, "dir", "group", "show", "everyone"+sfx); !strings.Contains(out, "cn=everyone"+sfx+",dc=example,dc=org") || strings.Contains(out, "cn=inner") {
				t.Errorf("group show: %s", out)
			}
			if out := run(0, "dir", "group", "list", "--search", "everyone"+sfx); !strings.Contains(out, "everyone"+sfx) {
				t.Errorf("group list: %s", out)
			}
			// Units: rename, a refused delete, a move, a delete.
			run(0, "dir", "ou", "set", "staff"+sfx, "--attr", "ou=team"+sfx, "--yes")
			if out := run(exitError, "dir", "ou", "delete", "sales"+sfx, "--yes"); !strings.Contains(out, "not_empty") {
				t.Errorf("delete a unit that is not empty: %s", out)
			}
			run(0, "dir", "user", "move", "okovalenko"+sfx, "--parent", "people", "--yes")
			run(0, "dir", "ou", "move", "team"+sfx, "--parent", "", "--yes")
			if out := run(0, "dir", "ou", "show", "ou=team"+sfx+",dc=example,dc=org"); !strings.Contains(out, "(root)") || !strings.Contains(out, "rename") {
				t.Errorf("ou show: %s", out)
			}
			if out := run(0, "dir", "ou", "delete", "team"+sfx, "--yes"); !strings.Contains(out, "deleted ou=team"+sfx+",dc=example,dc=org") {
				t.Errorf("ou delete: %s", out)
			}
			if out := run(exitError, "dir", "ou", "show", "team"+sfx); !strings.Contains(out, "no such entry") {
				t.Errorf("deleted unit: %s", out)
			}
			if out := run(exitError, "dir", "user", "show", "nobody"+sfx); !strings.Contains(out, "no such entry") {
				t.Errorf("unknown user: %s", out)
			}
			if out := run(exitUsage, "dir", "user", "set", "petro"+sfx, "--yes"); !strings.Contains(out, "nothing to change") {
				t.Errorf("empty set: %s", out)
			}
			if out := run(exitUsage, "dir", "ou", "show", ""); !strings.Contains(out, "not the root") {
				t.Errorf("root: %s", out)
			}
		})
	}
	// Both runs left their entries: a name in two units is ambiguous.
	conn := r.conns(t)["tcp"]
	run := func(args ...string) cliResult {
		return runApp(t, "", false, append(append([]string{}, conn...), args...)...)
	}
	if res := run("dir", "ou", "add", "dup", "--parent", "people", "--yes"); res.code != 0 {
		t.Fatal(res.stderr)
	}
	if res := run("dir", "ou", "add", "dup", "--parent", "groups", "--yes"); res.code != 0 {
		t.Fatal(res.stderr)
	}
	if res := run("dir", "ou", "show", "dup"); res.code != exitError || !strings.Contains(res.stderr, "several entries") {
		t.Fatalf("ambiguous unit: %+v", res)
	}
	if res := run("dir", "user", "list", "--json"); res.code != 0 || !strings.HasPrefix(strings.TrimSpace(res.stdout), "[") {
		t.Fatalf("user list --json: %+v", res)
	}
}

// TestDirCommands_NotStandalone: in another mode the API answers
// not_standalone and aldapctl says so.
func TestDirCommands_NotStandalone(t *testing.T) {
	r := newRealAPI(t)
	res := runApp(t, "", false, "--url", r.url, "--token-file", tokenFile(t), "dir", "user", "list")
	if res.code != exitError || !strings.Contains(res.stderr, "standalone") {
		t.Fatalf("%+v", res)
	}
}

// TestDirCommands_Usage covers the command families and the attributes.
func TestDirCommands_Usage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"dir"}, "dir: want one of: ou list"},
		{[]string{"dir", "ou"}, "dir ou: want one of: list, show, add, set, move, delete"},
		{[]string{"dir", "user", "add", "x", "--member", "y"}, "flag --member does not apply"},
		{[]string{"dir", "ou", "list", "extra"}, "usage: aldapctl dir ou list"},
	} {
		if r := runApp(t, "", false, tc.args...); r.code != exitUsage || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("%v: %+v", tc.args, r)
		}
	}
	if r := runApp(t, "", false, "help", "dir", "ou"); r.code != 0 || !strings.Contains(r.stdout, "Usage: aldapctl dir ou delete <unit>") {
		t.Errorf("help dir ou: %+v", r)
	}
	if r := runApp(t, "", false, "help", "dir"); r.code != 0 || !strings.Contains(r.stdout, "Usage: aldapctl dir group move <group>") {
		t.Errorf("help dir: %+v", r)
	}
	for _, tc := range []struct {
		attrs []string
		want  string
	}{
		{[]string{"disabled=maybe"}, "want true or false"},
		{[]string{"mail=a@example.org", "mail=b@example.org"}, "given twice"},
		{[]string{"noequals"}, "NAME=VALUE"},
		{[]string{"uidNumber=x"}, "want a number"},
		{[]string{"nope=1"}, "NAME one of: cn, dateOfBirth, departmentNumber"},
		{[]string{"nope=1"}, "room"},
	} {
		if _, err := attrBody(tc.attrs, userAttrs, custom); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v", tc.attrs, err)
		}
	}
	if _, err := attrBody([]string{"nope=1"}, ouAttrs, nil); err == nil || !strings.Contains(err.Error(), "NAME one of: ou") {
		t.Errorf("unit without custom fields: %v", err)
	}
	b, err := attrBody([]string{"mobile=1", "mobile=2", "disabled=false", "title=", "uidNumber=12000", "ROOM=4", "Room=5", "tags="}, userAttrs, custom)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(b); string(got) != `{"disabled":false,"fields":{"room":["4","5"],"tags":[]},"mobile":["1","2"],"title":"","uidNumber":12000}` {
		t.Fatalf("body = %s", got)
	}
	for _, tc := range []struct {
		attrs []string
		want  string
	}{
		{[]string{"multi=perhaps"}, "want true or false"},
		{[]string{"max_length=x"}, "want a number"},
		{[]string{"color=red"}, "NAME one of: kind"},
		{[]string{"kind=user", "kind=group"}, "given twice"},
	} {
		if _, err := fieldBody(tc.attrs, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v", tc.attrs, err)
		}
	}
	fb, err := fieldBody([]string{"label_uk=Кімната", "unique=true", "max_length=8"}, &directory.Field{Labels: directory.Labels{EN: "Room", UK: "К"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(fb); string(got) != `{"labels":{"en":"Room","uk":"Кімната"},"max_length":8,"unique":true}` {
		t.Fatalf("field body = %s", got)
	}
}

// custom stands for the custom fields of the API in attrBody tests.
func custom() (map[string]string, error) {
	return map[string]string{"room": "room", "tags": "tags"}, nil
}

// TestDirCommands_Fields runs dir field and the custom fields, numbers
// and SSH keys of users and groups against the real API (SPEC §25.5,
// §25.6).
func TestDirCommands_Fields(t *testing.T) {
	r := newDirAPI(t)
	conn := r.conns(t)["ipc"]
	run := func(want int, stdin string, args ...string) string {
		t.Helper()
		res := runApp(t, stdin, stdin != "", append(append([]string{}, conn...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
		}
		return res.stdout + res.stderr
	}
	run(0, "", "dir", "field", "add", "room", "--attr", "kind=user", "--attr", "type=string", "--attr", "label_en=Room", "--attr", "label_uk=Кімната", "--attr", "self_service=true", "--yes")
	run(0, "", "dir", "field", "add", "code", "--attr", "kind=group", "--attr", "type=integer", "--attr", "label_en=Code", "--attr", "label_uk=Код", "--yes")
	if out := run(exitError, "", "dir", "field", "add", "mail", "--attr", "kind=user", "--attr", "type=string", "--attr", "label_en=M", "--attr", "label_uk=П", "--yes"); !strings.Contains(out, "built-in") {
		t.Errorf("built-in name: %s", out)
	}
	run(0, "", "dir", "user", "add", "ann", "--parent", "", "--attr", "sn=A", "--attr", "Room=12", "--attr", "uidNumber=12000", "--yes")
	if out := run(exitUsage, "", "dir", "user", "set", "ann", "--attr", "office=1", "--yes"); !strings.Contains(out, "room") {
		t.Errorf("unknown field: %s", out)
	}
	out := run(0, "", "dir", "user", "show", "ann")
	for _, want := range []string{"uidNumber", "12000", "room", "12", "(template of [directory.posix])"} {
		if !strings.Contains(out, want) {
			t.Errorf("user show lacks %q: %s", want, out)
		}
	}
	run(0, "", "dir", "group", "add", "ops", "--parent", "", "--attr", "code=7", "--yes")
	if out := run(0, "", "dir", "group", "show", "ops"); !strings.Contains(out, "gidNumber") || !strings.Contains(out, "code") {
		t.Errorf("group show: %s", out)
	}
	if out := run(0, "", "dir", "field", "list"); !strings.Contains(out, "room") || !strings.Contains(out, "code") || !strings.Contains(out, "active") || !strings.Contains(out, "self_service") {
		t.Errorf("field list: %s", out)
	}
	if out := run(exitError, "", "dir", "field", "set", "code", "--attr", "self_service=true", "--yes"); !strings.Contains(out, "self_service") {
		t.Errorf("a field of groups the user changes: %s", out)
	}
	// A new type of a field with values asks to convert them.
	if out := run(exitAborted, "y\nn\n", "dir", "field", "set", "room", "--attr", "type=integer"); !strings.Contains(out, "1 entries") {
		t.Errorf("type change refused at the count: %s", out)
	}
	run(0, "", "dir", "field", "set", "room", "--attr", "type=integer", "--attr", "label_uk=Номер кімнати", "--yes")
	if out := run(0, "", "dir", "field", "show", "room", "--json"); !strings.Contains(out, `"type": "integer"`) || !strings.Contains(out, "Номер кімнати") || !strings.Contains(out, `"en": "Room"`) {
		t.Errorf("field show: %s", out)
	}
	// Delete with values marks the field; restore brings it back.
	if out := run(0, "", "dir", "field", "delete", "room", "--yes"); !strings.Contains(out, "marked deleted") {
		t.Errorf("delete: %s", out)
	}
	if out := run(0, "", "dir", "field", "list"); !strings.Contains(out, "deleted") {
		t.Errorf("list after delete: %s", out)
	}
	run(0, "", "dir", "field", "restore", "room", "--yes")
	if out := run(0, "", "dir", "user", "show", "ann"); !strings.Contains(out, "room") {
		t.Errorf("value after restore: %s", out)
	}
	run(0, "", "dir", "field", "add", "empty", "--attr", "kind=user", "--attr", "type=date", "--attr", "label_en=E", "--attr", "label_uk=Е", "--yes")
	if out := run(0, "", "dir", "field", "delete", "empty", "--yes"); !strings.Contains(out, "field empty deleted") {
		t.Errorf("delete without values: %s", out)
	}
}
