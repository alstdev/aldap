package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/ldapfilter"
	"aldap/internal/migrate"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// memVault keeps the hashes of an import in memory.
type memVault struct {
	mu     sync.Mutex
	hashes map[string]string
}

func (v *memVault) ImportedScheme(value string) (string, error) {
	return vault.ImportedScheme(value)
}

func (v *memVault) HasOwn(string) (bool, error) { return false, nil }

func (v *memVault) HasImported(key, value string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return value != "" && v.hashes[key] == value, nil
}

func (v *memVault) ImportHash(a vault.Account, value string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, err := vault.ImportedScheme(value); err != nil {
		return false, err
	}
	if v.hashes == nil {
		v.hashes = map[string]string{}
	}
	changed := v.hashes[a.Key] != value
	v.hashes[a.Key] = value
	return changed, nil
}

// ctlImportHash is a salted SHA-1 of a test password.
const ctlImportHash = "{SSHA}axjXroWdrjIVf38p0IUbdYaQZtQBAgMEBQYHCA=="

const ctlImportLDIF = `dn: ou=staff,dc=example,dc=org
objectClass: organizationalUnit
ou: staff

dn: uid=ann,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
uid: ann
cn: Ann Example
sn: Example
mail: ann@example.org
userPassword: ` + ctlImportHash + `

dn: uid=old,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
uid: old
cn: Old Hash
sn: Hash
userPassword: {MD5}Gh3JHJBzJcaScd3wyUS8cg==

dn: cn=team,ou=staff,dc=example,dc=org
objectClass: groupOfNames
cn: team
member: uid=ann,ou=staff,dc=example,dc=org
`

// newImportAPI is the real API with the own directory and the import.
func newImportAPI(t *testing.T) (*realAPI, *directory.Directory, *memVault) {
	t.Helper()
	var d *directory.Directory
	v := &memVault{}
	r := newDirAPIWithMod(t, directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true}, func(o *api.Options, dir *directory.Directory) {
		d = dir
		o.Importer = &migrate.Importer{Dir: dir, Vault: v, Account: func(u directory.User) vault.Account { return vault.Account{Key: "id:" + u.ID, Name: u.UID} }}
	})
	return r, d, v
}

func writeImport(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDirImportCommands runs dir import and dir apply against the real
// API: a check changes nothing, --apply asks and imports, a repeat
// changes nothing, dir apply updates what differs; no output holds the
// hash.
func TestDirImportCommands(t *testing.T) {
	r, d, v := newImportAPI(t)
	conn := r.conns(t)["ipc"]
	if conn == nil {
		conn = r.conns(t)["tcp"]
	}
	run := func(want int, stdin string, interactive bool, args ...string) string {
		t.Helper()
		res := runApp(t, stdin, interactive, append(append([]string{}, conn...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
		}
		out := res.stdout + res.stderr
		if strings.Contains(out, "axjXroWdrjIVf38p") || strings.Contains(out, "Gh3JHJBzJcaScd3w") {
			t.Fatalf("the output holds a hash:\n%s", out)
		}
		return out
	}
	file := writeImport(t, "people.ldif", ctlImportLDIF)
	out := run(0, "", false, "dir", "import", "--file", file)
	for _, want := range []string{"users", "2", "not moved, {MD5} (weak): old", "nothing changed; --apply imports this",
		"state of the accounts: 0 of 2 users have a mark, 0 of them are disabled; 0 have an end of access",
		"no user has a mark that says whether the account is disabled, so none is disabled here either: compare with"} {
		if !strings.Contains(out, want) {
			t.Errorf("check output lacks %q:\n%s", want, out)
		}
	}
	if _, n, _ := d.Users(directory.Query{}); n != 0 {
		t.Fatalf("a check created %d users", n)
	}
	// Without a terminal and --yes nothing is imported.
	if out := run(exitAborted, "", false, "dir", "import", "--file", file, "--apply"); !strings.Contains(out, "--yes") {
		t.Fatalf("apply without --yes: %s", out)
	}
	// "n" on a terminal aborts.
	run(exitAborted, "n\n", true, "dir", "import", "--file", file, "--apply")
	if _, n, _ := d.Users(directory.Query{}); n != 0 {
		t.Fatalf("an aborted import created %d users", n)
	}
	out = run(0, "y\n", true, "dir", "import", "--file", file, "--apply")
	if !strings.Contains(out, "imported: create 1 unit, create 2 users, create 1 group, keep 1 password hash; 1 password hashes stored") {
		t.Fatalf("apply output:\n%s", out)
	}
	users, n, err := d.Users(directory.Query{Name: "ann"})
	if err != nil || n != 1 {
		t.Fatalf("ann: %d %v", n, err)
	}
	if v.hashes["id:"+users[0].ID] != ctlImportHash {
		t.Fatalf("hash: %v", v.hashes)
	}
	// A changed file without --update changes nothing.
	changed := writeImport(t, "changed.ldif", strings.Replace(ctlImportLDIF, "cn: Ann Example", "cn: Ann Changed", 1))
	if out := run(0, "", false, "dir", "import", "--file", changed); !strings.Contains(out, "differs from the entry here; --update changes it") {
		t.Fatalf("differs:\n%s", out)
	}
	out = run(0, "", false, "dir", "apply", "--file", changed, "--yes")
	if !strings.Contains(out, "update 1 user") {
		t.Fatalf("dir apply:\n%s", out)
	}
	// The state of the accounts, and a lock that is not moved.
	marks := strings.NewReplacer("cn: Ann Example\n", "cn: Ann Changed\nshadowExpire: 60000\npwdAccountLockedTime: 20261201080000Z\n",
		"cn: Old Hash\n", "cn: Old Hash\nnsAccountLock: true\n").Replace(ctlImportLDIF)
	out = run(0, "", false, "dir", "import", "--file", writeImport(t, "marks.ldif", marks), "--update")
	for _, want := range []string{"state of the accounts: 2 of 2 users have a mark, 1 of them are disabled; 1 have an end of access\n",
		"a lock after wrong passwords has no effect here", "old: disabled (disabled after the import)"} {
		if !strings.Contains(out, want) {
			t.Errorf("the check lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "compare with") {
		t.Errorf("a file with the state is called one without:\n%s", out)
	}
	// Whom a group gets, the state of a new account, and the accounts found
	// by the login alone.
	more := writeImport(t, "more.csv", "uid,sn,cn,unit,disabled,groups,userPassword\nann,Example,Ann Changed,staff,,,{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9hzYWx0\nmia,Example,Mia,staff,true,crew,\n")
	out = run(0, "", false, "dir", "import", "--file", more, "--update")
	for _, want := range []string{"members added to the groups:\n  crew: mia\n", "new users without access:\n  mia: disabled\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("the check lacks %q:\n%s", want, out)
		}
	}
	if u, err := d.User(users[0].ID); err != nil || u.CN != "Ann Changed" {
		t.Fatalf("after dir apply: %+v %v", u, err)
	}
	if strings.Contains(out, "state of the accounts") {
		t.Errorf("a table is said to lack the state:\n%s", out)
	}
	// The JSON answer is the report.
	if out := run(0, "", false, "dir", "import", "--file", changed, "--json"); !strings.Contains(out, `"unchanged": 2`) || !strings.Contains(out, `"confirm"`) {
		t.Fatalf("json:\n%s", out)
	}
}

// TestDirImportCommands_Refusals: a bad file or flag changes nothing and
// says why.
func TestDirImportCommands_Refusals(t *testing.T) {
	r, d, _ := newImportAPI(t)
	conn := r.conns(t)["tcp"]
	big := filepath.Join(t.TempDir(), "big.csv")
	if err := os.WriteFile(big, []byte(strings.Repeat("x", migrate.MaxFile+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no file", []string{"dir", "import"}, exitUsage, "--file or --source is required"},
		{"source and file", []string{"dir", "import", "--source", "--file", writeImport(t, "p.ldif", ctlImportLDIF)}, exitUsage, "--source takes no --file"},
		{"source and unit", []string{"dir", "apply", "--source", "--unit", "staff"}, exitUsage, "--source takes no"},
		{"no server", []string{"dir", "import", "--source"}, exitError, "set [migration] url"},
		{"unknown extension", []string{"dir", "import", "--file", writeImport(t, "people.txt", ctlImportLDIF)}, exitUsage, "--file-format ldif or csv"},
		{"bad format", []string{"dir", "import", "--file", writeImport(t, "p.ldif", ctlImportLDIF), "--file-format", "xml"}, exitUsage, "--file-format is ldif or csv"},
		{"empty unit", []string{"dir", "import", "--file", writeImport(t, "p.ldif", ctlImportLDIF), "--unit", ""}, exitUsage, "--unit names a unit"},
		{"unknown unit", []string{"dir", "import", "--file", writeImport(t, "p.ldif", ctlImportLDIF), "--unit", "nowhere"}, exitError, "no such entry"},
		{"too large", []string{"dir", "import", "--file", big}, exitError, "larger than 10 MiB"},
		{"missing file", []string{"dir", "import", "--file", filepath.Join(t.TempDir(), "none.ldif")}, exitError, "read the file"},
		{"parse error", []string{"dir", "import", "--file", writeImport(t, "bad.ldif", "dn: ou=a,dc=example,dc=org\nou: a\n\nchangetype: delete\n")}, exitError, "line 4"},
		{"update on apply", []string{"dir", "apply", "--file", writeImport(t, "p.ldif", ctlImportLDIF), "--update"}, exitUsage, "update"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runApp(t, "", false, append(append([]string{}, conn...), tc.args...)...)
			if res.code != tc.code || !strings.Contains(res.stdout+res.stderr, tc.want) {
				t.Fatalf("exit %d (want %d)\n%s%s", res.code, tc.code, res.stdout, res.stderr)
			}
		})
	}
	if _, n, _ := d.Users(directory.Query{}); n != 0 {
		t.Fatalf("a refusal created %d users", n)
	}
}

// ctlSource is a server of [migration] in memory: the users filter finds
// one user, every other search nothing.
type ctlSource struct{ users *ldapfilter.Filter }

func (s ctlSource) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	if req.Filter != s.users {
		return &upstream.Result{}, nil
	}
	return &upstream.Result{Entries: []upstream.Entry{{DN: "uid=bob,dc=example,dc=org", Attrs: map[string][]string{
		"objectclass": {"inetOrgPerson"}, "uid": {"bob"}, "cn": {"Bob Example"}, "sn": {"Example"},
		"entryuuid": {"6f1d2c3b-4a59-4e68-9d7c-8b9a0f1e2d3c"},
	}}}}, nil
}

// TestDirImportCommands_Source: dir import --source checks the server
// and imports it after the confirmation; a repeat changes nothing.
func TestDirImportCommands_Source(t *testing.T) {
	users, err := ldapfilter.Parse("(objectClass=inetOrgPerson)")
	if err != nil {
		t.Fatal(err)
	}
	groups, err := ldapfilter.Parse("(objectClass=groupOfNames)")
	if err != nil {
		t.Fatal(err)
	}
	src := &migrate.Source{Server: ctlSource{users: users}, URL: "ldaps://dc.example.org", Kind: "generic", BaseDN: "dc=example,dc=org", Users: users, Groups: groups, KeepTree: true}
	var d *directory.Directory
	r := newDirAPIWithMod(t, directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true}, func(o *api.Options, dir *directory.Directory) {
		d = dir
		o.Importer = &migrate.Importer{Dir: dir, Vault: &memVault{}, Source: func() *migrate.Source { return src },
			Account: func(u directory.User) vault.Account { return vault.Account{Key: "id:" + u.ID, Name: u.UID} }}
	})
	conn := r.conns(t)["tcp"]
	run := func(args ...string) cliResult {
		return runApp(t, "", false, append(append([]string{}, conn...), args...)...)
	}
	if res := run("dir", "import", "--source"); res.code != exitOK || !strings.Contains(res.stdout, "nothing changed") {
		t.Fatalf("check: %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	if _, n, _ := d.Users(directory.Query{}); n != 0 {
		t.Fatalf("a check created %d users", n)
	}
	if res := run("dir", "import", "--source", "--apply", "--yes"); res.code != exitOK || !strings.Contains(res.stdout, "imported") {
		t.Fatalf("apply: %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	if _, n, _ := d.Users(directory.Query{Name: "bob"}); n != 1 {
		t.Fatalf("users: %d", n)
	}
	if res := run("dir", "apply", "--source", "--yes"); res.code != exitOK || !strings.Contains(res.stdout, "matches the server") {
		t.Fatalf("repeat: %d\n%s%s", res.code, res.stdout, res.stderr)
	}
}
