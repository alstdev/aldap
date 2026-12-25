package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"aldap/internal/directory"
	"aldap/internal/events/schematest"
	"aldap/internal/ldapfilter"
	"aldap/internal/migrate"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// importVault keeps the hashes of an import in memory.
type importVault struct {
	mu     sync.Mutex
	hashes map[string]string
}

func (v *importVault) ImportedScheme(value string) (string, error) {
	return vault.ImportedScheme(value)
}

func (v *importVault) HasOwn(string) (bool, error) { return false, nil }

func (v *importVault) HasImported(key, value string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return value != "" && v.hashes[key] == value, nil
}

func (v *importVault) ImportHash(a vault.Account, value string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, err := vault.ImportedScheme(value); err != nil {
		return false, err
	}
	if v.hashes == nil {
		v.hashes = map[string]string{}
	}
	v.hashes[a.Key] = value
	return true, nil
}

// importHash is a salted SHA-1 of a test password; it must never be in
// an answer.
const importHash = "{SSHA}axjXroWdrjIVf38p0IUbdYaQZtQBAgMEBQYHCA=="

const importLDIF = `dn: ou=staff,dc=example,dc=org
objectClass: organizationalUnit
ou: staff

dn: uid=ann,ou=staff,dc=example,dc=org
objectClass: inetOrgPerson
uid: ann
cn: Ann Example
sn: Example
mail: ann@example.org
userPassword: ` + importHash + `
`

func newImportEnv(t *testing.T) (*env, *directory.Directory, *importVault) {
	t.Helper()
	e, d := newDirEnv(t)
	v := &importVault{}
	e.s.o.Importer = &migrate.Importer{Dir: d, Vault: v, Events: e.bus, Now: e.clk.now,
		Account: func(u directory.User) vault.Account { return vault.Account{Key: "id:" + u.ID, Name: u.UID} }}
	return e, d, v
}

func hasUser(t *testing.T, d *directory.Directory, uid string) bool {
	t.Helper()
	_, n, err := d.Users(directory.Query{Name: uid})
	if err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func importPath(q url.Values) string { return "/v1/dir/import?" + q.Encode() }

type importAnswer struct {
	Error  string         `json:"error"`
	Code   string         `json:"code"`
	Line   int            `json:"line"`
	Report migrate.Report `json:"report"`
	// Applied is set by Apply only.
	Applied bool   `json:"applied"`
	Confirm string `json:"confirm"`
}

// TestDirImport_CheckThenApply: a check changes nothing and gives a
// confirmation; the import with it creates exactly the checked entries,
// keeps the hash and sends dir_import; no answer holds the hash.
func TestDirImport_CheckThenApply(t *testing.T) {
	t.Parallel()
	e, d, v := newImportEnv(t)
	q := url.Values{"format": {"ldif"}}
	w := e.do("POST", importPath(q), tokDirW, importLDIF)
	if w.Code != http.StatusOK {
		t.Fatalf("check: %d %s", w.Code, w.Body.String())
	}
	check := decode[importAnswer](t, w)
	if check.Applied || check.Confirm == "" || check.Report.Users.Create != 1 || check.Report.Units.Create != 1 || check.Report.Passwords.Moved != 1 {
		t.Fatalf("check: %s", w.Body.String())
	}
	if hasUser(t, d, "ann") {
		t.Fatal("a check changed the directory")
	}
	// Without the confirmation nothing changes; the answer is a new check.
	q.Set("apply", "true")
	w = e.do("POST", importPath(q), tokDirW, importLDIF)
	if a := decode[importAnswer](t, w); w.Code != http.StatusConflict || a.Code != "confirm" || a.Confirm == "" || a.Report.Users.Create != 1 {
		t.Fatalf("without confirm: %d %s", w.Code, w.Body.String())
	}
	// A confirmation of another file does not hold.
	q.Set("confirm", check.Confirm)
	w = e.do("POST", importPath(q), tokDirW, strings.Replace(importLDIF, "Ann Example", "Ann Other", 1))
	if a := decode[importAnswer](t, w); w.Code != http.StatusConflict || a.Code != "confirm" {
		t.Fatalf("other file: %d %s", w.Code, w.Body.String())
	}
	w = e.do("POST", importPath(q), tokDirW, importLDIF)
	if w.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", w.Code, w.Body.String())
	}
	if a := decode[importAnswer](t, w); !a.Applied || a.Confirm != "" || a.Report.Passwords.Stored != 1 {
		t.Fatalf("apply: %s", w.Body.String())
	}
	users, _, err := d.Users(directory.Query{Name: "ann"})
	if err != nil || len(users) != 1 {
		t.Fatalf("users: %v %v", users, err)
	}
	if v.hashes["id:"+users[0].ID] != importHash {
		t.Fatalf("hash not kept: %v", v.hashes)
	}
	recs := e.records("dir_import")
	if len(recs) != 1 || recs[0].Data["by"] != "t-"+ScopeDirWrite {
		t.Fatalf("dir_import: %+v", recs)
	}
	all := e.bus.Since(0, 0)
	schematest.Check(t, all...)
	out, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), importHash[6:30]) || strings.Contains(w.Body.String(), importHash[6:30]) {
		t.Fatal("the hash is in an event or an answer")
	}
}

// TestStage38d_ImportBirthDate: an import changes a date of birth with the
// scope admin only (SPEC §43.11), and the refusal is an event without the
// date.
func TestStage38d_ImportBirthDate(t *testing.T) {
	t.Parallel()
	e, d, _ := newImportEnv(t)
	ldif := strings.Replace(importLDIF, "userPassword: "+importHash+"\n", "dateOfBirth: 19900514\n", 1)
	run := func(token string) *httptest.ResponseRecorder {
		q := url.Values{"format": {"ldif"}}
		w := e.do("POST", importPath(q), token, ldif)
		if w.Code == http.StatusOK {
			q.Set("apply", "true")
			q.Set("confirm", decode[importAnswer](t, w).Confirm)
			w = e.do("POST", importPath(q), token, ldif)
		}
		return w
	}
	if w := run(tokDirW); w.Code != http.StatusForbidden || decode[apiError](t, w).Code != "role_protected" {
		t.Errorf("token of dir:write: %d %s", w.Code, w.Body.String())
	}
	if hasUser(t, d, "ann") {
		t.Fatal("a refused import changed the directory")
	}
	if w := run(tokAdmin); w.Code != http.StatusOK || !hasUser(t, d, "ann") {
		t.Errorf("token of admin: %d %s", w.Code, w.Body.String())
	}
	for _, ev := range e.bus.Since(0, 0) {
		if strings.Contains(fmt.Sprint(ev.Data), "1990") {
			t.Errorf("the event has the date: %+v", ev)
		}
	}
}

// TestDirImport_Refusals: every bad call changes nothing and says why.
func TestDirImport_Refusals(t *testing.T) {
	e, d, _ := newImportEnv(t)
	big := strings.Repeat("#", migrate.MaxFile+1)
	for _, tc := range []struct {
		name, query, body, token string
		code                     int
		errCode                  string
	}{
		{"no format", "", importLDIF, tokDirW, http.StatusBadRequest, "bad_request"},
		{"other format", "format=json", importLDIF, tokDirW, http.StatusBadRequest, "bad_request"},
		{"bad update", "format=ldif&update=maybe", importLDIF, tokDirW, http.StatusBadRequest, "bad_request"},
		{"bad apply", "format=ldif&apply=2", importLDIF, tokDirW, http.StatusBadRequest, "bad_request"},
		{"long unit", "format=ldif&unit=" + strings.Repeat("a", maxIDLen+1), importLDIF, tokDirW, http.StatusBadRequest, "bad_request"},
		{"long confirm", "format=ldif&apply=true&confirm=" + strings.Repeat("a", maxConfirm+1), importLDIF, tokDirW, http.StatusBadRequest, "bad_request"},
		{"unknown unit", "format=ldif&unit=00000000-0000-4000-8000-000000000000", importLDIF, tokDirW, http.StatusNotFound, "not_found"},
		{"too large", "format=ldif", big, tokDirW, http.StatusRequestEntityTooLarge, "too_large"},
		{"read scope", "format=ldif", importLDIF, tokDirR, http.StatusForbidden, ""},
		{"no token", "format=ldif", importLDIF, "", http.StatusUnauthorized, ""},
		{"damaged confirm", "format=ldif&apply=true&confirm=AAAA", importLDIF, tokDirW, http.StatusConflict, "confirm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := e.do("POST", "/v1/dir/import?"+tc.query, tc.token, tc.body)
			if w.Code != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if tc.errCode != "" && decode[apiError](t, w).Code != tc.errCode {
				t.Fatalf("code: %s", w.Body.String())
			}
		})
	}
	// A file that does not parse names its line.
	w := e.do("POST", "/v1/dir/import?format=ldif", tokDirW, "dn: ou=a,dc=example,dc=org\nou: a\n\nchangetype: delete\n")
	if a := decode[importAnswer](t, w); w.Code != http.StatusBadRequest || a.Code != "format" || a.Line != 4 {
		t.Fatalf("format: %d %s", w.Code, w.Body.String())
	}
	if hasUser(t, d, "ann") {
		t.Fatal("a refusal changed the directory")
	}
	if recs := e.records("dir_import"); len(recs) != 0 {
		t.Fatalf("dir_import after refusals: %+v", recs)
	}
}

// TestDirImport_Changed: when the directory changes between the check
// and the import so that the report differs, nothing changes and the
// answer is 409 changed with the new check.
func TestDirImport_Changed(t *testing.T) {
	t.Parallel()
	e, d, _ := newImportEnv(t)
	q := url.Values{"format": {"ldif"}}
	check := decode[importAnswer](t, e.do("POST", importPath(q), tokDirW, importLDIF))
	staff, root := "staff", ""
	if _, err := d.CreateOU(directory.OUInput{Name: &staff, Parent: &root}, "test"); err != nil {
		t.Fatal(err)
	}
	q.Set("apply", "true")
	q.Set("confirm", check.Confirm)
	w := e.do("POST", importPath(q), tokDirW, importLDIF)
	a := decode[importAnswer](t, w)
	if w.Code != http.StatusConflict || a.Code != "changed" || a.Confirm == "" || a.Confirm == check.Confirm || a.Report.Units.Create != 0 {
		t.Fatalf("changed: %d %s", w.Code, w.Body.String())
	}
	if hasUser(t, d, "ann") {
		t.Fatal("a changed import changed the directory")
	}
	// The new check holds.
	q.Set("confirm", a.Confirm)
	if w := e.do("POST", importPath(q), tokDirW, importLDIF); w.Code != http.StatusOK {
		t.Fatalf("apply after changed: %d %s", w.Code, w.Body.String())
	}
}

// importSource is a server of [migration] in memory: the users filter
// finds one user, every other search nothing.
type importSource struct {
	users *ldapfilter.Filter
	err   error
}

func (s *importSource) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	if s.err != nil {
		return nil, s.err
	}
	if req.Filter != s.users {
		return &upstream.Result{}, nil
	}
	return &upstream.Result{Entries: []upstream.Entry{{DN: "uid=bob,dc=example,dc=org", Attrs: map[string][]string{
		"objectclass": {"inetOrgPerson"}, "uid": {"bob"}, "cn": {"Bob Example"}, "sn": {"Example"},
		"entryuuid": {"6f1d2c3b-4a59-4e68-9d7c-8b9a0f1e2d3c"},
	}}}}, nil
}

func newSourceEnv(t *testing.T, err error) (*env, *directory.Directory) {
	t.Helper()
	e, d, _ := newImportEnv(t)
	users, perr := ldapfilter.Parse("(objectClass=inetOrgPerson)")
	if perr != nil {
		t.Fatal(perr)
	}
	groups, perr := ldapfilter.Parse("(objectClass=groupOfNames)")
	if perr != nil {
		t.Fatal(perr)
	}
	src := &migrate.Source{Server: &importSource{users: users, err: err}, URL: "ldaps://dc.example.org", Kind: "generic",
		BaseDN: "dc=example,dc=org", Users: users, Groups: groups, KeepTree: true}
	e.s.o.Importer.(*migrate.Importer).Source = func() *migrate.Source { return src }
	return e, d
}

// TestDirImport_Source: an import from the server takes no file; its
// check and its import follow the same confirmation as those of a file.
func TestDirImport_Source(t *testing.T) {
	t.Parallel()
	e, d := newSourceEnv(t, nil)
	q := url.Values{"format": {"ldap"}}
	w := e.do("POST", importPath(q), tokDirW, "")
	check := decode[importAnswer](t, w)
	if w.Code != http.StatusOK || check.Confirm == "" || check.Report.Users.Create != 1 {
		t.Fatalf("check: %d %s", w.Code, w.Body.String())
	}
	q.Set("apply", "true")
	q.Set("confirm", check.Confirm)
	w = e.do("POST", importPath(q), tokDirW, "")
	if a := decode[importAnswer](t, w); w.Code != http.StatusOK || !a.Applied {
		t.Fatalf("apply: %d %s", w.Code, w.Body.String())
	}
	users, _, err := d.Users(directory.Query{Name: "bob"})
	if err != nil || len(users) != 1 || d.SourceOf(users[0].ID) != "6f1d2c3b-4a59-4e68-9d7c-8b9a0f1e2d3c" {
		t.Fatalf("users: %+v %v", users, err)
	}
	if recs := e.records("dir_import"); len(recs) != 1 || recs[0].Data["format"] != "ldap" {
		t.Fatalf("dir_import: %+v", recs)
	}
}

// TestDirImport_SourceRefusals: without a server, with a file or a unit,
// or with a server that does not answer, nothing changes.
func TestDirImport_SourceRefusals(t *testing.T) {
	e, _, _ := newImportEnv(t)
	w := e.do("POST", "/v1/dir/import?format=ldap", tokDirW, "")
	if w.Code != http.StatusConflict || decode[apiError](t, w).Code != "no_source" {
		t.Fatalf("no source: %d %s", w.Code, w.Body.String())
	}
	e, d := newSourceEnv(t, upstream.ErrUnavailable)
	for _, tc := range []struct {
		name, query, body string
		code              int
		errCode           string
	}{
		{"file", "format=ldap", importLDIF, http.StatusBadRequest, "bad_request"},
		{"unit", "format=ldap&unit=00000000-0000-4000-8000-000000000000", "", http.StatusBadRequest, "bad_request"},
		{"down", "format=ldap", "", http.StatusBadGateway, "source_unavailable"},
		{"down apply", "format=ldap&apply=true&confirm=AAAA", "", http.StatusBadGateway, "source_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := e.do("POST", "/v1/dir/import?"+tc.query, tokDirW, tc.body)
			if w.Code != tc.code || decode[apiError](t, w).Code != tc.errCode {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
		})
	}
	if hasUser(t, d, "bob") || len(e.records("dir_import")) != 0 {
		t.Fatal("a refusal changed the directory")
	}
}
