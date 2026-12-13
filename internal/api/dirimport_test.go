package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"aldap/internal/directory"
	"aldap/internal/events/schematest"
	"aldap/internal/migrate"
	"aldap/internal/vault"
)

// importVault keeps the hashes of an import in memory.
type importVault struct {
	mu     sync.Mutex
	hashes map[string]string
}

func (v *importVault) HasOwn(string) (bool, error) { return false, nil }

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
