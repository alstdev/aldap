package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/directory"
)

// TestDir_DeleteRestoreBulk covers the routes of SPEC §25.9: a user and a
// group are marked and restored; a list selects them by the mark; a mass
// action above privacy.mass_guard answers the list with a confirmation
// that only this list can use.
func TestDir_DeleteRestoreBulk(t *testing.T) {
	e, d := newDirEnv(t)
	d.Configure(directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, MassGuard: 2})
	people, groups := e.ouID(t, "ou=people,dc=example,dc=org"), e.ouID(t, "ou=groups,dc=example,dc=org")
	ids := make([]string, 0, 3)
	for _, uid := range []string{"ann", "bob", "cid"} {
		w := e.do("POST", "/v1/dir/users", tokDirRW, `{"uid":"`+uid+`","sn":"S","parent":"`+people+`"}`)
		ids = append(ids, decode[directory.User](t, w).ID)
	}
	g := decode[directory.Group](t, e.do("POST", "/v1/dir/groups", tokDirRW, `{"cn":"team","parent":"`+groups+`","members":["`+ids[0]+`"]}`))

	if w := e.do("DELETE", "/v1/dir/users/"+ids[0]+"?version=9", tokDirRW, ""); w.Code != http.StatusConflict || decode[apiError](t, w).Code != "changed" {
		t.Errorf("stale version: %d %s", w.Code, w.Body.String())
	}
	w := e.do("DELETE", "/v1/dir/users/"+ids[0], tokDirRW, "")
	if u := decode[directory.User](t, w); w.Code != http.StatusOK || u.Deleted == nil {
		t.Fatalf("mark: %d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct {
		method, path, code string
		status             int
	}{
		{"DELETE", "/v1/dir/users/" + ids[0], "deleted", http.StatusConflict},
		{"PATCH", "/v1/dir/users/" + ids[0], "deleted", http.StatusConflict},
		{"POST", "/v1/dir/users/" + ids[1] + "/restore", "not_deleted", http.StatusConflict},
		{"DELETE", "/v1/dir/users/" + g.ID, "not_found", http.StatusNotFound},
		{"GET", "/v1/dir/users?deleted=maybe", "bad_request", http.StatusBadRequest},
	} {
		body := ""
		if c.method == "PATCH" {
			body = `{"title":"x"}`
		}
		tok := tokDirRW
		if c.method == "GET" {
			tok = tokDirR
		}
		if w := e.do(c.method, c.path, tok, body); w.Code != c.status || decode[apiError](t, w).Code != c.code {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body.String())
		}
	}
	for q, want := range map[string]int{"": 2, "?deleted=false": 2, "?deleted=true": 1, "?deleted=any": 3} {
		if l := decode[DirList[directory.User]](t, e.do("GET", "/v1/dir/users"+q, tokDirR, "")); l.Total != want {
			t.Errorf("users%s: %d, want %d", q, l.Total, want)
		}
	}
	if w := e.do("POST", "/v1/dir/users/"+ids[0]+"/restore", tokDirRW, ""); w.Code != http.StatusOK || decode[directory.User](t, w).Deleted != nil {
		t.Errorf("restore: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("DELETE", "/v1/dir/groups/"+g.ID, tokDirRW, ""); w.Code != http.StatusOK || decode[directory.Group](t, w).Deleted == nil {
		t.Errorf("mark group: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("POST", "/v1/dir/groups/"+g.ID+"/restore", tokDirRW, ""); w.Code != http.StatusOK {
		t.Errorf("restore group: %d %s", w.Code, w.Body.String())
	}

	// Mass actions: the read scope does not do them; three accounts ask
	// for the confirmation of this list.
	list := `"ids":["` + strings.Join(ids, `","`) + `"]`
	if w := e.do("POST", "/v1/dir/users/bulk", tokDirR, `{"action":"delete",`+list+`}`); w.Code != http.StatusForbidden {
		t.Errorf("bulk with dir:read: %d", w.Code)
	}
	if w := e.do("POST", "/v1/dir/users/bulk", tokDirRW, `{"action":"purge",`+list+`}`); w.Code != http.StatusBadRequest || decode[fieldError](t, w).Field != "action" {
		t.Errorf("unknown action: %d %s", w.Code, w.Body.String())
	}
	w = e.do("POST", "/v1/dir/users/bulk", tokDirRW, `{"action":"delete",`+list+`}`)
	bc := decode[bulkConfirm](t, w)
	if w.Code != http.StatusConflict || bc.Code != "confirm" || bc.Count != 3 || len(bc.Items) != 3 || bc.Confirm == "" {
		t.Fatalf("above the guard: %d %s", w.Code, w.Body.String())
	}
	if l := decode[DirList[directory.User]](t, e.do("GET", "/v1/dir/users?deleted=true", tokDirR, "")); l.Total != 0 {
		t.Fatalf("the refused call marked %d users", l.Total)
	}
	short := `"ids":["` + ids[0] + `","` + ids[1] + `"]`
	if w := e.do("POST", "/v1/dir/users/bulk", tokDirRW, fmt.Sprintf(`{"action":"delete",%s,"confirm":%q,"x":1}`, short, bc.Confirm)); w.Code != http.StatusBadRequest {
		t.Errorf("unknown key: %d", w.Code)
	}
	w = e.do("POST", "/v1/dir/users/bulk", tokDirRW, fmt.Sprintf(`{"action":"delete",%s,"confirm":%q}`, list, bc.Confirm))
	res := decode[directory.BulkResult](t, w)
	if w.Code != http.StatusOK || len(res.Changed) != 3 || len(res.Unchanged) != 0 {
		t.Fatalf("confirmed: %d %s", w.Code, w.Body.String())
	}
	// Two accounts at once without a confirmation; marked ones stay.
	w = e.do("POST", "/v1/dir/users/bulk", tokDirRW, `{"action":"disable",`+short+`}`)
	if res := decode[directory.BulkResult](t, w); w.Code != http.StatusOK || len(res.Changed) != 0 || len(res.Unchanged) != 2 {
		t.Errorf("disable marked: %d %s", w.Code, w.Body.String())
	}
}
