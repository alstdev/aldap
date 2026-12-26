package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
)

// TestDir_Fields covers /v1/dir/fields (SPEC §25.5): definitions, values
// on users and groups, the counts asked before a new type or a deletion,
// the mark of a deleted field and its restore.
func TestDir_Fields(t *testing.T) {
	e, _ := newDirEnv(t)
	people := e.ouID(t, "ou=people,dc=example,dc=org")
	w := e.do("POST", "/v1/dir/fields", tokDirRW, `{"name":"room","kind":"user","type":"string","labels":{"en":"Room","uk":"Кімната"}}`)
	f := decode[directory.Field](t, w)
	if w.Code != http.StatusCreated || f.Name != "room" || !f.Personal || f.Version != 1 {
		t.Fatalf("create field: %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		body, code, field string
		status            int
	}{
		{`{"name":"mail","kind":"user","type":"string","labels":{"en":"M","uk":"П"}}`, "invalid", "name", http.StatusBadRequest},
		{`{"name":"Room","kind":"group","type":"string","labels":{"en":"M","uk":"П"}}`, "exists", "name", http.StatusConflict},
	} {
		w := e.do("POST", "/v1/dir/fields", tokDirRW, tc.body)
		fe := decode[fieldError](t, w)
		if w.Code != tc.status || fe.Code != tc.code || fe.Field != tc.field {
			t.Errorf("%s: %d %s", tc.body, w.Code, w.Body.String())
		}
	}
	w = e.do("POST", "/v1/dir/users", tokDirRW, `{"uid":"ann","sn":"A","parent":"`+people+`","uidNumber":12000,"fields":{"room":["12"]}}`)
	u := decode[directory.User](t, w)
	if w.Code != http.StatusCreated || u.UIDNumber != 12000 || !slices.Equal(u.Fields["room"], []string{"12"}) {
		t.Fatalf("user with a field and a number: %d %s", w.Code, w.Body.String())
	}
	w = e.do("POST", "/v1/dir/fields", tokDirRW, `{"name":"level","kind":"user","type":"integer","required":true,"labels":{"en":"L","uk":"Р"}}`)
	if fe := decode[fieldError](t, w); w.Code != http.StatusConflict || fe.Code != "conflict" || fe.Field != "required" || !strings.Contains(fe.Error, "1 entries") {
		t.Errorf("required with users: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("POST", "/v1/dir/users", tokDirRW, `{"uid":"bob","sn":"B","parent":"`+people+`","uidNumber":12000}`); w.Code != http.StatusConflict ||
		decode[fieldError](t, w).Field != "uidNumber" {
		t.Errorf("number in use: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("PATCH", "/v1/dir/users/"+u.ID, tokDirRW, `{"sshPublicKey":["ssh-dss AAAAB3NzaC1kc3M="]}`); w.Code != http.StatusBadRequest ||
		decode[fieldError](t, w).Field != "sshPublicKey" {
		t.Errorf("DSA key: %d %s", w.Code, w.Body.String())
	}

	// A new type asks for the count first.
	w = e.do("PATCH", "/v1/dir/fields/room", tokDirRW, `{"type":"integer"}`)
	ce := decode[confirmError](t, w)
	if w.Code != http.StatusConflict || ce.Code != "confirm" || ce.Count != 1 {
		t.Fatalf("type without confirm: %d %s", w.Code, w.Body.String())
	}
	w = e.do("PATCH", "/v1/dir/fields/ROOM", tokDirRW, `{"type":"integer","confirm":1}`)
	if f = decode[directory.Field](t, w); w.Code != http.StatusOK || f.Type != directory.TypeInteger || f.Entries != 1 {
		t.Fatalf("type with confirm: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("PATCH", "/v1/dir/fields/room", tokDirRW, `{"multi":true,"version":1}`); w.Code != http.StatusConflict || decode[apiError](t, w).Code != "changed" {
		t.Errorf("old version: %d %s", w.Code, w.Body.String())
	}

	// Delete: the count, then the mark; the values come back.
	w = e.do("DELETE", "/v1/dir/fields/room", tokDirRW, "")
	if ce = decode[confirmError](t, w); w.Code != http.StatusConflict || ce.Count != 1 {
		t.Fatalf("delete without confirm: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("DELETE", "/v1/dir/fields/room?confirm=x", tokDirRW, ""); w.Code != http.StatusBadRequest {
		t.Errorf("bad confirm: %d", w.Code)
	}
	w = e.do("DELETE", "/v1/dir/fields/room?confirm=1", tokDirRW, "")
	if f = decode[directory.Field](t, w); w.Code != http.StatusOK || f.Deleted == nil {
		t.Fatalf("delete with confirm: %d %s", w.Code, w.Body.String())
	}
	if got := decode[directory.User](t, e.do("GET", "/v1/dir/users/"+u.ID, tokDirR, "")); got.Fields != nil {
		t.Errorf("a deleted field in a user: %v", got.Fields)
	}
	l := decode[DirList[directory.Field]](t, e.do("GET", "/v1/dir/fields?kind=user", tokDirR, ""))
	if l.Total != 1 || l.Items[0].Deleted == nil {
		t.Errorf("list: %+v", l)
	}
	if w := e.do("GET", "/v1/dir/fields?kind=ou", tokDirR, ""); w.Code != http.StatusBadRequest {
		t.Errorf("bad kind: %d", w.Code)
	}
	w = e.do("POST", "/v1/dir/fields/room/restore", tokDirRW, "")
	if f = decode[directory.Field](t, w); w.Code != http.StatusOK || f.Deleted != nil {
		t.Fatalf("restore: %d %s", w.Code, w.Body.String())
	}
	if got := decode[directory.User](t, e.do("GET", "/v1/dir/users/"+u.ID, tokDirR, "")); !slices.Equal(got.Fields["room"], []string{"12"}) {
		t.Errorf("values after the restore: %v", got.Fields)
	}

	// A field without values goes at once; then it is unknown.
	e.do("POST", "/v1/dir/fields", tokDirRW, `{"name":"code","kind":"group","type":"string","labels":{"en":"Code","uk":"Код"}}`)
	if w := e.do("DELETE", "/v1/dir/fields/code", tokDirRW, ""); w.Code != http.StatusNoContent {
		t.Errorf("delete without values: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/dir/fields/code", tokDirR, ""); w.Code != http.StatusNotFound {
		t.Errorf("deleted field: %d", w.Code)
	}
	if w := e.do("GET", "/v1/dir/fields/"+strings.Repeat("a", 65), tokDirR, ""); w.Code != http.StatusBadRequest {
		t.Errorf("long name: %d", w.Code)
	}
	if w := e.do("POST", "/v1/dir/fields", tokDirR, `{}`); w.Code != http.StatusForbidden {
		t.Errorf("dir:read writes a field: %d", w.Code)
	}
	schematest.Check(t, e.bus.Since(0, 0)...)
	evs := e.records(events.DirChanged)
	kinds := 0
	for _, ev := range evs {
		if ev.Data["kind"] == directory.KindField {
			kinds++
		}
		if strings.Contains(string(ev.JSON()), `"12"`) {
			t.Errorf("an event carries a value: %s", ev.JSON())
		}
	}
	if kinds != 6 {
		t.Errorf("events of field definitions = %d, want 6", kinds)
	}
}
