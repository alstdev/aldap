package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/changes"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/migrate"
	"aldap/internal/store"
)

// newDirEnv is an API with the own directory over a real store.
func newDirEnv(t *testing.T) (*env, *directory.Directory) {
	t.Helper()
	e := newEnv(t, nil)
	dir := filepath.Join(t.TempDir(), "store")
	h1, h2 := dirHalf(t), dirHalf(t)
	if err := store.Init(dir, h1, h2); err != nil {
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
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	d := directory.New(st, directory.Options{Settings: directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true}, Events: e.bus, Now: e.clk.now})
	if err := d.Load(); err != nil {
		t.Fatal(err)
	}
	e.s.o.Directory = d
	return e, d
}

func dirHalf(t *testing.T) []byte {
	t.Helper()
	text, err := store.NewHalf()
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.ParseHalf(text)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (e *env) ouID(t *testing.T, dn string) string {
	t.Helper()
	l := decode[DirList[directory.OU]](t, e.do("GET", "/v1/dir/ous", tokDirR, ""))
	for _, o := range l.Items {
		if o.DN == dn {
			return o.ID
		}
	}
	t.Fatalf("no unit %s", dn)
	return ""
}

// TestDir_Flow covers scenarios 100–104 over the API.
func TestDir_Flow(t *testing.T) {
	e, _ := newDirEnv(t)
	l := decode[DirList[directory.OU]](t, e.do("GET", "/v1/dir/ous", tokDirR, ""))
	if l.Total != 2 || len(l.Items) != 2 {
		t.Fatalf("default units: %+v", l)
	}
	people := e.ouID(t, "ou=people,dc=example,dc=org")

	w := e.do("POST", "/v1/dir/ous", tokDirRW, `{"ou":"sales","parent":"`+people+`"}`)
	sales := decode[directory.OU](t, w)
	if w.Code != http.StatusCreated || sales.DN != "ou=sales,ou=people,dc=example,dc=org" {
		t.Fatalf("create unit: %d %s", w.Code, w.Body.String())
	}
	w = e.do("POST", "/v1/dir/users", tokDirRW, `{"uid":"olena","givenName":"Olena","sn":"Kovalenko","mail":"olena@example.org","parent":"`+sales.ID+`"}`)
	u := decode[directory.User](t, w)
	if w.Code != http.StatusCreated || u.CN != "Olena Kovalenko" || u.Version != 1 {
		t.Fatalf("create user: %d %s", w.Code, w.Body.String())
	}
	// Refusals name the field and never echo the value.
	for _, tc := range []struct {
		body, code, field string
		status            int
	}{
		{`{"uid":"OLENA","sn":"K","parent":""}`, "invalid", "uid", http.StatusBadRequest},
		{`{"uid":"olena","sn":"K","parent":""}`, "exists", "uid", http.StatusConflict},
		{`{"uid":"petro","sn":"K","mail":"Olena@example.org","parent":""}`, "exists", "mail", http.StatusConflict},
		{`{"uid":"petro","sn":"K"}`, "invalid", "parent", http.StatusBadRequest},
		{`{"uid":"petro","sn":"K","parent":"","uidNumber":1000}`, "low_number", "uidNumber", http.StatusBadRequest},
	} {
		w := e.do("POST", "/v1/dir/users", tokDirRW, tc.body)
		fe := decode[fieldError](t, w)
		if w.Code != tc.status || fe.Code != tc.code || fe.Field != tc.field || fe.Error == "" {
			t.Errorf("%s: %d %s", tc.body, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "Olena@") || strings.Contains(w.Body.String(), "OLENA") {
			t.Errorf("%s: the answer echoes the value: %s", tc.body, w.Body.String())
		}
	}
	if w := e.do("POST", "/v1/dir/users", tokDirRW, `{"uid":"petro","sn":"K","parent":"","password":"x"}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bad_request") {
		t.Fatalf("unknown field: %d %s", w.Code, w.Body.String())
	}

	// Rename and move: entryUUID stays, the version guards the change.
	w = e.do("PATCH", "/v1/dir/users/"+u.ID, tokDirRW, `{"uid":"okovalenko","parent":"`+people+`","version":1}`)
	u2 := decode[directory.User](t, w)
	if w.Code != http.StatusOK || u2.ID != u.ID || u2.DN != "uid=okovalenko,ou=people,dc=example,dc=org" || u2.Version != 2 {
		t.Fatalf("rename and move: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("PATCH", "/v1/dir/users/"+u.ID, tokDirRW, `{"title":"x","version":1}`); w.Code != http.StatusConflict || decode[apiError](t, w).Code != "changed" {
		t.Fatalf("stale version: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/dir/users/"+u.ID, tokDirR, ""); w.Code != http.StatusOK || len(decode[directory.User](t, w).History) != 3 {
		t.Fatalf("show user: %d %s", w.Code, w.Body.String())
	}

	// Groups: nesting, a cycle refused.
	w = e.do("POST", "/v1/dir/groups", tokDirRW, `{"cn":"inner","parent":"","members":["`+u.ID+`"]}`)
	inner := decode[directory.Group](t, w)
	if w.Code != http.StatusCreated || len(inner.Members) != 1 {
		t.Fatalf("create group: %d %s", w.Code, w.Body.String())
	}
	w = e.do("POST", "/v1/dir/groups", tokDirRW, `{"cn":"outer","parent":"","members":["`+inner.ID+`"]}`)
	outer := decode[directory.Group](t, w)
	if w := e.do("PATCH", "/v1/dir/groups/"+inner.ID, tokDirRW, `{"add_members":["`+outer.ID+`"]}`); w.Code != http.StatusConflict || decode[fieldError](t, w).Code != "cycle" {
		t.Fatalf("cycle: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("PATCH", "/v1/dir/groups/"+outer.ID, tokDirRW, `{"description":"All"}`); w.Code != http.StatusOK {
		t.Fatalf("change group: %d %s", w.Code, w.Body.String())
	}
	if g := decode[directory.Group](t, e.do("GET", "/v1/dir/groups/"+inner.ID, tokDirR, "")); len(g.Groups) != 1 || g.Groups[0].ID != outer.ID {
		t.Fatalf("groups of inner: %+v", g)
	}
	gl := decode[DirList[directory.Group]](t, e.do("GET", "/v1/dir/groups?cn=OUTER", tokDirR, ""))
	if gl.Total != 1 || gl.Items[0].ID != outer.ID {
		t.Fatalf("group by name: %+v", gl)
	}

	// Units: not empty, then deleted.
	if w := e.do("DELETE", "/v1/dir/ous/"+people, tokDirRW, ""); w.Code != http.StatusConflict || decode[apiError](t, w).Code != "not_empty" {
		t.Fatalf("delete a unit with a user: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("PATCH", "/v1/dir/ous/"+sales.ID, tokDirRW, `{"parent":"`+sales.ID+`"}`); w.Code != http.StatusConflict || decode[fieldError](t, w).Field != "parent" {
		t.Fatalf("unit into itself: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("PATCH", "/v1/dir/ous/"+sales.ID, tokDirRW, `{"ou":"Sales"}`); w.Code != http.StatusOK || decode[directory.OU](t, w).Version != 2 {
		t.Fatalf("rename unit: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/dir/ous/"+sales.ID, tokDirR, ""); w.Code != http.StatusOK || len(decode[directory.OU](t, w).History) != 2 {
		t.Fatalf("show unit: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("DELETE", "/v1/dir/ous/"+sales.ID+"?version=1", tokDirRW, ""); w.Code != http.StatusConflict {
		t.Fatalf("delete with a stale version: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("DELETE", "/v1/dir/ous/"+sales.ID+"?version=2", tokDirRW, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete an empty unit: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/dir/ous/"+sales.ID, tokDirR, ""); w.Code != http.StatusNotFound {
		t.Fatalf("deleted unit: %d", w.Code)
	}

	// dir_changed names the token and the fields, never a value.
	changed := e.records(events.DirChanged)
	for _, r := range changed {
		if r.Data["by"] != "t-dir:both" && r.Data["by"] != directory.By {
			t.Errorf("by = %v", r.Data["by"])
		}
		for _, v := range []string{"Olena", "Kovalenko", "olena@example.org", "All"} {
			if strings.Contains(string(r.JSON()), v) {
				t.Errorf("dir_changed holds %q: %s", v, r.JSON())
			}
		}
	}
	if len(changed) < 10 {
		t.Fatalf("dir_changed events: %d", len(changed))
	}
	schematest.Check(t, e.bus.Since(0, 0)...)
}

// TestDir_Audit: every served call under /v1/dir emits api_call, reads
// included, and a refused one api_denied;
// the query string, which can hold a name, is not in it.
func TestDir_Audit(t *testing.T) {
	e, _ := newDirEnv(t)
	e.do("GET", "/v1/dir/users?q=hryhorii", tokDirR, "")
	e.do("GET", "/v1/dir/groups", tokEvents, "")
	w := httptestIPC(e, "POST", "/v1/dir/ous", `{"ou":"ipc","parent":""}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("IPC create: %d %s", w.Code, w.Body.String())
	}
	calls := e.records(events.APICall)
	if len(calls) != 2 {
		t.Fatalf("api_call events: %d", len(calls))
	}
	e.s.denials.Flush()
	if no := e.records(events.APIDenied); len(no) != 1 || no[0].Data["path"] != "/v1/dir/groups" || no[0].Data["token_name"] != "t-"+ScopeEventsRead {
		t.Errorf("api_denied: %+v", no)
	}
	want := []struct {
		path, token string
		status      float64
	}{{"/v1/dir/users", "t-" + ScopeDirRead, 200}, {"/v1/dir/ous", "ipc", 201}}
	for i, c := range calls {
		if c.Data["path"] != want[i].path || c.Data["token_name"] != want[i].token || toFloat(c.Data["status"]) != want[i].status {
			t.Errorf("api_call %d: %+v", i, c.Data)
		}
		if strings.Contains(string(c.JSON()), "hryhorii") {
			t.Errorf("api_call holds the query: %s", c.JSON())
		}
	}
	if r := e.records(events.DirChanged); len(r) == 0 || r[len(r)-1].Data["by"] != "ipc" {
		t.Fatalf("by of an IPC change: %+v", r)
	}
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case int:
		return float64(n)
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return -1
}

func httptestIPC(e *env, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.ipc.ServeHTTP(w, request(method, path, "", body))
	return w
}

// TestDir_Params refuses bad paging, versions and too long values.
func TestDir_Params(t *testing.T) {
	e, _ := newDirEnv(t)
	for _, p := range []string{
		"/v1/dir/users?limit=-1", "/v1/dir/users?limit=1001", "/v1/dir/users?limit=x", "/v1/dir/groups?offset=-5",
		"/v1/dir/users?q=" + strings.Repeat("a", 257), "/v1/dir/groups?cn=" + strings.Repeat("a", 257),
		"/v1/dir/users?parent=" + strings.Repeat("a", 65), "/v1/dir/users/" + strings.Repeat("a", 65),
	} {
		if w := e.do("GET", p, tokDirR, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", p[:min(len(p), 40)], w.Code, w.Body.String())
		}
	}
	for _, v := range []string{"0", "-1", "x"} {
		if w := e.do("DELETE", "/v1/dir/ous/x?version="+v, tokDirW, ""); w.Code != http.StatusBadRequest {
			t.Errorf("version %s: %d", v, w.Code)
		}
	}
	for _, uid := range []string{"ua", "ub", "uc"} {
		if w := e.do("POST", "/v1/dir/users", tokDirW, `{"uid":"`+uid+`","sn":"S","parent":""}`); w.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", w.Code, w.Body.String())
		}
	}
	l := decode[DirList[directory.User]](t, e.do("GET", "/v1/dir/users?parent=&limit=2&offset=1", tokDirR, ""))
	if l.Total != 3 || len(l.Items) != 2 || l.Items[0].UID != "ub" {
		t.Fatalf("page of the root: %+v", l)
	}
	if l := decode[DirList[directory.User]](t, e.do("GET", "/v1/dir/users?parent="+url.QueryEscape(e.ouID(t, "ou=people,dc=example,dc=org")), tokDirR, "")); l.Total != 0 || l.Items == nil {
		t.Fatalf("empty unit: %+v", l)
	}
	for _, p := range []string{"/v1/dir/users/nope", "/v1/dir/groups/nope", "/v1/dir/ous/nope"} {
		if w := e.do("GET", p, tokDirR, ""); w.Code != http.StatusNotFound || decode[apiError](t, w).Code != "not_found" {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/v1/dir/users/nope", "/v1/dir/groups/nope", "/v1/dir/ous/nope"} {
		if w := e.do("PATCH", p, tokDirW, `{"parent":""}`); w.Code != http.StatusNotFound {
			t.Errorf("PATCH %s: %d", p, w.Code)
		}
		if w := e.do("PATCH", p, tokDirW, "{"); w.Code != http.StatusBadRequest {
			t.Errorf("PATCH %s with broken JSON: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/v1/dir/users", "/v1/dir/groups", "/v1/dir/ous"} {
		if w := e.do("POST", p, tokDirW, "{"); w.Code != http.StatusBadRequest {
			t.Errorf("POST %s with broken JSON: %d", p, w.Code)
		}
		if w := e.do("POST", p, tokDirW, "{}"); w.Code != http.StatusBadRequest || decode[fieldError](t, w).Field == "" {
			t.Errorf("POST %s empty: %d %s", p, w.Code, w.Body.String())
		}
	}
}

// TestDir_NotStandalone: without the own directory every call is 404
// not_standalone; before Load it is 503 unavailable.
func TestDir_NotStandalone(t *testing.T) {
	e := newEnv(t, nil)
	var dirRoutes []Route
	for _, rt := range Routes() {
		if strings.HasPrefix(rt.Path, "/v1/dir/") {
			dirRoutes = append(dirRoutes, rt)
		}
	}
	if len(dirRoutes) != 28 {
		t.Fatalf("dir routes: %d", len(dirRoutes))
	}
	for _, rt := range dirRoutes {
		path, body := routeCall(rt)
		if w := e.do(rt.Method, path, tokAdmin, body); w.Code != http.StatusNotFound || decode[apiError](t, w).Code != "not_standalone" {
			t.Errorf("%s %s: %d %s", rt.Method, path, w.Code, w.Body.String())
		}
	}
	e2, _ := newDirEnv(t)
	notLoaded := directory.New(nil, directory.Options{})
	e2.s.o.Directory = notLoaded
	e2.s.o.Values = &cardLog{d: notLoaded}
	e2.s.o.Importer = &migrate.Importer{Dir: notLoaded}
	for _, rt := range dirRoutes {
		if rt.Path == "/v1/dir/import/capture" {
			continue // the end of keeping passwords does not read the directory
		}
		path, body := routeCall(rt)
		if rt.Method == http.MethodDelete {
			path += "?version=1"
		}
		if w := e2.do(rt.Method, path, tokAdmin, body); w.Code != http.StatusServiceUnavailable || decode[apiError](t, w).Code != "unavailable" {
			t.Errorf("not loaded: %s %s: %d %s", rt.Method, path, w.Code, w.Body.String())
		}
	}
}

// TestDir_OUInUse: a unit a profile searches in is not renamed, moved or
// deleted over the API either: 409 in_use names the profiles.
func TestDir_OUInUse(t *testing.T) {
	t.Parallel()
	e, d := newDirEnv(t)
	d.Configure(directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true,
		Bases: []directory.ProfileBase{{Profile: "chat", DN: "ou=people,dc=example,dc=org"}}})
	people := e.ouID(t, "ou=people,dc=example,dc=org")
	w := e.do("PATCH", "/v1/dir/ous/"+people, tokDirW, `{"ou":"staff"}`)
	if b := decode[apiError](t, w); w.Code != http.StatusConflict || b.Code != "in_use" || !strings.Contains(b.Error, "chat") {
		t.Fatalf("rename: %d %+v", w.Code, b)
	}
	if e.ouID(t, "ou=people,dc=example,dc=org") != people {
		t.Fatal("the unit changed")
	}
}

// TestDir_Capture: the end of keeping passwords at sign-in is set and
// reset with the scope admin; without a server in [migration] the answer
// says so.
func TestDir_Capture(t *testing.T) {
	t.Parallel()
	e, _ := newDirEnv(t)
	var got []*time.Time
	var fail error
	e.s.o.Capture = func(until *time.Time, _, _ string) error {
		got = append(got, until)
		return fail
	}
	until := time.Date(2027, 3, 31, 21, 59, 59, 0, time.UTC)
	if w := e.do(http.MethodPut, "/v1/dir/import/capture", tokDirW, `{"until":"2027-03-31T21:59:59Z"}`); w.Code != http.StatusForbidden {
		t.Fatalf("with the scope dir:write: %d", w.Code)
	}
	if w := e.do(http.MethodPut, "/v1/dir/import/capture", tokAdmin, `{"until":"2027-03-31T21:59:59Z"}`); w.Code != http.StatusNoContent {
		t.Fatalf("set: %d %s", w.Code, w.Body.String())
	}
	if w := e.do(http.MethodDelete, "/v1/dir/import/capture", tokAdmin, ""); w.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", w.Code, w.Body.String())
	}
	if len(got) != 2 || got[0] == nil || !got[0].Equal(until) || got[1] != nil {
		t.Fatalf("calls: %v", got)
	}
	for name, body := range map[string]string{"no until": `{}`, "zero until": `{"until":"0001-01-01T00:00:00Z"}`, "unknown field": `{"until":"2027-03-31T21:59:59Z","x":1}`, "not JSON": `{`} {
		if w := e.do(http.MethodPut, "/v1/dir/import/capture", tokAdmin, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if len(got) != 2 {
		t.Fatalf("a refused body reached the core: %v", got)
	}
	fail = fmt.Errorf("wrapped: %w", migrate.ErrNoSource)
	if w := e.do(http.MethodDelete, "/v1/dir/import/capture", tokAdmin, ""); w.Code != http.StatusConflict || decode[apiError](t, w).Code != "no_source" {
		t.Fatalf("without a source: %d %s", w.Code, w.Body.String())
	}
	fail = fmt.Errorf("wrapped: %w", ErrStoreLocked)
	if w := e.do(http.MethodPut, "/v1/dir/import/capture", tokAdmin, `{"until":"2027-03-31T21:59:59Z"}`); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("store locked: %d", w.Code)
	}
}

// cardLog answers the log of values of the users of a directory.
type cardLog struct {
	ValueLog
	d   *directory.Directory
	err error
	// views counts the answers.
	views int
}

func (l *cardLog) CardChanges(_ context.Context, id string, q changes.Query) (CardChanges, error) {
	if l.err != nil {
		return CardChanges{}, l.err
	}
	l.views++
	u, err := l.d.User(id)
	if err != nil {
		return CardChanges{}, err
	}
	list, more, err := l.d.Values(id, q.Before, q.Limit)
	return CardChanges{Days: 90, UID: u.UID, Entries: list, More: more}, err
}

// TestDirUserChanges is TESTING.md 449 on the API: the data of a user
// before and after its changes needs the scope admin; the scopes of the
// directory do not read it.
func TestDirUserChanges(t *testing.T) {
	e, d := newDirEnv(t)
	d.Configure(directory.Settings{BaseDN: "dc=example,dc=org", ValueDays: 90})
	people, uid, sn := "", "ivan", "Melnyk"
	u, err := d.CreateUser(directory.UserInput{UID: &uid, SN: &sn, Parent: &people}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, title := range []string{"Engineer", "Lead"} {
		if _, err := d.UpdateUser(u.ID, directory.UserInput{Title: &title}, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	path := "/v1/dir/users/" + u.ID + "/changes"
	if w := e.do("GET", path, tokAdmin, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no_store") {
		t.Errorf("no log: %d %s", w.Code, w.Body)
	}
	l := &cardLog{d: d}
	e.s.o.Values = l
	for _, tok := range []string{tokDirR, tokDirW} {
		if w := e.do("GET", path, tok, ""); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "Engineer") {
			t.Errorf("a scope of the directory: %d %s", w.Code, w.Body)
		}
	}
	if l.views != 0 {
		t.Errorf("%d readings refused later", l.views)
	}
	var out CardChanges
	w := e.do("GET", path+"?limit=1", tokAdmin, "")
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || out.UID != uid || !out.More || len(out.Entries) != 1 ||
		out.Entries[0].Field != "title" || out.Entries[0].From[0] != "Engineer" || out.Entries[0].To[0] != "Lead" || out.Entries[0].By != "alice" {
		t.Fatalf("the newest: %d %s", w.Code, w.Body)
	}
	w = e.do("GET", path+"?before="+out.Entries[0].ID, tokAdmin, "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Lead") || !strings.Contains(w.Body.String(), "Engineer") {
		t.Errorf("the one before: %d %s", w.Code, w.Body)
	}
	for q, status := range map[string]int{path + "?limit=0": 400, path + "?before=zz": 400, "/v1/dir/users/nobody/changes": 404} {
		if w := e.do("GET", q, tokAdmin, ""); w.Code != status {
			t.Errorf("%s: %d %s", q, w.Code, w.Body)
		}
	}
	for err, code := range map[error]string{ErrStoreLocked: "store_locked", directory.ErrUnavailable: "unavailable"} {
		l.err = err
		if w := e.do("GET", path, tokAdmin, ""); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), code) {
			t.Errorf("%v: %d %s", err, w.Code, w.Body)
		}
	}
	e.s.o.Directory = nil
	if w := e.do("GET", path, tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Errorf("not standalone: %d", w.Code)
	}
}
