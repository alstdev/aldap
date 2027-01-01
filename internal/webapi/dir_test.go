package webapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/migrate"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/web/core"
)

// ownEnv is a panel of server.mode = standalone: the own directory over a
// real store and one administrator of the directory per role, each with
// connected 2FA, besides the emergency administrator.
type ownEnv struct {
	*env
	d        *directory.Directory
	p        *fakePanel
	admins   map[string]*fakeAdmin
	sessions map[string]Login
	people   string
	groups   string
	n        int
}

// newOwnEnv builds an ownEnv; units in Bases are the search bases of the
// profile "chat".
func newOwnEnv(t *testing.T, opts ...envOpt) *ownEnv {
	t.Helper()
	p := &fakePanel{}
	e, dir := dirEnv(t, append([]envOpt{withPanel(p)}, opts...)...)
	path := filepath.Join(t.TempDir(), "store")
	h1, h2 := storeHalf(t), storeHalf(t)
	if err := store.Init(path, h1, h2); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path)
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
	d := directory.New(st, directory.Options{Settings: directory.Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, MassGuard: 2,
		Bases: []directory.ProfileBase{{Profile: "chat", DN: "ou=service,dc=example,dc=org"}}}, Events: e.ev, Now: e.clk.now})
	if err := d.Load(); err != nil {
		t.Fatal(err)
	}
	e.s.o.Own = d
	e.s.o.Importer = &migrate.Importer{Dir: d, Vault: noVault{}, Events: e.ev, Now: e.clk.now,
		Account: func(u directory.User) vault.Account { return vault.Account{Key: "k-" + u.ID, Name: u.UID} }}
	e.s.o.SetCapture = func(*time.Time, string, string) error { return nil }
	o := &ownEnv{env: e, d: d, p: p, admins: map[string]*fakeAdmin{}, sessions: map[string]Login{}}
	// The sign-in moves the clock: it comes first, so the other sessions
	// start at the time the test starts at.
	o.sessions[KindEmergency] = e.login()
	for _, role := range []string{viewer, operator, admin} {
		a := &fakeAdmin{key: "k-own-" + role, name: "own-" + role, role: role, secret: []byte("own-2fa-secret-" + role + "-0123456")[:20], enrolled: true}
		dir.add(a)
		o.admins[role], o.sessions[role] = a, e.sessionOf(a)
	}
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range ous {
		switch u.DN {
		case "ou=people,dc=example,dc=org":
			o.people = u.ID
		case "ou=groups,dc=example,dc=org":
			o.groups = u.ID
		}
	}
	return o
}

func storeHalf(t *testing.T) []byte {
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

func ptr[T any](v T) *T { return &v }

// unreachableOwn is an own directory no call may reach: a check that must
// refuse first is tested with it, and a call that reaches it fails.
type unreachableOwn struct{ api.Directory }

// name returns a new unique name.
func (o *ownEnv) name(prefix string) string {
	o.n++
	return fmt.Sprintf("%s%d", prefix, o.n)
}

func (o *ownEnv) user(t *testing.T) directory.User {
	t.Helper()
	u, err := o.d.CreateUser(directory.UserInput{UID: ptr(o.name("user")), SN: ptr("Tester"), Parent: ptr(o.people)}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (o *ownEnv) group(t *testing.T, cn string, members ...string) directory.Group {
	t.Helper()
	g, err := o.d.CreateGroup(directory.GroupInput{CN: ptr(cn), Parent: ptr(o.groups), Members: &members}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (o *ownEnv) field(t *testing.T) directory.Field {
	t.Helper()
	f, err := o.d.CreateField(directory.FieldInput{Name: ptr(o.name("room")), Kind: ptr(directory.KindUser),
		Labels: &directory.Labels{EN: "Room", UK: "Кабінет"}, Type: ptr("string")}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (o *ownEnv) ou(t *testing.T, name string) directory.OU {
	t.Helper()
	u, err := o.d.CreateOU(directory.OUInput{Name: ptr(name), Parent: ptr("")}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// codeFor returns a 2FA code of who that was not used before: the clock
// moves one step first.
func (o *ownEnv) codeFor(who string) string {
	o.clk.add(totp.Period)
	if who == KindEmergency {
		return o.code()
	}
	return o.codeOf(o.admins[who].secret)
}

// confirmToken returns the confirmation of a mass action over ids.
func (o *ownEnv) confirmToken(t *testing.T, action string, ids ...string) string {
	t.Helper()
	_, err := o.d.Bulk(directory.BulkInput{Action: action, IDs: ids, Always: true}, "test")
	var ce *directory.BulkConfirmError
	if !errors.As(err, &ce) {
		t.Fatalf("no confirmation: %v", err)
	}
	return ce.Token
}

// touch keeps every session alive while the clock moves.
func (o *ownEnv) touch(t *testing.T) {
	t.Helper()
	for who, l := range o.sessions {
		if r := o.as(l, "GET", "session", nil); r.status != http.StatusOK {
			t.Fatalf("session of %s: %d %s", who, r.status, r.body)
		}
	}
}

func decodeBody[T any](t *testing.T, r resp) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.body, &v); err != nil {
		t.Fatalf("%d %s: %v", r.status, r.body, err)
	}
	return v
}

func dirRoutes() []Route {
	var out []Route
	for _, rt := range Routes() {
		if strings.HasPrefix(rt.Path, adminPrefix+"dir/") {
			out = append(out, rt)
		}
	}
	return out
}

// spec258 is the table of SPEC §25.8 over the calls that change the own
// directory: the lowest role, whether a fresh code is asked (sensitive)
// and whether a 2FA check of the confirmation window is (confirm).
var spec258 = map[string]struct {
	min                string
	sensitive, confirm bool
}{
	"POST dir/ous":               {admin, true, false},
	"PATCH dir/ous/{id}":         {admin, true, false},
	"POST dir/ous/{id}/delete":   {admin, false, true},
	"POST dir/users":             {operator, true, false},
	"PATCH dir/users/{id}":       {operator, true, false},
	"POST dir/users/{id}/delete": {admin, false, true},
	"POST dir/users/{id}/restore": {
		admin, true, false},
	"POST dir/users/{id}/groups": {operator, true, false},
	"POST dir/bulk/check":        {operator, false, false},
	"POST dir/bulk":              {operator, false, true},
	"POST dir/groups":            {admin, true, false},
	"PATCH dir/groups/{id}":      {admin, true, false},
	"POST dir/groups/{id}/members": {
		operator, true, false},
	"POST dir/groups/{id}/delete":  {admin, false, true},
	"POST dir/groups/{id}/restore": {admin, true, false},
	"POST dir/fields":              {admin, true, false},
	"PATCH dir/fields/{name}":      {admin, true, false},
	"POST dir/fields/{name}/delete": {
		admin, false, true},
	"POST dir/fields/{name}/restore": {admin, true, false},
	// The import (SPEC §26.1, §26.2): a check changes nothing; the import
	// asks for the 2FA check of a mass action.
	"POST dir/import/check": {admin, false, false},
	"POST dir/import":       {admin, false, true},
	// The end of keeping passwords at sign-in (SPEC §26.3) is a setting.
	"PUT dir/import/capture":    {admin, true, false},
	"DELETE dir/import/capture": {admin, true, false},
}

// adminViews are the readings of the own directory open to the role
// admin alone: a check of an import belongs to the administrator who
// made it, the source of an import is part of the server (SPEC §42.1),
// and the log of values is for administrators (SPEC §42.3).
var adminViews = map[string]bool{"GET dir/import/check/{id}": true, "GET dir/import": true, "GET dir/users/{id}/changes": true}

// TestRouteTable_SPEC258 pins the roles of the calls of the own directory
// to the table of SPEC §25.8; every one of them exists only in standalone.
func TestRouteTable_SPEC258(t *testing.T) {
	seen := map[string]bool{}
	for _, rt := range dirRoutes() {
		name := rt.Method + " " + strings.TrimPrefix(rt.Path, adminPrefix)
		if !rt.Own || !rt.Session || rt.App != AppAdmin {
			t.Errorf("%s: a call of the own directory of the admin panel, with a session", name)
		}
		if rt.Method == http.MethodGet {
			want := viewer
			if adminViews[name] {
				want = admin
			}
			if rt.MinRole != want || rt.Sensitive || rt.Confirm {
				t.Errorf("%s: viewing: role %s sensitive %v, want role %s without a fresh code", name, rt.MinRole, rt.Sensitive, want)
			}
			continue
		}
		want, ok := spec258[name]
		if !ok {
			t.Errorf("%s changes state but is not in the table of SPEC §25.8", name)
			continue
		}
		seen[name] = true
		if rt.MinRole != want.min || rt.Sensitive != want.sensitive || rt.Confirm != want.confirm {
			t.Errorf("%s: role %s sensitive %v confirm %v, want %+v", name, rt.MinRole, rt.Sensitive, rt.Confirm, want)
		}
	}
	for name := range spec258 {
		if !seen[name] {
			t.Errorf("%s of SPEC §25.8 has no route", name)
		}
	}
	for _, rt := range Routes() {
		if rt.Own && !strings.HasPrefix(rt.Path, adminPrefix+"dir/") && !slices.Contains(portalSelfRoutes, rt.Method+" "+rt.Path) {
			t.Errorf("%s %s: only the calls of the own directory depend on it", rt.Method, rt.Path)
		}
	}
}

func dirConcrete(path string) string {
	return strings.NewReplacer("{id}", "0f8c2a51-6b7e-4d3a-9c1e-2b5d7f9a0c3e", "{name}", "room").Replace(strings.TrimPrefix(path, adminPrefix))
}

// TestDir_NotStandalone is scenario 114: in proxy and vault the calls of
// the own directory do not exist for any session, and the token of the
// user page opens none of them in any mode.
func TestDir_NotStandalone(t *testing.T) {
	e, dir := dirEnv(t, withPanel(&fakePanel{}))
	sessions := map[string]Login{KindEmergency: e.login()}
	for _, role := range []string{viewer, operator, admin} {
		a := &fakeAdmin{key: "k-" + role, name: "the-" + role, role: role, secret: []byte("2fa-secret-of-" + role + "-0123")[:20], enrolled: true}
		dir.add(a)
		sessions[role] = e.sessionOf(a)
	}
	routes := dirRoutes()
	if len(routes) != 34 {
		t.Fatalf("%d calls of the own directory", len(routes))
	}
	for _, rt := range routes {
		for who, l := range sessions {
			if r := e.as(l, rt.Method, dirConcrete(rt.Path), nil); r.status != http.StatusNotFound || r.code() != "not_found" {
				t.Errorf("%s %s as %s: %d %s", rt.Method, rt.Path, who, r.status, r.body)
			}
		}
		r := e.do(req{method: rt.Method, path: adminPrefix + dirConcrete(rt.Path), token: adminToken})
		if r.status != http.StatusNotFound {
			t.Errorf("%s %s without a session: %d %s", rt.Method, rt.Path, r.status, r.body)
		}
	}
	var info SessionInfo
	if r := e.as(sessions[admin], "GET", "session", nil); json.Unmarshal(r.body, &info) != nil || info.ConfirmUntil != nil {
		t.Errorf("session outside standalone: %s", r.body)
	}

	o := newOwnEnv(t)
	for _, rt := range routes {
		r := o.do(req{method: rt.Method, path: adminPrefix + dirConcrete(rt.Path), token: adminToken, body: map[string]string{}})
		if r.status != http.StatusUnauthorized || r.code() != "session_required" {
			t.Errorf("standalone, %s %s without a session: %d %s", rt.Method, rt.Path, r.status, r.body)
		}
	}
	for _, x := range []*env{e, o.env} {
		for _, rt := range routes {
			r := x.do(req{method: rt.Method, path: adminPrefix + dirConcrete(rt.Path), token: portalToken, body: map[string]string{}})
			if r.status != http.StatusForbidden || r.code() != "wrong_role" {
				t.Errorf("%s %s with the token of the user page: %d %s", rt.Method, rt.Path, r.status, r.body)
			}
		}
	}
}

// prepared is a call of the own directory ready to run once; raw is a
// body sent as it is.
type prepared struct {
	path string
	body any
	raw  string
}

// send runs a prepared call as who.
func (o *ownEnv) send(who, method string, p prepared) resp {
	if p.raw == "" {
		return o.as(o.sessions[who], method, p.path, p.body)
	}
	l := o.sessions[who]
	return o.do(req{method: method, path: adminPrefix + p.path, token: adminToken, session: l.Session, csrf: l.CSRF, raw: p.raw,
		contentType: "application/octet-stream"})
}

// importFile is a file that creates a new user.
func (o *ownEnv) importFile() string {
	uid := o.name("imp")
	return "dn: uid=" + uid + ",ou=people,dc=old,dc=example,dc=org\nobjectClass: person\nuid: " + uid + "\nsn: Imported\n"
}

// importCheck checks a new file as who; a role that may not check gets
// a check that does not exist.
func (o *ownEnv) importCheck(t *testing.T, who string) ImportCheck {
	t.Helper()
	if who != KindEmergency && roleRank[who] < roleRank[admin] {
		return ImportCheck{ID: strings.Repeat("0", 32), Confirm: "none"}
	}
	r := o.send(who, http.MethodPost, prepared{path: "dir/import/check?format=ldif&name=people.ldif", raw: o.importFile()})
	c := decodeBody[ImportCheck](t, r)
	if r.status != http.StatusOK || c.ID == "" || c.Confirm == "" {
		t.Fatalf("check as %s: %d %s", who, r.status, r.body)
	}
	return c
}

// prepare makes the entries a call changes, so every role runs it on
// entries of its own; who is the role that runs it.
func (o *ownEnv) prepare(t *testing.T, rt Route, who string) prepared {
	t.Helper()
	name := rt.Method + " " + strings.TrimPrefix(rt.Path, adminPrefix)
	switch name {
	case "GET dir/import":
		return prepared{path: "dir/import"}
	case "POST dir/import/check":
		return prepared{path: "dir/import/check?format=ldif&name=people.ldif", raw: o.importFile()}
	case "GET dir/import/check/{id}":
		return prepared{path: "dir/import/check/" + o.importCheck(t, who).ID}
	case "POST dir/import":
		c := o.importCheck(t, who)
		return prepared{path: "dir/import", body: ImportRequest{ID: c.ID, Confirm: c.Confirm}}
	case "GET dir/info", "GET dir/ous", "GET dir/groups":
		return prepared{path: strings.TrimPrefix(rt.Path, adminPrefix)}
	case "GET dir/fields":
		return prepared{path: "dir/fields?kind=user"}
	case "GET dir/groups/{id}":
		return prepared{path: "dir/groups/" + o.group(t, o.name("team"), o.user(t).ID).ID}
	case "POST dir/groups":
		return prepared{path: "dir/groups", body: DirGroupInput{CN: ptr(o.name("team")), Parent: ptr(o.groups)}}
	case "PATCH dir/groups/{id}":
		return prepared{path: "dir/groups/" + o.group(t, o.name("team")).ID, body: DirGroupInput{Description: ptr("Team")}}
	case "POST dir/groups/{id}/members":
		return prepared{path: "dir/groups/" + o.group(t, o.name("team")).ID + "/members", body: DirGroupMembers{Add: o.user(t).UID}}
	case "POST dir/groups/{id}/delete":
		return prepared{path: "dir/groups/" + o.group(t, o.name("team")).ID + "/delete", body: DirConfirm{}}
	case "POST dir/groups/{id}/restore":
		g := o.group(t, o.name("team"))
		if _, err := o.d.DeleteGroup(g.ID, nil, "test"); err != nil {
			t.Fatal(err)
		}
		return prepared{path: "dir/groups/" + g.ID + "/restore"}
	case "GET dir/fields/{name}":
		return prepared{path: "dir/fields/" + o.field(t).Name}
	case "POST dir/fields":
		return prepared{path: "dir/fields", body: directory.FieldInput{Name: ptr(o.name("room")), Kind: ptr(directory.KindUser),
			Labels: &directory.Labels{EN: "Room", UK: "Кабінет"}, Type: ptr("string")}}
	case "PATCH dir/fields/{name}":
		return prepared{path: "dir/fields/" + o.field(t).Name, body: directory.FieldInput{Labels: &directory.Labels{EN: "Office", UK: "Офіс"}}}
	case "POST dir/fields/{name}/delete":
		return prepared{path: "dir/fields/" + o.field(t).Name + "/delete", body: DirFieldConfirm{}}
	case "POST dir/fields/{name}/restore":
		f := o.field(t)
		u := o.user(t)
		if _, err := o.d.UpdateUser(u.ID, directory.UserInput{Fields: map[string][]string{f.Name: {"214"}}}, "test"); err != nil {
			t.Fatal(err)
		}
		if _, err := o.d.DeleteField(f.Name, ptr(1), "test"); err != nil {
			t.Fatal(err)
		}
		return prepared{path: "dir/fields/" + f.Name + "/restore"}
	case "GET dir/entries":
		return prepared{path: "dir/entries?parent=" + o.people}
	case "GET dir/users/{id}":
		return prepared{path: "dir/users/" + o.user(t).ID}
	case "GET dir/users/{id}/changes":
		return prepared{path: "dir/users/" + o.user(t).ID + "/changes?limit=10"}
	case "POST dir/ous":
		return prepared{path: "dir/ous", body: directory.OUInput{Name: ptr(o.name("unit")), Parent: ptr(o.people)}}
	case "PATCH dir/ous/{id}":
		return prepared{path: "dir/ous/" + o.ou(t, o.name("unit")).ID, body: directory.OUInput{Name: ptr(o.name("renamed"))}}
	case "POST dir/ous/{id}/delete":
		return prepared{path: "dir/ous/" + o.ou(t, o.name("unit")).ID + "/delete", body: DirConfirm{}}
	case "POST dir/users":
		return prepared{path: "dir/users", body: directory.UserInput{UID: ptr(o.name("new")), SN: ptr("Tester"), Parent: ptr(o.people)}}
	case "PATCH dir/users/{id}":
		return prepared{path: "dir/users/" + o.user(t).ID, body: directory.UserInput{Title: ptr("Engineer"), Disabled: ptr(true)}}
	case "POST dir/users/{id}/delete":
		return prepared{path: "dir/users/" + o.user(t).ID + "/delete", body: DirConfirm{}}
	case "POST dir/users/{id}/restore":
		u := o.user(t)
		if _, err := o.d.DeleteUser(u.ID, nil, "test"); err != nil {
			t.Fatal(err)
		}
		return prepared{path: "dir/users/" + u.ID + "/restore"}
	case "POST dir/users/{id}/groups":
		g := o.group(t, o.name("team"))
		return prepared{path: "dir/users/" + o.user(t).ID + "/groups", body: DirMembers{Join: g.ID}}
	case "PUT dir/import/capture":
		return prepared{path: "dir/import/capture", body: CaptureRequest{Until: ptr(o.clk.now().Add(30 * 24 * time.Hour))}}
	case "DELETE dir/import/capture":
		return prepared{path: "dir/import/capture"}
	case "POST dir/bulk/check":
		return prepared{path: "dir/bulk/check", body: DirBulkRequest{Action: directory.BulkDisable, IDs: []string{o.user(t).ID}}}
	case "POST dir/bulk":
		id := o.user(t).ID
		return prepared{path: "dir/bulk", body: DirBulkRequest{Action: directory.BulkDisable, IDs: []string{id}, Confirm: o.confirmToken(t, directory.BulkDisable, id)}}
	}
	t.Fatalf("no preparation for %s", name)
	return prepared{}
}

func (o *ownEnv) audited() int { return o.ev.count(events.AdminAction, "") }

// TestDir_Roles is scenario 113: every action of SPEC §25.8 for every
// role. A role below the table is refused before anything changes; a
// sensitive action asks for a fresh code after step_up_after, a deletion
// and a mass action after the confirmation window, and those take the
// code in their body. Every change is audited.
func TestDir_Roles(t *testing.T) {
	o := newOwnEnv(t)
	rank := func(who string) int {
		if who == KindEmergency {
			return roleRank[admin]
		}
		return roleRank[who]
	}
	who := []string{viewer, operator, admin, KindEmergency}
	routes := dirRoutes()
	run := func(phase string, check func(rt Route, who string, p prepared, r resp)) {
		for _, rt := range routes {
			for _, w := range who {
				p := o.prepare(t, rt, w)
				changes := o.ev.count(events.DirChanged, "")
				r := o.send(w, rt.Method, p)
				if rank(w) < roleRank[rt.MinRole] {
					if r.status != http.StatusForbidden || r.code() != "forbidden" {
						t.Errorf("%s: %s %s as %s: %d %s, want forbidden", phase, rt.Method, rt.Path, w, r.status, r.body)
					}
					if n := o.ev.count(events.DirChanged, ""); n != changes {
						t.Errorf("%s: %s %s as %s changed the directory", phase, rt.Method, rt.Path, w)
					}
					continue
				}
				check(rt, w, p, r)
			}
		}
	}
	run("fresh", func(rt Route, w string, _ prepared, r resp) {
		if r.status < 200 || r.status > 299 {
			t.Errorf("fresh: %s %s as %s: %d %s", rt.Method, rt.Path, w, r.status, r.body)
		}
	})
	if n := o.audited(); n == 0 {
		t.Fatal("no change was audited")
	}
	for _, ev := range o.ev.all() {
		if ev.Event != events.AdminAction {
			continue
		}
		a, _ := ev.Data["action"].(string)
		if !strings.HasPrefix(a, "dir_") || ev.Data["by"] == "" || ev.ClientIP != browserIP {
			t.Errorf("audit: %+v", ev)
		}
	}

	// Past step_up_after and the window: a sensitive action asks for a
	// fresh code, a deletion and a mass action for a code in the body.
	o.clk.add(o.web.Admin.StepUpAfter.D() + time.Second)
	run("stale", func(rt Route, w string, _ prepared, r resp) {
		switch {
		case rt.Sensitive:
			if r.status != http.StatusForbidden || r.code() != "step_up_required" {
				t.Errorf("stale: %s %s as %s: %d %s, want step_up_required", rt.Method, rt.Path, w, r.status, r.body)
			}
		case rt.Confirm:
			if r.status != http.StatusForbidden || r.code() != "code_required" {
				t.Errorf("stale: %s %s as %s: %d %s, want code_required", rt.Method, rt.Path, w, r.status, r.body)
			}
		default:
			if r.status < 200 || r.status > 299 {
				t.Errorf("stale: %s %s as %s: %d %s", rt.Method, rt.Path, w, r.status, r.body)
			}
		}
	})
	if n := o.ev.count(events.WebLoginFail, ""); n != 0 {
		t.Errorf("%d failures without a code", n)
	}
	// A code in the body of a deletion or a mass action runs it at once.
	for _, rt := range routes {
		if !rt.Confirm {
			continue
		}
		for _, w := range who {
			if rank(w) < roleRank[rt.MinRole] {
				continue
			}
			o.clk.add(ConfirmWindow + time.Second)
			o.touch(t)
			p := o.prepare(t, rt, w)
			var body any
			switch b := p.body.(type) {
			case DirConfirm:
				b.Code = o.codeFor(w)
				body = b
			case DirBulkRequest:
				b.Code = o.codeFor(w)
				body = b
			case DirFieldConfirm:
				b.Code = o.codeFor(w)
				body = b
			case ImportRequest:
				b.Code = o.codeFor(w)
				body = b
			}
			if r := o.as(o.sessions[w], rt.Method, p.path, body); r.status < 200 || r.status > 299 {
				t.Errorf("with a code: %s %s as %s: %d %s", rt.Method, rt.Path, w, r.status, r.body)
			}
		}
	}
}

func (o *ownEnv) sessionInfo(t *testing.T, who string) SessionInfo {
	t.Helper()
	return decodeBody[SessionInfo](t, o.as(o.sessions[who], "GET", "session", nil))
}

// TestDir_ConfirmWindow covers the 2FA check of deletions and mass
// actions: it holds for five minutes, or step_up_after when shorter; a
// wrong code counts as a failed sign-in, a right one opens the window
// again; the session tells until when.
func TestDir_ConfirmWindow(t *testing.T) {
	o := newOwnEnv(t)
	start := o.clk.now()
	if got := o.sessionInfo(t, admin).ConfirmUntil; got == nil || !got.Equal(start.Add(ConfirmWindow)) {
		t.Fatalf("confirm_until: %v", got)
	}
	del := func(code string) resp {
		return o.as(o.sessions[admin], "POST", "dir/users/"+o.user(t).ID+"/delete", DirConfirm{Code: code})
	}
	o.clk.add(ConfirmWindow - time.Second)
	if r := del(""); r.status != http.StatusOK {
		t.Fatalf("within the window: %d %s", r.status, r.body)
	}
	o.clk.add(2 * time.Second)
	if r := del(""); r.status != http.StatusForbidden || r.code() != "code_required" {
		t.Fatalf("after the window: %d %s", r.status, r.body)
	}
	if got := o.sessionInfo(t, admin); got.ConfirmUntil != nil || got.StepUpRequired {
		t.Fatalf("after the window: %+v", got)
	}
	// A sensitive action still follows step_up_after.
	if r := o.as(o.sessions[admin], "POST", "dir/ous", directory.OUInput{Name: ptr("sales"), Parent: ptr("")}); r.status != http.StatusCreated {
		t.Fatalf("sensitive action within step_up_after: %d %s", r.status, r.body)
	}
	fails := o.ev.count(events.WebLoginFail, ReasonStepUpInvalid)
	if r := del("000000"); r.status != http.StatusForbidden || r.code() != "invalid_code" {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if o.ev.count(events.WebLoginFail, ReasonStepUpInvalid) != fails+1 {
		t.Fatal("a wrong code is not a failed check")
	}
	code := o.codeFor(admin)
	if r := del(code); r.status != http.StatusOK {
		t.Fatalf("right code: %d %s", r.status, r.body)
	}
	if r := del(""); r.status != http.StatusOK {
		t.Fatalf("within the new window: %d %s", r.status, r.body)
	}
	o.clk.add(ConfirmWindow + time.Second)
	if r := del(code); r.status != http.StatusForbidden || r.code() != "invalid_code" {
		t.Fatalf("a used code: %d %s", r.status, r.body)
	}
	now := o.clk.now()
	if r := del(o.codeFor(admin)); r.status != http.StatusOK {
		t.Fatalf("fresh code: %d %s", r.status, r.body)
	}
	if got := o.sessionInfo(t, admin).ConfirmUntil; got == nil || !got.After(now) {
		t.Fatalf("confirm_until after a code: %v", got)
	}

	// A shorter step_up_after shortens the window.
	short := newOwnEnv(t, func(w *config.Web, _ *config.Ratelimit, _ *Options) {
		w.Admin.StepUpAfter = config.Duration(2 * time.Minute)
	})
	if got := short.sessionInfo(t, admin).ConfirmUntil; got == nil || !got.Equal(short.clk.now().Add(2*time.Minute)) {
		t.Fatalf("confirm_until with step_up_after = 2m: %v", got)
	}
	short.clk.add(2*time.Minute + time.Second)
	if r := short.as(short.sessions[admin], "POST", "dir/users/"+short.user(t).ID+"/delete", DirConfirm{}); r.code() != "code_required" {
		t.Fatalf("after step_up_after = 2m: %d %s", r.status, r.body)
	}
}

// TestDir_Bulk covers the mass actions of the panel: the list is always
// confirmed, an operator only disables, a list that changed since its
// confirmation is shown again.
func TestDir_Bulk(t *testing.T) {
	o := newOwnEnv(t)
	a, b, c, d := o.user(t), o.user(t), o.user(t), o.user(t)
	check := func(who, action string, ids ...string) (DirBulkCheck, resp) {
		r := o.as(o.sessions[who], "POST", "dir/bulk/check", DirBulkRequest{Action: action, IDs: ids})
		if r.status != http.StatusOK {
			return DirBulkCheck{}, r
		}
		return decodeBody[DirBulkCheck](t, r), r
	}
	uids := func(l []DirBulkUser) []string {
		out := make([]string, 0, len(l))
		for _, u := range l {
			out = append(out, u.UID)
		}
		return out
	}

	// One user is confirmed as well: below privacy.mass_guard too.
	got, r := check(operator, directory.BulkDisable, a.ID)
	if r.status != http.StatusOK || got.Confirm == "" || !slices.Equal(uids(got.Users), []string{a.UID}) || got.Users[0].DN != a.DN || got.Users[0].Parent != o.people {
		t.Fatalf("check: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[operator], "POST", "dir/bulk", DirBulkRequest{Action: directory.BulkDisable, IDs: []string{a.ID}}); r.status != http.StatusBadRequest {
		t.Fatalf("without the confirmation: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[operator], "POST", "dir/bulk", DirBulkRequest{Action: directory.BulkDisable, IDs: []string{a.ID}, Confirm: got.Confirm}); r.status != http.StatusOK {
		t.Fatalf("disable: %d %s", r.status, r.body)
	}
	if u, _ := o.d.User(a.ID); !u.Disabled {
		t.Fatal("not disabled")
	}

	// a is disabled already: it is listed apart.
	got, _ = check(operator, directory.BulkDisable, a.ID, b.ID, c.ID)
	if !slices.Equal(uids(got.Users), []string{b.UID, c.UID}) || !slices.Equal(uids(got.Unchanged), []string{a.UID}) {
		t.Fatalf("check with a disabled user: %+v", got)
	}
	// c is disabled in between: the list is shown again and nothing runs.
	if _, err := o.d.UpdateUser(c.ID, directory.UserInput{Disabled: ptr(true)}, "test"); err != nil {
		t.Fatal(err)
	}
	r = o.as(o.sessions[operator], "POST", "dir/bulk", DirBulkRequest{Action: directory.BulkDisable, IDs: []string{a.ID, b.ID, c.ID}, Confirm: got.Confirm})
	if r.status != http.StatusConflict || r.code() != "confirm" {
		t.Fatalf("changed list: %d %s", r.status, r.body)
	}
	again := decodeBody[dirFieldError](t, r).Check
	if again == nil || !slices.Equal(uids(again.Users), []string{b.UID}) || again.Confirm == "" {
		t.Fatalf("changed list: %s", r.body)
	}
	if u, _ := o.d.User(b.ID); u.Disabled {
		t.Fatal("a changed list ran")
	}
	if r := o.as(o.sessions[operator], "POST", "dir/bulk", DirBulkRequest{Action: directory.BulkDisable, IDs: []string{a.ID, b.ID, c.ID}, Confirm: again.Confirm}); r.status != http.StatusOK {
		t.Fatalf("confirmed again: %d %s", r.status, r.body)
	}

	// Deleting is for an admin.
	if _, r := check(operator, directory.BulkDelete, d.ID); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("operator check of delete: %d %s", r.status, r.body)
	}
	tok := o.confirmToken(t, directory.BulkDelete, d.ID)
	if r := o.as(o.sessions[operator], "POST", "dir/bulk", DirBulkRequest{Action: directory.BulkDelete, IDs: []string{d.ID}, Confirm: tok}); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("operator delete: %d %s", r.status, r.body)
	}
	got, _ = check(admin, directory.BulkDelete, d.ID)
	if r := o.as(o.sessions[admin], "POST", "dir/bulk", DirBulkRequest{Action: directory.BulkDelete, IDs: []string{d.ID}, Confirm: got.Confirm}); r.status != http.StatusOK {
		t.Fatalf("admin delete: %d %s", r.status, r.body)
	}
	if u, _ := o.d.User(d.ID); u.Deleted == nil {
		t.Fatal("not marked for deletion")
	}

	// Refused requests.
	many := make([]string, maxBulkPanel+1)
	for i := range many {
		many[i] = fmt.Sprintf("id-%d", i)
	}
	for name, body := range map[string]DirBulkRequest{
		"no users":       {Action: directory.BulkDisable},
		"too many users": {Action: directory.BulkDisable, IDs: many},
		"empty id":       {Action: directory.BulkDisable, IDs: []string{""}},
		"long id":        {Action: directory.BulkDisable, IDs: []string{strings.Repeat("x", maxIDLen+1)}},
		"other action":   {Action: "restore", IDs: []string{a.ID}},
	} {
		if r := o.as(o.sessions[admin], "POST", "dir/bulk/check", body); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if _, r := check(admin, directory.BulkDisable, "0f8c2a51-6b7e-4d3a-9c1e-2b5d7f9a0c3e"); r.status != http.StatusBadRequest || r.code() != "invalid" {
		t.Errorf("unknown user: %d %s", r.status, r.body)
	}
}

// TestDir_Entries covers the list of a unit: users first, then groups,
// counted by filter and cut in pages.
func TestDir_Entries(t *testing.T) {
	o := newOwnEnv(t)
	u1, u2, u3 := o.user(t), o.user(t), o.user(t)
	for _, cn := range []string{"alpha", "beta"} {
		if _, err := o.d.CreateGroup(directory.GroupInput{CN: ptr(cn), Parent: ptr(o.people)}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.d.DeleteUser(u3.ID, nil, "test"); err != nil {
		t.Fatal(err)
	}
	list := func(q string) (DirEntries, resp) {
		r := o.as(o.sessions[viewer], "GET", "dir/entries?parent="+o.people+q, nil)
		if r.status != http.StatusOK {
			return DirEntries{}, r
		}
		return decodeBody[DirEntries](t, r), r
	}
	names := func(l []DirEntry) []string {
		out := make([]string, 0, len(l))
		for _, e := range l {
			out = append(out, e.Kind+":"+e.Name)
		}
		return out
	}
	got, r := list("&per_page=3")
	want := DirCounts{All: 4, Users: 2, Groups: 2, Marked: 1}
	if r.status != http.StatusOK || got.Counts != want || got.Total != 4 ||
		!slices.Equal(names(got.Items), []string{"user:" + u1.UID, "user:" + u2.UID, "group:alpha"}) {
		t.Fatalf("page 1: %d %+v", r.status, got)
	}
	if got, _ = list("&per_page=3&page=2"); !slices.Equal(names(got.Items), []string{"group:beta"}) {
		t.Fatalf("page 2: %+v", got)
	}
	if got, _ = list("&show=groups"); !slices.Equal(names(got.Items), []string{"group:alpha", "group:beta"}) || got.Total != 2 {
		t.Fatalf("groups: %+v", got)
	}
	if got, _ = list("&show=marked"); len(got.Items) != 1 || got.Items[0].ID != u3.ID || got.Items[0].Deleted == nil {
		t.Fatalf("marked: %+v", got)
	}
	if got, _ = list("&page=9"); len(got.Items) != 0 || got.Total != 4 {
		t.Fatalf("past the end: %+v", got)
	}
	if _, r = list("&show=all,users"); r.status != http.StatusBadRequest {
		t.Fatalf("bad filter: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[viewer], "GET", "dir/entries?parent=0f8c2a51-6b7e-4d3a-9c1e-2b5d7f9a0c3e", nil); r.status != http.StatusNotFound {
		t.Fatalf("unknown unit: %d %s", r.status, r.body)
	}
	root := decodeBody[DirEntries](t, o.as(o.sessions[viewer], "GET", "dir/entries", nil))
	if root.Total != 0 {
		t.Fatalf("root: %+v", root)
	}
}

// TestDir_UserCard covers what the card adds to the entry: the groups
// through other groups, the number of the primary group and the account.
func TestDir_UserCard(t *testing.T) {
	o := newOwnEnv(t)
	u := o.user(t)
	primary, _, err := o.d.Groups(directory.Query{Name: "users", Limit: 1})
	if err != nil || len(primary) != 1 {
		t.Fatalf("the group users of the default tree: %v", err)
	}
	inner := o.group(t, "devs", u.ID)
	outer := o.group(t, "staff", inner.ID)
	top := o.group(t, "all", outer.ID)
	gone := o.group(t, "gone", inner.ID)
	if _, err := o.d.DeleteGroup(gone.ID, nil, "test"); err != nil {
		t.Fatal(err)
	}
	card := decodeBody[DirUserCard](t, o.as(o.sessions[viewer], "GET", "dir/users/"+u.ID, nil))
	nested := make([]string, 0, len(card.Nested))
	for _, g := range card.Nested {
		nested = append(nested, g.DN)
	}
	if !slices.Equal(nested, []string{outer.DN, top.DN}) || card.PrimaryGID != primary[0].GIDNumber || card.Account == nil || card.Account.Account != u.DN {
		t.Fatalf("card: %+v", card)
	}
	if _, err := o.d.DeleteUser(u.ID, nil, "test"); err != nil {
		t.Fatal(err)
	}
	card = decodeBody[DirUserCard](t, o.as(o.sessions[viewer], "GET", "dir/users/"+u.ID, nil))
	if card.Account != nil || card.Deleted == nil {
		t.Fatalf("card of a marked user: %+v", card)
	}
}

// TestDir_Refusals is scenario 115 at the level of the API: a refused
// value is named, a unit a profile searches in stays, a change made by
// another administrator meanwhile is reported.
func TestDir_Refusals(t *testing.T) {
	o := newOwnEnv(t)
	u := o.user(t)
	as := func(method, path string, body any) dirFieldError {
		r := o.as(o.sessions[admin], method, path, body)
		var e dirFieldError
		_ = json.Unmarshal(r.body, &e)
		if r.status < 400 {
			t.Errorf("%s %s: %d %s", method, path, r.status, r.body)
		}
		return e
	}
	for name, tc := range map[string]struct {
		method, path string
		body         any
		code, field  string
	}{
		"login taken":  {"POST", "dir/users", directory.UserInput{UID: ptr(u.UID), SN: ptr("Tester"), Parent: ptr(o.people)}, "exists", "uid"},
		"bad address":  {"PATCH", "dir/users/" + u.ID, directory.UserInput{Mail: ptr("not an address")}, "invalid", "mail"},
		"old version":  {"PATCH", "dir/users/" + u.ID, directory.UserInput{Title: ptr("Lead"), Version: ptr(u.Version - 1)}, "changed", ""},
		"unit in use":  {"PATCH", "dir/ous/" + o.ou(t, "service").ID, directory.OUInput{Name: ptr("services")}, "in_use", ""},
		"unit taken":   {"POST", "dir/ous", directory.OUInput{Name: ptr("people"), Parent: ptr("")}, "exists", "ou"},
		"not empty":    {"POST", "dir/ous/" + o.people + "/delete", DirConfirm{}, "not_empty", ""},
		"two groups":   {"POST", "dir/users/" + u.ID + "/groups", DirMembers{Join: o.people, Leave: o.people}, "bad_request", ""},
		"no group":     {"POST", "dir/users/" + u.ID + "/groups", DirMembers{}, "bad_request", ""},
		"unknown kind": {"GET", "dir/fields?kind=ou", nil, "bad_request", ""},
	} {
		if got := as(tc.method, tc.path, tc.body); got.Code != tc.code || got.Field != tc.field {
			t.Errorf("%s: %+v, want %s %s", name, got, tc.code, tc.field)
		}
	}
	if got := as("PATCH", "dir/ous/"+o.ouByDN(t, "ou=service,dc=example,dc=org"), directory.OUInput{Name: ptr("services")}); !reflect.DeepEqual(got.Profiles, []string{"chat"}) {
		t.Errorf("in use: %+v", got)
	}
	if _, err := o.d.DeleteUser(u.ID, nil, "test"); err != nil {
		t.Fatal(err)
	}
	g := o.group(t, "team")
	if got := as("POST", "dir/users/"+u.ID+"/groups", DirMembers{Join: g.ID}); got.Code != "deleted" {
		t.Errorf("join of a marked user: %+v", got)
	}
}

func (o *ownEnv) ouByDN(t *testing.T, dn string) string {
	t.Helper()
	ous, err := o.d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range ous {
		if u.DN == dn {
			return u.ID
		}
	}
	t.Fatalf("no unit %s", dn)
	return ""
}

// TestDir_Membership covers joining and leaving a group from the card.
func TestDir_Membership(t *testing.T) {
	o := newOwnEnv(t)
	u := o.user(t)
	g := o.group(t, "team")
	got := decodeBody[directory.User](t, o.as(o.sessions[operator], "POST", "dir/users/"+u.ID+"/groups", DirMembers{Join: g.ID}))
	if len(got.Groups) != 1 || got.Groups[0].ID != g.ID {
		t.Fatalf("join: %+v", got.Groups)
	}
	got = decodeBody[directory.User](t, o.as(o.sessions[operator], "POST", "dir/users/"+u.ID+"/groups", DirMembers{Leave: g.ID}))
	if len(got.Groups) != 0 {
		t.Fatalf("leave: %+v", got.Groups)
	}
	if n := o.ev.count(events.AdminAction, ""); n != 2 {
		t.Fatalf("%d audit events", n)
	}
}

// sshKey returns a new public key line.
func sshKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " " + comment
}

// TestWebClient_DirContract runs the calls of the own directory of the web
// client against this server: every answer decodes strictly and reads the
// same as the JSON of the server, and the refusals map to their errors.
func TestWebClient_DirContract(t *testing.T) {
	// Both the test calls and the client over TLS are allowed.
	o := newOwnEnv(t, func(w *config.Web, _ *config.Ratelimit, _ *Options) {
		for i := range w.Clients {
			w.Clients[i].AllowCIDRs = append(w.Clients[i].AllowCIDRs, "127.0.0.0/8")
		}
	})
	if _, err := o.d.CreateField(directory.FieldInput{Name: ptr("roomNumber2"), Kind: ptr(directory.KindUser),
		Labels: &directory.Labels{EN: "Room", UK: "Кабінет"}, Type: ptr(directory.TypeString)}, "test"); err != nil {
		t.Fatal(err)
	}
	c := liveClient(t, o.env, adminToken)
	ctx := context.Background()
	l := o.sessions[admin]
	who := core.Caller{Addr: netip.MustParseAddr(browserIP), Session: l.Session, CSRF: l.CSRF}
	followCookie(&who)
	same := func(name string, got any, err error, path string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r := o.as(l, "GET", path, nil)
		var raw any
		if err := json.Unmarshal(r.body, &raw); err != nil {
			t.Fatal(err)
		}
		if g := generic(t, got); !reflect.DeepEqual(g, raw) {
			t.Fatalf("%s differs:\n got %v\nwant %v", name, g, raw)
		}
	}

	info, err := c.AdminDirInfo(ctx, who)
	same("info", info, err, "dir/info")
	ous, err := c.AdminDirOUs(ctx, who)
	same("units", map[string]any{"items": ous, "total": len(ous)}, err, "dir/ous")

	expires := o.clk.now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	in := core.DirUserInput{UID: ptr("o.koval"), GivenName: ptr("Olena"), SN: ptr("Koval"), DisplayName: ptr("Olena K."), Mail: ptr("o.koval@example.org"),
		TelephoneNumber: &[]string{"+1 555 0100"}, Mobile: &[]string{"+1 555 0101"}, Title: ptr("Accountant"), DepartmentNumber: ptr("Finance"),
		O: ptr("Example Org"), EmployeeNumber: ptr("1047"), Description: ptr("Books"), PreferredLanguage: ptr("uk"), Expires: &expires,
		UIDNumber: ptr(int64(10042)), HomeDirectory: ptr("/data/koval"), LoginShell: ptr("/bin/sh"), SSHPublicKey: &[]string{sshKey(t, "olena@laptop")},
		Fields: map[string][]string{"roomNumber2": {"214"}}, Parent: ptr(o.people)}
	u, err := c.AdminDirUserCreate(ctx, who, in)
	if err != nil {
		t.Fatal(err)
	}
	g := o.group(t, "team", u.ID)
	o.group(t, "staff", g.ID)
	card, err := c.AdminDirUser(ctx, who, u.ID)
	same("card", card, err, "dir/users/"+u.ID)
	if len(card.SSHKeys) != 1 || card.SSHKeys[0].Added == nil || len(card.Nested) != 1 || len(card.GroupInfo) != 1 || card.GroupInfo[0].CN != "team" || card.Account == nil || card.PrimaryGID == 0 || len(card.History) == 0 || card.Fields["roomNumber2"][0] != "214" {
		t.Fatalf("the card has empty fields: %+v", card)
	}
	entries, err := c.AdminDirEntries(ctx, who, core.DirEntryQuery{Parent: o.people, PerPage: 7})
	same("entries", entries, err, "dir/entries?parent="+o.people+"&per_page=7")
	if entries.Total != 1 || entries.Items[0].Expires == nil {
		t.Fatalf("entries: %+v", entries)
	}
	groups, err := c.AdminDirGroups(ctx, who, core.DirGroupQuery{Name: "team"})
	same("groups", groups, err, "dir/groups?name=team")
	if groups.Total != 1 || groups.Items[0].Users != 1 || groups.Counts.All != 1 {
		t.Fatalf("groups: %+v", groups)
	}
	all, err := c.AdminDirGroups(ctx, who, core.DirGroupQuery{Q: "a", Page: 1, PerPage: 1})
	same("a page of groups", all, err, "dir/groups?q=a&per_page=1")
	group, err := c.AdminDirGroup(ctx, who, g.ID, 1)
	same("group", group, err, "dir/groups/"+g.ID)
	if len(group.Members) != 1 || group.Members[0].Name != "o.koval" || len(group.MemberOf) != 1 || group.MemberOf[0].CN != "staff" || group.NestedUsers != 1 {
		t.Fatalf("group: %+v", group)
	}
	fields, err := c.AdminDirFields(ctx, who, core.DirKindUser)
	same("fields", map[string]any{"items": fields, "total": len(fields)}, err, "dir/fields?kind=user")
	field, err := c.AdminDirField(ctx, who, "roomNumber2")
	same("field", field, err, "dir/fields/roomNumber2")
	if field.Entries != 1 || field.Labels.UK != "Кабінет" {
		t.Fatalf("field: %+v", field)
	}

	// Changes.
	if _, err := c.AdminDirUserUpdate(ctx, who, u.ID, core.DirUserInput{Title: ptr("Lead"), Version: ptr(u.Version - 1)}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("an old version: %v", err)
	}
	var refusal *core.Error
	if _, err := c.AdminDirUserCreate(ctx, who, core.DirUserInput{UID: ptr("o.koval"), SN: ptr("Other"), Parent: ptr(o.people)}); !errors.As(err, &refusal) || refusal.Code != "exists" || refusal.Field != "uid" {
		t.Fatalf("a taken login: %v", err)
	}
	if _, err := c.AdminDirUserGroups(ctx, who, u.ID, "", g.ID); err != nil {
		t.Fatal(err)
	}
	unit, err := c.AdminDirOUCreate(ctx, who, core.DirOUInput{Name: ptr("sales"), Parent: ptr(o.people)})
	if err != nil || unit.Parent != o.people {
		t.Fatalf("new unit: %+v %v", unit, err)
	}
	if unit, err = c.AdminDirOUUpdate(ctx, who, unit.ID, core.DirOUInput{Name: ptr("sales-east")}); err != nil || unit.Name != "sales-east" {
		t.Fatalf("rename: %+v %v", unit, err)
	}

	// Deletions and mass actions: a code once the window passed.
	check, err := c.AdminDirBulkCheck(ctx, who, core.BulkDisable, []string{u.ID})
	if err != nil || len(check.Users) != 1 || check.Users[0].UID != "o.koval" || check.Confirm == "" {
		t.Fatalf("check: %+v %v", check, err)
	}
	sess, err := c.AdminSession(ctx, who)
	if err != nil || sess.ConfirmUntil == nil {
		t.Fatalf("session: %+v %v", sess, err)
	}
	o.clk.add(ConfirmWindow + time.Second)
	if _, err := c.AdminDirBulk(ctx, who, core.BulkDisable, []string{u.ID}, check.Confirm, ""); !errors.Is(err, core.ErrCodeRequired) {
		t.Fatalf("after the window: %v", err)
	}
	if err := c.AdminDirOUDelete(ctx, who, unit.ID, nil, "000000"); !errors.Is(err, core.ErrCode) {
		t.Fatalf("a wrong code: %v", err)
	}
	if err := c.AdminDirOUDelete(ctx, who, unit.ID, &unit.Version, o.codeFor(admin)); err != nil {
		t.Fatalf("delete a unit: %v", err)
	}
	if _, err := o.d.UpdateUser(u.ID, directory.UserInput{Title: ptr("Changed")}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AdminDirBulk(ctx, who, core.BulkDisable, []string{u.ID}, "1.stale", ""); !errors.As(err, &refusal) || refusal.Code != "confirm" || refusal.Check == nil || refusal.Check.Confirm == "" {
		t.Fatalf("a changed list: %v", err)
	}
	res, err := c.AdminDirBulk(ctx, who, core.BulkDisable, []string{u.ID}, refusal.Check.Confirm, "")
	if err != nil || len(res.Changed) != 1 {
		t.Fatalf("disable: %+v %v", res, err)
	}
	if u, err = c.AdminDirUserDelete(ctx, who, u.ID, nil, ""); err != nil || u.Deleted == nil {
		t.Fatalf("delete: %+v %v", u, err)
	}
	if u, err = c.AdminDirUserRestore(ctx, who, u.ID); err != nil || u.Deleted != nil {
		t.Fatalf("restore: %+v %v", u, err)
	}

	// Groups and fields.
	if _, err := c.AdminDirGroupMembers(ctx, who, g.ID, "o.koval", ""); err != nil {
		t.Fatalf("add a member by the login: %v", err)
	}
	if _, err := c.AdminDirGroupMembers(ctx, who, g.ID, "nobody", ""); !errors.As(err, &refusal) || refusal.Code != "unknown" || refusal.Field != "member" {
		t.Fatalf("an unknown member: %v", err)
	}
	ng, err := c.AdminDirGroupCreate(ctx, who, core.DirGroupInput{CN: ptr("sales"), Parent: ptr(o.groups), Description: ptr("Sales")})
	if err != nil || ng.CN != "sales" {
		t.Fatalf("new group: %+v %v", ng, err)
	}
	if ng, err = c.AdminDirGroupUpdate(ctx, who, ng.ID, core.DirGroupInput{CN: ptr("sales-east"), Version: &ng.Version}); err != nil || ng.CN != "sales-east" {
		t.Fatalf("rename a group: %+v %v", ng, err)
	}
	if ng, err = c.AdminDirGroupDelete(ctx, who, ng.ID, &ng.Version, ""); err != nil || ng.Deleted == nil {
		t.Fatalf("delete a group: %+v %v", ng, err)
	}
	if ng, err = c.AdminDirGroupRestore(ctx, who, ng.ID); err != nil || ng.Deleted != nil {
		t.Fatalf("restore a group: %+v %v", ng, err)
	}
	integer := core.FieldInteger
	if _, err := c.AdminDirFieldUpdate(ctx, who, "roomNumber2", core.DirFieldInput{Type: &integer}); !errors.As(err, &refusal) || refusal.Code != "confirm" || refusal.Count == nil || *refusal.Count != 1 {
		t.Fatalf("a new type: %v", err)
	}
	if field, err = c.AdminDirFieldUpdate(ctx, who, "roomNumber2", core.DirFieldInput{Type: &integer, Confirm: refusal.Count}); err != nil || field.Type != integer {
		t.Fatalf("a confirmed type: %+v %v", field, err)
	}
	if _, err := c.AdminDirFieldUpdate(ctx, who, "roomNumber2", core.DirFieldInput{Unique: ptr(true), Required: ptr(true)}); err != nil {
		t.Fatalf("required and unique: %v", err)
	}
	if _, err := c.AdminDirFieldDelete(ctx, who, "roomNumber2", nil, ""); !errors.As(err, &refusal) || refusal.Code != "confirm" || refusal.Count == nil || *refusal.Count != 1 {
		t.Fatalf("delete a field with values: %v", err)
	}
	if field, err = c.AdminDirFieldDelete(ctx, who, "roomNumber2", refusal.Count, ""); err != nil || field.Deleted == nil {
		t.Fatalf("delete a field: %+v %v", field, err)
	}
	if field, err = c.AdminDirFieldRestore(ctx, who, "roomNumber2"); err != nil || field.Deleted != nil {
		t.Fatalf("restore a field: %+v %v", field, err)
	}
	if _, err := c.AdminDirFieldCreate(ctx, who, core.DirFieldInput{Name: ptr("costCentre"), Kind: ptr(core.DirKindGroup),
		Labels: &core.DirLabels{EN: "Cost center", UK: "Центр витрат"}, Type: ptr(core.FieldString), Required: ptr(true)}); !errors.As(err, &refusal) || refusal.Code != "conflict" || refusal.Field != "required" || refusal.Count == nil || *refusal.Count < 3 {
		t.Fatalf("a required field of groups that exist: %v", err)
	}
}

// TestDirUserChanges is TESTING.md 449 on the calls of the console: the
// selection goes to the core, a selection that is none is refused, and the
// answers of the core keep their codes.
func TestDirUserChanges(t *testing.T) {
	o := newOwnEnv(t)
	p, ok := o.s.o.Panel.(*fakePanel)
	if !ok {
		t.Fatal("no admin panel")
	}
	p.cards = api.CardChanges{Days: 90, UID: "ivan", Entries: []directory.ValueChange{{ID: "0000000000000009", By: "alice", Field: "mail", To: []string{"ivan@example.org"}}}, More: true}
	id := o.user(t).ID
	path := "dir/users/" + id + "/changes"
	r := o.send(admin, http.MethodGet, prepared{path: path + "?limit=1&before=000000000000000a"})
	var out api.CardChanges
	if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK || !reflect.DeepEqual(out, p.cards) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if want := "card changes " + id + ` 1 "000000000000000a"`; !slices.Contains(p.calls, want) {
		t.Errorf("no call %q in %q", want, p.calls)
	}
	for _, q := range []string{"?limit=0", "?limit=501", "?before=zz", "?before=0009"} {
		if r := o.send(admin, http.MethodGet, prepared{path: path + q}); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", q, r.status, r.body)
		}
	}
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{directory.ErrNotFound, http.StatusNotFound, "not_found"},
		{directory.ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
		{api.ErrStoreLocked, http.StatusServiceUnavailable, "store_locked"},
	} {
		p.valuesErr = tc.err
		if r := o.send(admin, http.MethodGet, prepared{path: path}); r.status != tc.status || r.code() != tc.code {
			t.Errorf("%v: %d %s", tc.err, r.status, r.body)
		}
	}
}
