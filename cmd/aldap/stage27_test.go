package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"aldap/internal/totp"
	"aldap/internal/web"
	"aldap/internal/web/admin"
	webcore "aldap/internal/web/core"
)

const tPanelOrigin = "https://admin.example.org"

// ownPanel is the panel of the web container over a standalone daemon.
type ownPanel struct {
	t       *testing.T
	r       *running
	clk     *webClock
	secret  []byte
	srv     http.Handler
	logs    *strings.Builder
	cookies map[string]string
}

// startOwnPanel starts a standalone daemon with its web API and the panel
// over it, as the web container runs it.
func startOwnPanel(t *testing.T) *ownPanel {
	t.Helper()
	k := newStoreKeys(t)
	caDir := filepath.Join(t.TempDir(), "ca")
	text, _, sec := webTOML(t, freePort(t))
	body := fmt.Sprintf(`
[server]
mode = "standalone"
log_level = "debug"
log_format = "json"
shutdown_timeout = "2s"
ipc_socket = %q

[tls]
ca_dir = %q
auto_init = true
san = ["aldap.test"]

[vault.policy]
breached_check = "off"

[directory.local]
base_dn = "dc=example,dc=org"
%s
%s`, ipcPath(t), caDir, text, k.fileTOML())
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runOwn(t, path, "", caDir)
	clk := &webClock{t: time.Now().UTC().Truncate(time.Second)}
	r.d.opts.WebNow = clk.now
	rt, err := startWeb(context.Background(), r.d, r.controller())
	if err != nil {
		t.Fatalf("web: %v\n%s", err, r.logs.String())
	}
	t.Cleanup(rt.stop)
	ca, err := os.ReadFile(filepath.Join(caDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := webcore.New(webcore.Options{URL: "https://" + rt.addr, CA: ca, Token: tWebToken, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	p := &ownPanel{t: t, r: r, clk: clk, secret: sec, logs: &strings.Builder{}, cookies: map[string]string{}}
	log := slog.New(slog.NewTextHandler(p.logs, nil))
	h, err := admin.New(admin.Options{Core: client, Logger: log, Now: clk.now, Version: "v" + version})
	if err != nil {
		t.Fatal(err)
	}
	cfg := web.Default()
	cfg.CoreURL, cfg.CoreCAFile, cfg.TokenFile = "https://"+rt.addr, "/run/secrets/core-ca.pem", "/run/secrets/web-token"
	cfg.TLS = web.TLS{Cert: "/run/secrets/tls.crt", Key: "/run/secrets/tls.key"}
	cfg.AllowedHosts, cfg.BaseURL = []string{"admin.example.org"}, tPanelOrigin
	srv, err := web.NewServer(web.Options{Config: cfg, App: h, Fail: h.Fail, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	p.srv = srv.Handler()
	return p
}

// answer is an answer of the panel.
type answer struct {
	status   int
	location string
	body     string
}

// do sends a request of the browser and keeps its cookies.
func (p *ownPanel) do(method, target string, form url.Values) answer {
	p.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequestWithContext(context.Background(), method, tPanelOrigin+target, body)
	r.RemoteAddr = tBrowserAddr + ":40000"
	r.Header.Set("Accept-Language", "en")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", tPanelOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for name, value := range p.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	w := httptest.NewRecorder()
	p.srv.ServeHTTP(w, r)
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(p.cookies, ck.Name)
		} else {
			p.cookies[ck.Name] = ck.Value
		}
	}
	return answer{status: w.Code, location: w.Header().Get("Location"), body: w.Body.String()}
}

// code is a 2FA code of the emergency administrator of a new step.
func (p *ownPanel) code() string {
	p.clk.add(totp.Period)
	return totp.Code(p.secret, totp.Step(p.clk.now()))
}

// post sends a form of the signed-in administrator.
func (p *ownPanel) post(target string, form url.Values) answer {
	p.t.Helper()
	form.Set("csrf", p.cookies["__Host-aldap-admin-csrf"])
	return p.do(http.MethodPost, target, form)
}

// must fails unless the answer has the status.
func (p *ownPanel) must(what string, a answer, status int) answer {
	p.t.Helper()
	if a.status != status {
		p.t.Fatalf("%s: %d %s, want %d\n%s\n%s", what, a.status, a.location, status, a.body, p.logs.String())
	}
	return a
}

var reHiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// formOf returns the hidden fields of the form with the action.
func formOf(t *testing.T, body, action string) url.Values {
	t.Helper()
	i := strings.Index(body, `action="`+action+`"`)
	if i < 0 {
		t.Fatalf("no form %s in:\n%s", action, body)
	}
	end := strings.Index(body[i:], "</form>")
	v := url.Values{}
	for _, m := range reHiddenField.FindAllStringSubmatch(body[i:i+end], -1) {
		v.Add(m[1], strings.ReplaceAll(m[2], "&#43;", "+"))
	}
	v.Del("csrf")
	return v
}

// TestStage27_PanelOverStandalone is TESTING 113 and 116 on a real core:
// the emergency administrator creates a unit and a user through the
// pages, renames the user after the check of the DN, deletes the user as
// a mass action within five minutes of the 2FA check and with a code
// after them, and restores the user.
func TestStage27_PanelOverStandalone(t *testing.T) {
	p := startOwnPanel(t)
	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"},
		"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)

	page := p.must("directory", p.do(http.MethodGet, "/directory", nil), http.StatusOK)
	if !strings.Contains(page.body, "dc=example,dc=org") || !strings.Contains(page.body, `role="timer"`) {
		t.Fatalf("the directory page lacks the base DN or the countdown:\n%s", page.body)
	}

	a := p.must("unit", p.post("/directory/units", url.Values{"unit": {""}, "show": {"all"}, "page": {"1"}, "name": {"staff"}}), http.StatusSeeOther)
	unitURL, err := url.Parse(a.location)
	if err != nil {
		t.Fatal(err)
	}
	unit := unitURL.Query().Get("unit")
	if unit == "" {
		t.Fatalf("the new unit: %s", a.location)
	}

	form := url.Values{"unit": {unit}, "uid": {"o.koval"}, "given": {"Olena"}, "sn": {"Koval"}, "mail": {"o.koval@example.org"},
		"mobiles": {"+1 555 0101"}, "state": {"enabled"}}
	a = p.must("user", p.post("/directory/user/new", form), http.StatusSeeOther)
	cardURL, err := url.Parse(a.location)
	if err != nil {
		t.Fatal(err)
	}
	id := cardURL.Query().Get("id")
	card := p.must("card", p.do(http.MethodGet, "/directory/user?id="+url.QueryEscape(id), nil), http.StatusOK)
	if !strings.Contains(card.body, "uid=o.koval,ou=staff,dc=example,dc=org") || !strings.Contains(card.body, "Olena Koval") {
		t.Fatalf("the card:\n%s", card.body)
	}

	// The same user name again: the form keeps the values and names the
	// field (TESTING 115).
	again := p.must("taken", p.post("/directory/user/new", form), http.StatusUnprocessableEntity)
	if !strings.Contains(again.body, `id="uid-error"`) || !strings.Contains(again.body, `value="Olena"`) {
		t.Fatalf("the refused form:\n%s", again.body)
	}

	// A new user name changes the DN: the page shows it before saving.
	edit := p.must("edit", p.do(http.MethodGet, "/directory/user/edit?id="+url.QueryEscape(id), nil), http.StatusOK)
	change := formOf(t, edit.body, "/directory/user/edit")
	for k, v := range map[string]string{"unit": unit, "uid": "olena.koval", "given": "Olena", "sn": "Koval", "mail": "o.koval@example.org",
		"mobiles": "+1 555 0101", "state": "enabled"} {
		change.Set(k, v)
	}
	check := p.must("DN check", p.post("/directory/user/edit", change), http.StatusOK)
	if !strings.Contains(check.body, "uid=olena.koval,ou=staff,dc=example,dc=org") {
		t.Fatalf("the check of the DN:\n%s", check.body)
	}
	p.must("save", p.post("/directory/user/edit", with(formOf(t, check.body, "/directory/user/edit"), "dn", "1")), http.StatusSeeOther)
	card = p.must("card", p.do(http.MethodGet, "/directory/user?id="+url.QueryEscape(id), nil), http.StatusOK)
	if !strings.Contains(card.body, "uid=olena.koval,ou=staff,dc=example,dc=org") {
		t.Fatalf("the DN after the save:\n%s", card.body)
	}

	// A mass deletion within five minutes of the 2FA check: the list, then
	// the deletion without a code.
	list := p.must("list", p.post("/directory/bulk", url.Values{"unit": {unit}, "show": {"all"}, "page": {"1"}, "action": {"delete"}, "ids": {id}}), http.StatusOK)
	if strings.Contains(list.body, `name="code"`) || !strings.Contains(list.body, "olena.koval") {
		t.Fatalf("the confirmation within five minutes:\n%s", list.body)
	}
	p.must("mass deletion", p.post("/directory/bulk/run", formOf(t, list.body, "/directory/bulk/run")), http.StatusSeeOther)
	card = p.must("card", p.do(http.MethodGet, "/directory/user?id="+url.QueryEscape(id), nil), http.StatusOK)
	if !strings.Contains(card.body, "The user is marked for deletion") {
		t.Fatalf("the card after the deletion:\n%s", card.body)
	}
	p.must("restore", p.post("/directory/user/restore", url.Values{"id": {id}, "otp": {p.code()}}), http.StatusSeeOther)

	// Five minutes later the confirmation asks for a code; without it the
	// core refuses, with it the user is deleted.
	p.clk.add(6 * time.Minute)
	card = p.must("card", p.do(http.MethodGet, "/directory/user?id="+url.QueryEscape(id)+"&open=delete", nil), http.StatusOK)
	if strings.Contains(card.body, `role="timer"`) || !strings.Contains(card.body, `name="code"`) {
		t.Fatalf("the confirmation after five minutes:\n%s", card.body)
	}
	del := formOf(t, card.body, "/directory/user/delete")
	refused := p.must("no code", p.post("/directory/user/delete", del), http.StatusForbidden)
	if !strings.Contains(refused.body, `id="code-error"`) {
		t.Fatalf("the refusal without a code:\n%s", refused.body)
	}
	p.must("deletion", p.post("/directory/user/delete", with(del, "code", p.code())), http.StatusSeeOther)
	card = p.must("card", p.do(http.MethodGet, "/directory/user?id="+url.QueryEscape(id), nil), http.StatusOK)
	if !strings.Contains(card.body, "The user is marked for deletion") || !strings.Contains(card.body, `role="timer"`) {
		t.Fatalf("the card after the deletion with a code:\n%s", card.body)
	}

	// A unit with an entry is not deleted; the page says so.
	unitPage := p.must("unit page", p.do(http.MethodGet, "/directory?unit="+url.QueryEscape(unit), nil), http.StatusOK)
	if !strings.Contains(unitPage.body, "Only an empty unit can be deleted.") {
		t.Fatalf("the unit with an entry:\n%s", unitPage.body)
	}
	p.r.d.state.bus.Flush()
	for _, s := range []string{tRescuePass, totp.EncodeSecret(p.secret)} {
		if strings.Contains(p.logs.String(), s) || strings.Contains(p.r.logs.String(), s) {
			t.Fatal("a secret in the logs")
		}
	}
}

// TestStage27_GroupsAndFields is TESTING 113, 115 and 116 for groups and
// fields on a real core: the emergency administrator adds a field of
// users, creates two groups, adds members, is refused a cycle, renames a
// group after the check of the DN, is asked to confirm a new type of a
// field with values, and deletes a group and the field with the 2FA code.
func TestStage27_GroupsAndFields(t *testing.T) {
	p := startOwnPanel(t)
	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"},
		"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)

	// A field of users, then a user with a value of it.
	p.must("field", p.post("/fields/new", url.Values{"kind": {"user"}, "name": {"room"}, "len": {"Room"}, "luk": {"Кабінет"},
		"type": {"string"}, "personal": {"on"}}), http.StatusSeeOther)
	fields := p.must("fields", p.do(http.MethodGet, "/fields", nil), http.StatusOK)
	if !strings.Contains(fields.body, `href="/fields/field?name=room"`) {
		t.Fatalf("the list of fields:\n%s", fields.body)
	}
	tree := p.must("directory", p.do(http.MethodGet, "/directory", nil), http.StatusOK)
	people, groupsUnit := unitOf(t, tree.body, "people"), unitOf(t, tree.body, "groups")
	p.must("user", p.post("/directory/user/new", url.Values{"unit": {people}, "uid": {"o.koval"}, "sn": {"Koval"}, "state": {"enabled"},
		"f-room": {"12B"}}), http.StatusSeeOther)

	// The groups go to the unit groups by default.
	form := p.must("new group", p.do(http.MethodGet, "/groups/new", nil), http.StatusOK)
	if !strings.Contains(form.body, `<option value="`+groupsUnit+`" selected>`) {
		t.Fatalf("the form of a new group does not choose the unit groups:\n%s", form.body)
	}
	a := p.must("developers", p.post("/groups/new", url.Values{"unit": {groupsUnit}, "cn": {"developers"}, "descr": {"Software developers"}}),
		http.StatusSeeOther)
	devURL, err := url.Parse(a.location)
	if err != nil {
		t.Fatal(err)
	}
	dev := devURL.Query().Get("id")
	a = p.must("staff", p.post("/groups/new", url.Values{"unit": {groupsUnit}, "cn": {"staff"}}), http.StatusSeeOther)
	staffURL, err := url.Parse(a.location)
	if err != nil {
		t.Fatal(err)
	}
	staff := staffURL.Query().Get("id")

	// Members by name; a cycle is refused at the field.
	p.must("member", p.post("/groups/members", url.Values{"id": {dev}, "member": {"o.koval"}, "otp": {p.code()}}), http.StatusSeeOther)
	p.must("nested", p.post("/groups/members", url.Values{"id": {staff}, "member": {"developers"}}), http.StatusSeeOther)
	cycle := p.must("cycle", p.post("/groups/members", url.Values{"id": {dev}, "member": {"staff"}}), http.StatusUnprocessableEntity)
	if !strings.Contains(cycle.body, `id="am-error"`) || !strings.Contains(cycle.body, "A group cannot become a member of itself") {
		t.Fatalf("the refused cycle:\n%s", cycle.body)
	}
	group := p.must("staff page", p.do(http.MethodGet, "/groups/group?id="+url.QueryEscape(staff), nil), http.StatusOK)
	if !strings.Contains(group.body, "Direct: 1 group. With nested groups: 1 user.") {
		t.Fatalf("the members of staff:\n%s", group.body)
	}

	// A rename shows the new DN first.
	edit := p.must("edit", p.do(http.MethodGet, "/groups/edit?id="+url.QueryEscape(dev), nil), http.StatusOK)
	change := formOf(t, edit.body, "/groups/edit")
	for k, v := range map[string]string{"unit": groupsUnit, "cn": "builders", "descr": "Software developers"} {
		change.Set(k, v)
	}
	check := p.must("DN check", p.post("/groups/edit", change), http.StatusOK)
	if !strings.Contains(check.body, "cn=builders,ou=groups,dc=example,dc=org") {
		t.Fatalf("the check of the DN:\n%s", check.body)
	}
	p.must("rename", p.post("/groups/edit", with(formOf(t, check.body, "/groups/edit"), "dn", "1")), http.StatusSeeOther)

	// A new type of a field with values is confirmed with their number;
	// a value that does not fit stops it.
	page := p.must("field page", p.do(http.MethodGet, "/fields/field?name=room", nil), http.StatusOK)
	retype := formOf(t, page.body, "/fields/field")
	for k, v := range map[string]string{"len": "Room", "luk": "Кабінет", "type": "integer", "personal": "on"} {
		retype.Set(k, v)
	}
	confirm := p.must("type", p.post("/fields/field", retype), http.StatusOK)
	if !strings.Contains(confirm.body, `name="confirm" value="1"`) {
		t.Fatalf("the confirmation of the type:\n%s", confirm.body)
	}
	refused := p.must("type refused", p.post("/fields/field", with(retype, "confirm", "1")), http.StatusUnprocessableEntity)
	if !strings.Contains(refused.body, "1 user has a value that is not of the new type.") {
		t.Fatalf("the refused type:\n%s", refused.body)
	}

	// Five minutes later the deletions ask for the code.
	p.clk.add(6 * time.Minute)
	page = p.must("delete field", p.do(http.MethodGet, "/fields/field?name=room&open=delete", nil), http.StatusOK)
	if !strings.Contains(page.body, `name="code"`) || !strings.Contains(page.body, `name="confirm" value="1"`) {
		t.Fatalf("the deletion of the field:\n%s", page.body)
	}
	p.must("field deleted", p.post("/fields/delete", with(formOf(t, page.body, "/fields/delete"), "code", p.code())), http.StatusSeeOther)
	// Within five minutes of that code the group goes without one.
	group = p.must("delete group", p.do(http.MethodGet, "/groups/group?id="+url.QueryEscape(staff)+"&open=delete", nil), http.StatusOK)
	if strings.Contains(group.body, `name="code"`) {
		t.Fatalf("the code is asked within five minutes:\n%s", group.body)
	}
	p.must("group deleted", p.post("/groups/delete", formOf(t, group.body, "/groups/delete")), http.StatusSeeOther)
	group = p.must("marked", p.do(http.MethodGet, "/groups/group?id="+url.QueryEscape(staff), nil), http.StatusOK)
	if !strings.Contains(group.body, "The group is marked for deletion") {
		t.Fatalf("the group after the deletion:\n%s", group.body)
	}
	fields = p.must("fields", p.do(http.MethodGet, "/fields", nil), http.StatusOK)
	if !strings.Contains(fields.body, "Values kept for 1 user") {
		t.Fatalf("the deleted field:\n%s", fields.body)
	}
	p.r.d.state.bus.Flush()
	for _, s := range []string{tRescuePass, totp.EncodeSecret(p.secret)} {
		if strings.Contains(p.logs.String(), s) || strings.Contains(p.r.logs.String(), s) {
			t.Fatal("a secret in the logs")
		}
	}
}

// unitOf returns the unit with the name in the tree of the page of the
// directory.
func unitOf(t *testing.T, body, name string) string {
	t.Helper()
	m := regexp.MustCompile(`href="/directory\?unit=([^"&]+)[^"]*"[^>]*><span>` + regexp.QuoteMeta(name) + `</span>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no unit %s in:\n%s", name, body)
	}
	id, err := url.QueryUnescape(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// with adds pairs to a copy of a form.
func with(v url.Values, pairs ...string) url.Values {
	out := url.Values{}
	for k, list := range v {
		out[k] = append([]string(nil), list...)
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		out.Set(pairs[i], pairs[i+1])
	}
	return out
}
