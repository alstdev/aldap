//go:build integration

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/privacy"
)

// noticePanel is a console and a user page of a core with its own directory
// that says who processes the data, with a signed-in administrator.
func noticePanel(t *testing.T) *ownPanel {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "page-token")
	if err := os.WriteFile(tokenFile, []byte(tPageToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := startOwnPanelWith(t, fmt.Sprintf("%s\n[web.portal]\nbase_url = \"https://passwords.example.org\"\nterms_url = \"https://example.org/rules\"\n\n[[web.client]]\nname = \"page\"\nrole = \"portal\"\ntoken_file = %q\n",
		dataTerms, tokenFile))
	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
		"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)
	return p
}

// noticeUser creates a person of the own directory; with a password when pw
// is not empty.
func (p *ownPanel) noticeUser(unit, uid, name, pw string) string {
	p.t.Helper()
	u, err := p.r.d.state.vault.dir.CreateUser(directory.UserInput{Parent: &unit, UID: &uid, CN: &name, SN: &name}, "test")
	if err != nil {
		p.t.Fatal(err)
	}
	if pw != "" {
		p.r.setOwnPassword(p.t, uid, pw)
	}
	return u.ID
}

func (p *ownPanel) compliance(id string) privacy.ComplianceItem {
	p.t.Helper()
	c, err := p.r.controller().Compliance(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	i := slices.IndexFunc(c.Items, func(x privacy.ComplianceItem) bool { return x.ID == id })
	if i < 0 {
		p.t.Fatalf("no item %s: %+v", id, c.Items)
	}
	return c.Items[i]
}

// TestStage38h_NoticeIncomplete is TESTING.md 604 and 607 on a real core: a
// version in force stays when the settings that say who processes the data
// are not set: people read it and sign in, nobody publishes the next one, and
// the console, the API and «Compliance» say what is missing. The version in
// force is printed and saved in both languages.
func TestStage38h_NoticeIncomplete(t *testing.T) {
	p := noticePanel(t)
	people, _ := ownUnits(t, p.r.d.state.vault.dir)
	p.noticeUser(people, "anna", "Anna Koval", annOwn)
	if a := p.do(http.MethodGet, "/privacy/notice/print", nil); a.status != http.StatusSeeOther || a.location != "/privacy/notice" {
		t.Errorf("a page to print before the first version: %d %q", a.status, a.location)
	}
	p.must("publish", p.post("/privacy/notice/publish", url.Values{"version": {"1"}, "code": {p.code()}}), http.StatusSeeOther)

	ctl, none := p.r.controller(), ""
	if _, _, err := ctl.SetPrivacySettings(privacy.TermsOverride{ControllerAddress: &none, Contact: &none}, "test", ""); err != nil {
		t.Fatal(err)
	}
	missing := []string{privacy.MissingAddress, privacy.MissingContact}
	st, err := ctl.NoticeAdmin(context.Background())
	if err != nil || !slices.Equal(st.Missing, missing) || st.Current == nil || st.Current.N != 1 {
		t.Fatalf("the state: %+v, %v", st, err)
	}
	if _, err := ctl.PublishNotice(context.Background(), "test", 2); !errors.Is(err, privacy.ErrIncomplete) {
		t.Errorf("publish through the API: %v", err)
	}
	const names = "the registered address of the controller, the contact for personal data questions."
	page := p.must("notice", p.do(http.MethodGet, "/privacy/notice", nil), http.StatusOK)
	if strings.Count(page.body, names) != 2 || strings.Contains(page.body, `action="/privacy/notice/publish"`) {
		t.Errorf("the page does not say what is missing:\n%s", page.body)
	}
	if a := p.post("/privacy/notice/publish", url.Values{"version": {"2"}, "code": {p.code()}}); a.status != http.StatusConflict || !strings.Contains(a.body, names) {
		t.Errorf("publish in the admin panel: %d\n%s", a.status, a.body)
	}
	if c := p.compliance(privacy.CheckController); c.State != privacy.StateAction || !slices.Equal(c.Missing, missing) {
		t.Errorf("compliance: %+v", c)
	}

	// Version 1 is in force: the person reads it, signs in and prints nothing
	// of what is missing.
	u := openUserPage(t, p.r, p.core, tPageToken)
	if in := u.submit(u.get("/sign-in"), url.Values{"username": {"anna"}, "password": {annOwn}}); in.location != "/sign-in/notice" {
		t.Fatalf("sign-in: %d %q", in.status, in.location)
	}
	step := u.get("/sign-in/notice")
	if !strings.Contains(step.body, "1 Example Street, Kyiv") || !strings.Contains(step.body, "I have read it") {
		t.Fatalf("the step:\n%s", step.body)
	}
	if done := u.submit(step, nil); done.location != "/" {
		t.Fatalf("reading: %d %q", done.status, done.location)
	}
	if a := u.get("/notice"); a.status != http.StatusOK || !strings.Contains(a.body, "privacy@example.org") {
		t.Errorf("/notice: %d", a.status)
	}
	for lang, want := range map[string][]string{"uk": {"Версія 1 від", "Автоматичні рішення", "1 Example Street, Kyiv"}, "en": {"Version 1 of", "Automated decisions", "privacy@example.org"}} {
		for _, path := range []string{"/privacy/notice/print?lang=", "/privacy/notice/file?lang="} {
			a := p.must(path, p.do(http.MethodGet, path+lang, nil), http.StatusOK)
			for _, w := range want {
				if !strings.Contains(a.body, w) {
					t.Errorf("%s%s lacks %q", path, lang, w)
				}
			}
			if strings.Contains(a.body, "<script>") || strings.Contains(a.body, "https://passwords.example.org") {
				t.Errorf("%s%s: a script or an address in the document", path, lang)
			}
		}
	}

	// The values are set again: the next version is published.
	if _, _, err := ctl.SetPrivacySettings(privacy.TermsOverride{}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"grace_days": 45}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	p.must("publish version 2", p.post("/privacy/notice/publish", url.Values{"version": {"2"}, "code": {p.code()}}), http.StatusSeeOther)
}

// TestStage38h_NoticeUnread is TESTING.md 605, 606 and 608 on a real core:
// the page of the notice does not exist without a session; the console lists
// exactly the people who can sign in and have not read the version in force;
// the file needs a 2FA code and is an entry of the log of each person.
func TestStage38h_NoticeUnread(t *testing.T) {
	p := noticePanel(t)
	dir := p.r.d.state.vault.dir
	people, _ := ownUnits(t, dir)
	const bobOwn, cidOwn = "Orchard-7-lantern", "Harbor-9-window"
	p.noticeUser(people, "anna", "Anna Koval", annOwn)
	p.noticeUser(people, "bob", "Bob Brown", bobOwn)
	cid := p.noticeUser(people, "cid", "Cid Green", cidOwn)
	p.noticeUser(people, "dan", "Dan White", "") // has access; the link for the password shows the notice
	disabled := true
	if _, err := dir.UpdateUser(cid, directory.UserInput{Disabled: &disabled}, "test"); err != nil {
		t.Fatal(err)
	}
	p.must("publish", p.post("/privacy/notice/publish", url.Values{"version": {"1"}, "code": {p.code()}}), http.StatusSeeOther)

	// Without a session the address is one that does not exist.
	out := openUserPage(t, p.r, p.core, tPageToken)
	in := out.get("/sign-in")
	if strings.Contains(in.body, `href="/notice"`) || !strings.Contains(in.body, `href="https://example.org/rules"`) || !strings.Contains(in.body, "Rules of use") {
		t.Errorf("the links of the sign-in page:\n%s", in.body)
	}
	closed, unknown := out.get("/notice"), out.get("/no-such-page")
	if closed.status != http.StatusNotFound || closed.status != unknown.status || closed.location != unknown.location ||
		strings.ReplaceAll(closed.body, "/notice", "/no-such-page") != unknown.body {
		t.Errorf("/notice without a session: %d\n%s\nan unknown page: %d\n%s", closed.status, closed.body, unknown.status, unknown.body)
	}

	list := func() string {
		t.Helper()
		return p.must("unread", p.do(http.MethodGet, "/privacy/notice/unread", nil), http.StatusOK).body
	}
	has := func(body string, uids ...string) {
		t.Helper()
		for _, uid := range []string{"anna", "bob", "cid", "dan"} {
			if got := strings.Contains(body, `<td class="mono">`+uid+`</td>`); got != slices.Contains(uids, uid) {
				t.Errorf("%s in the list: %v, want %v", uid, got, uids)
			}
		}
	}
	body := list()
	has(body, "anna", "bob", "dan")
	if !strings.Contains(body, "https://passwords.example.org") || strings.Contains(body, "cannot sign in to the user page") {
		t.Errorf("the page of the list:\n%s", body)
	}
	if c := p.compliance(privacy.CheckRead); c.State != privacy.StateAction || c.Unread != 3 {
		t.Errorf("compliance: %+v", c)
	}
	u := openUserPage(t, p.r, p.core, tPageToken)
	if a := u.submit(u.get("/sign-in"), url.Values{"username": {"anna"}, "password": {annOwn}}); a.location != "/sign-in/notice" {
		t.Fatalf("sign-in: %d %q", a.status, a.location)
	}
	has(list(), "anna", "bob", "dan") // the step alone reads nothing
	if a := u.submit(u.get("/sign-in/notice"), nil); a.location != "/" {
		t.Fatalf("reading: %d %q", a.status, a.location)
	}
	has(list(), "bob", "dan")

	exported := func(uid string) int {
		n := 0
		for _, e := range entriesOf(t, p.r, uid) {
			if e.Action == privacy.ActExport && slices.Equal(e.What, []string{privacy.ExportUnread}) {
				n++
				if e.By != tRescueUser || e.Role != config.RoleAdmin {
					t.Errorf("the entry of the export: %+v", e)
				}
			}
		}
		return n
	}
	if a := p.post("/privacy/notice/unread", url.Values{"code": {"000000"}}); a.status != http.StatusForbidden || exported("bob") != 0 {
		t.Errorf("export with a wrong code: %d, %d entries", a.status, exported("bob"))
	}
	file := p.must("export", p.post("/privacy/notice/unread", url.Values{"code": {p.code()}}), http.StatusOK)
	if file.body != "account,name\nbob,Bob Brown\ndan,Dan White\n" {
		t.Errorf("the file: %q", file.body)
	}
	if exported("bob") != 1 || exported("anna") != 0 || exported("dan") != 1 {
		t.Errorf("entries of the export: bob %d, anna %d, dan %d", exported("bob"), exported("anna"), exported("dan"))
	}
	p.r.d.state.bus.Flush()
	if logs := p.r.logs.String(); !strings.Contains(logs, `"action":"unread_export"`) || validateEvents(t, logs) == 0 {
		t.Error("the log lacks the export")
	}
}

// TestStage38h_NoticeOutside: next to an application with own passwords, the
// people of another one that takes the password of the directory cannot sign
// in to the user page: the list does not name them, and says how many need the
// printed version. Whoever has not read it signs in to applications.
func TestStage38h_NoticeOutside(t *testing.T) {
	own := strings.Replace(ownProfile(t), "rdn_attr", `exclude_filter = "(memberOf=CN=Directors,CN=Users,DC=test,DC=aldap)"
rdn_attr`, 1)
	p := startPanelProfile(t, "vault", pageGroups, pageClient(t)+dataTerms+own, replicaApp)
	waitFor(t, func() bool { return copySynced(p.ctl, "own") })
	ctx := context.Background()
	if _, err := p.ctl.PublishNotice(ctx, "test", 1); err != nil {
		t.Fatal(err)
	}
	list, err := p.ctl.NoticeUnread(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	users, err := p.ctl.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admins, err := p.ctl.Admins()
	if err != nil {
		t.Fatal(err)
	}
	pages, onlyAdmins, active := 0, 0, 0
	for i := range users {
		u := &users[i]
		listed := slices.ContainsFunc(list.Items, func(r privacy.Reader) bool { return r.Account == u.Account })
		if u.Blocked || u.Access != api.AccessOK {
			if listed {
				t.Errorf("%s has no access and is listed", u.Account)
			}
			continue
		}
		active++
		admin := slices.ContainsFunc(admins, func(a api.Admin) bool { return a.Account == u.Account })
		page := admin || slices.Contains(u.Profiles, "own")
		if page != listed {
			t.Errorf("%s: signs in to the user page %v, listed %v", u.Account, page, listed)
		}
		if page {
			pages++
		}
		if admin && !slices.Contains(u.Profiles, "own") {
			onlyAdmins++
		}
	}
	if pages == onlyAdmins || onlyAdmins == 0 || pages != list.Total || list.Outside == 0 || list.Outside != active-pages {
		t.Errorf("listed %d, outside %d; %d of %d people with access sign in to the page, %d of them only as administrators",
			list.Total, list.Outside, pages, active, onlyAdmins)
	}
	if err := p.r.userBind(t, bobUPN, bobPass); err != nil {
		t.Errorf("a person who has not read the notice: %v", err)
	}
}
