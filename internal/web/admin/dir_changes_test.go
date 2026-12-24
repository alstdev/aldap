package admin

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// sampleCardChanges is the log of values of a user of the page.
func sampleCardChanges() core.CardChanges {
	at := func(m int) time.Time { return testNow.Add(-time.Duration(m) * time.Minute) }
	return core.CardChanges{Days: 90, Entries: []core.CardChange{
		{ID: "19", At: at(5), By: "alice.adams", Field: "title", From: []string{"Engineer"}, To: []string{"<b>Lead</b>"}},
		{ID: "18", At: at(6), By: "alice.adams", Field: "disabled", To: []string{"true"}},
		{ID: "17", At: at(7), By: "alice.adams", Field: core.CardGroups, From: []string{"developers"}, To: []string{"wiki", "staff"}},
		{ID: "16", At: at(8), By: "bob.brown", Field: core.CardParent, From: []string{"ou=people,dc=example,dc=org"}, To: []string{"ou=staff,dc=example,dc=org"}},
		{ID: "15", At: at(9), By: core.BySystem, Field: "expires", To: []string{"2027-01-31T22:00:00Z"}},
		{ID: "14", At: at(10), By: "bob.brown", Field: core.CardPassword, Secret: true, From: []string{testSecretValue}},
		{ID: "13", At: at(11), By: "bob.brown", Field: core.CardTOTP, Secret: true},
		{ID: "12", At: at(12), By: "bob.brown", Field: core.CardAppPassword, Secret: true},
		{ID: "11", At: at(13), By: "bob.brown", Field: core.CardConsolePassword, Secret: true},
		{ID: "10", At: at(3000), By: "bob.brown", Field: core.CardMarked, From: []string{"2026-12-01T10:00:00Z"}},
		{ID: "09", At: at(3000), By: "bob.brown", Field: "dateOfBirth", To: []string{"1990-05-17"}},
		{ID: "08", At: at(3000), By: "bob.brown", Field: "sshPublicKey", To: []string{"SHA256:0Yy3"}},
		{ID: "07", At: at(3000), By: "bob.brown", Field: "room", From: []string{"214"}, To: []string{"215"}},
	}}
}

// TestDirChanges_Page is TESTING.md 449 on the page: an administrator
// sees the data of a user before and after every change, who made it and
// when; of a secret only that it changed.
func TestDirChanges_Page(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.dir.changes = sampleCardChanges() })
	href := dirUserChangesHref(idKoval)
	if r := e.get(dirUserHref(idKoval)); !strings.Contains(r.body, `href="`+href+`"`) {
		t.Error("the card does not lead to the changes")
	}
	r := e.get(href)
	if r.Code != http.StatusOK {
		t.Fatalf("page: %d", r.Code)
	}
	e.has(r, "dir.changes.title", "dir.changes.lead", "dir.changes.password", "dir.changes.totp", "dir.changes.app_password",
		"dir.changes.console_password", "dir.state.active", "dir.state.disabled", "dir.state.marked", "dir.history.groups", "dir.form.unit",
		"user.history.system", "config.changes.secret", "keys.unset")
	e.hasNot(r, "config.changes.off", "config.changes.older", "config.changes.empty")
	for _, want := range []string{`<span class="code-cell">Engineer</span>`, "&lt;b&gt;Lead&lt;/b&gt;", "wiki, staff",
		`<code class="code-cell">ou=staff,dc=example,dc=org</code>`, `<code class="code-cell">SHA256:0Yy3</code>`,
		`<span class="cell-sub mono">alice.adams</span>`, `<span class="code-cell">214</span>`, "1990"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, no := range []string{testSecretValue, "<b>Lead", "1990-05-17", "2027-01-31T22"} {
		if strings.Contains(r.body, no) {
			t.Errorf("the page shows %q", no)
		}
	}
	if n := strings.Count(r.body, `<td colspan="2">`); n != 4 {
		t.Errorf("%d secrets without values, want 4", n)
	}
}

// TestDirChanges_Pages: the page leads to the older records, says when
// none are kept and when there are none.
func TestDirChanges_Pages(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleAdmin)
	many := core.CardChanges{Days: 90}
	for i := range changesPerPage + 1 {
		many.Entries = append(many.Entries, core.CardChange{ID: fmt.Sprintf("%04d", 1000-i), At: testNow, By: "alice.adams", Field: "title", To: []string{"Position"}})
	}
	e.core.set(func(f *fakeCore) { f.dir.changes = many })
	r := e.get(dirUserChangesHref(idKoval))
	older := fmt.Sprintf("%s?before=%04d&amp;id=%s", pathDirUserChanges, 1000-changesPerPage+1, idKoval)
	if !strings.Contains(r.body, `href="`+older+`"`) {
		t.Errorf("no link to the older records %s", older)
	}
	r = e.get(strings.ReplaceAll(older, "&amp;", "&"))
	if n := strings.Count(r.body, ">Position<"); n != 1 {
		t.Errorf("%d records on the last page", n)
	}
	e.hasNot(r, "config.changes.older")
	e.core.set(func(f *fakeCore) { f.dir.changes = core.CardChanges{} })
	e.has(e.get(dirUserChangesHref(idKoval)), "config.changes.off", "config.changes.empty")
	e.core.set(func(f *fakeCore) { f.dir.changes = core.CardChanges{Days: 90} })
	r = e.get(dirUserChangesHref(idKoval))
	e.has(r, "config.changes.empty")
	e.hasNot(r, "config.changes.off")
}

// TestDirChanges_Roles: the other roles have no page, no link to it and
// the core is not asked.
func TestDirChanges_Roles(t *testing.T) {
	t.Parallel()
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := dirAs(t, role)
		e.core.set(func(f *fakeCore) { f.dir.changes = sampleCardChanges() })
		if r := e.get(dirUserHref(idKoval)); strings.Contains(r.body, pathDirUserChanges) {
			t.Errorf("%s: the card leads to the changes", role)
		}
		if r := e.get(dirUserChangesHref(idKoval)); r.Code != http.StatusForbidden || strings.Contains(r.body, "Engineer") {
			t.Errorf("%s: %d", role, r.Code)
		}
		if e.core.called("dir-user-changes") != 0 {
			t.Errorf("%s: the core was asked", role)
		}
	}
}

// TestDirChanges_Term: the term of the log is one setting; in standalone
// its text names the data of people too.
func TestDirChanges_Term(t *testing.T) {
	t.Parallel()
	for mode, key := range map[string]string{core.ModeStandalone: "settings.privacy.person_values", core.ModeVault: "settings.privacy.change_values"} {
		e := privacyEnv(t, "en")
		e.core.set(func(f *fakeCore) { f.mode = mode })
		r := e.get(pathSettings)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", mode, r.Code)
		}
		e.has(r, key+".label", key+".hint")
		if own := strings.Contains(r.body, "of settings and of the data of people"); own != (mode == core.ModeStandalone) {
			t.Errorf("%s: the data of people is named: %v", mode, own)
		}
	}
}
