package admin

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// sampleChanges is the log of values of the page.
func sampleChanges() core.ValueChanges {
	at := func(m int) time.Time { return testNow.Add(-time.Duration(m) * time.Minute) }
	return core.ValueChanges{Days: 90, Entries: []core.ValueChange{
		{ID: "09", Time: at(5), Key: "vault.policy.min_length", From: "14", To: "12", Origin: core.OriginFile, By: core.ByServer},
		{ID: "08", Time: at(20), Key: "upstream.corp.bind_password", Secret: true, From: testSecretValue, Origin: core.OriginConsole, By: "alice.adams", IP: "192.0.2.10"},
		{ID: "07", Time: at(20), Key: "server.trusted_proxies", From: `["192.0.2.10/32"]`, To: `["192.0.2.10/32","198.51.100.0/24"]`, Origin: core.OriginConsole, By: "alice.adams", IP: "192.0.2.10"},
		{ID: "06", Time: at(3000), Key: "vault.policy.breached_urls", From: `["https://lists.example.org/…"]`, To: `["https://lists.example.org/…"]`, Origin: core.OriginConsole, By: "alice.adams", IP: "192.0.2.10"},
		{ID: "05", Time: at(3000), Key: "web.portal.org_name", To: `"<b>Example Org</b>"`, Origin: core.OriginConsole, By: "bob.brown", IP: "198.51.100.7"},
	}}
}

// TestChanges_Page is TESTING.md 448 on the page: with the permission of
// the server every change shows its values, who made it and from where; a
// secret shows that it changed and nothing else; the page selects by key
// and leads to the older records.
func TestChanges_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: samplePermitConfig(), changes: sampleChanges()}
	e.signIn()
	if r := e.get(pathConfig); !strings.Contains(r.body, `href="/settings/config/changes"`) {
		t.Error("the page of the configuration does not lead to the changes")
	}
	r := e.get(pathConfigChanges)
	if r.Code != http.StatusOK {
		t.Fatalf("page: %d", r.Code)
	}
	e.has(r, "config.changes.title", "config.changes.server", "config.changes.secret", "config.changes.part", "config.changes.file", "keys.unset")
	e.hasNot(r, "config.changes.off", "config.changes.older", "config.changes.empty", "config.changes.all", "permit.need.title")
	for _, want := range []string{`<code class="code-cell">14</code>`, `<code class="code-cell">12</code>`, `[&#34;192.0.2.10/32&#34;,&#34;198.51.100.0/24&#34;]`, `<span class="cell-sub">bob.brown · 198.51.100.7</span>`,
		"&lt;b&gt;Example Org&lt;/b&gt;", "https://lists.example.org/…"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(r.body, testSecretValue) || strings.Contains(r.body, "<b>Example") {
		t.Error("the page shows the value of a secret or a value as markup")
	}

	r = e.get(pathConfigChanges + "?key=+vault.policy+")
	e.has(r, "config.changes.all")
	if !strings.Contains(r.body, "vault.policy.min_length") || strings.Contains(r.body, "web.portal.org_name") || !strings.Contains(r.body, `value="vault.policy"`) {
		t.Errorf("the selection by a section: %s", r.body)
	}
	e.has(e.get(pathConfigChanges+"?key=server.mode"), "config.changes.empty_key", "config.changes.all")

	many := core.ValueChanges{Days: 90}
	for i := range changesPerPage + 1 {
		many.Entries = append(many.Entries, core.ValueChange{ID: fmt.Sprintf("%04d", 1000-i), Time: testNow, Key: "server.log_level", From: `"info"`, To: `"debug"`, By: "alice.adams"})
	}
	e.core.set(func(f *fakeCore) { f.permit.changes = many })
	r = e.get(pathConfigChanges + "?key=server")
	older := fmt.Sprintf("%s?before=%04d&amp;key=server", pathConfigChanges, 1000-changesPerPage+1)
	if !strings.Contains(r.body, `href="`+older+`"`) {
		t.Errorf("no link to the older records %s", older)
	}
	r = e.get(strings.ReplaceAll(older, "&amp;", "&"))
	if n := strings.Count(r.body, "<code class=\"code-cell\">server.log_level</code>"); n != 1 {
		t.Errorf("%d records on the last page", n)
	}
	e.hasNot(r, "config.changes.older")

	e.core.set(func(f *fakeCore) { f.permit.changes = core.ValueChanges{} })
	e.has(e.get(pathConfigChanges), "config.changes.off", "config.changes.empty")
	e.core.set(func(f *fakeCore) { f.permit.noStore = true })
	e.has(e.get(pathConfigChanges), "config.changes.no_store")
	if r := e.get(pathConfigChanges + "?before=" + strings.Repeat("0", maxChangesKey+1)); r.Code != http.StatusBadRequest {
		t.Errorf("a long id: %d", r.Code)
	}
}

// TestChanges_Locked: without the permission of the server the page shows
// nothing of the log and does not ask the core for it; the other roles
// have no page.
func TestChanges_Locked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.permit.changes = sampleChanges()
	e.signIn()
	r := e.get(pathConfigChanges)
	e.has(r, "permit.need.title", "permit.need.ask")
	if strings.Contains(r.body, "min_length") || strings.Contains(r.body, "alice.adams") || e.core.called("config-changes  ") != 0 {
		t.Errorf("the page without the permission: %s", r.body)
	}
	if !strings.Contains(r.body, `name="back" value="/settings/config/changes"`) {
		t.Error("the request does not return to the page")
	}
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		o := newEnv(t)
		o.core.role = role
		o.core.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), changes: sampleChanges()}
		o.signIn()
		if r := o.get(pathConfigChanges); r.Code != http.StatusForbidden || strings.Contains(r.body, "min_length") {
			t.Errorf("%s: %d", role, r.Code)
		}
	}
}
