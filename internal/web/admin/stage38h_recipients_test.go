package admin

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// The recipients of data of people in the console (SPEC §47.5, TESTING 599
// and 601): the page, the mark of a closed application and the fields of its
// place.

// closedWebhook is a receiver of events without a place.
func closedWebhook() core.Recipient {
	return core.Recipient{Kind: core.RecipientEvents, Name: "siem", Path: "events.webhook[0]", Key: "events.webhook[0].data_location",
		Problem: core.PlaceMissing, Edit: "events.webhook"}
}

// TestRecipients_Page: who gets data and where, those that get nothing first
// with the cause, the number of refusals and where to set the place.
func TestRecipients_Page(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := privacyEnv(t, lang)
		e.core.set(func(f *fakeCore) {
			f.privacy.recipients = core.Recipients{Items: []core.Recipient{
				{Kind: core.RecipientApp, Name: "crm", Title: "CRM", Path: "profile.crm", Key: "profile.crm.data_location", Location: "US", Basis: "DPA 7/2026"},
				{Kind: core.RecipientApp, Name: "wiki", Path: "profile.wiki", Key: "profile.wiki.transfer_basis", Location: "JP", Problem: core.PlaceNoBasis, Refused: 1234, Form: true},
				closedWebhook(),
				{Kind: core.RecipientToken, Name: "monitor", Path: "api.token[1]", Key: "api.token[1].data_location", Location: core.PlaceOwn},
			}}
		})
		r := e.get(pathRecipients)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+"/recipients", r.body)
		e.has(r, "recipients.lead", "recipients.problem.no_basis", "recipients.problem.no_place", "recipients.state.closed", "recipients.state.open",
			"recipients.kind.app", "recipients.kind.events", "recipients.kind.token", "recipients.own", "recipients.closed.text", "recipients.hosting.own")
		e.hasNot(r, "recipients.unread", "recipients.none")
		country := map[string]string{"en": "Japan", "uk": "Японія"}[lang]
		for _, want := range []string{country, "DPA 7/2026", "1234", `href="/apps/edit?name=wiki#data_location"`, `href="` + editHref("events.webhook") + `"`,
			"<code>[profile.crm] data_location</code>", "<code>[[api.token]] monitor: data_location</code>", `href="` + editHref("privacy.hosting.data_location") + `"`} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the page lacks %q", lang, want)
			}
		}
		if n := map[string]string{"en": "2 recipients get no data", "uk": "2 одержувачі не отримують даних"}[lang]; !strings.Contains(r.body, n) {
			t.Errorf("%s: the number of closed recipients is not on the page", lang)
		}
		if at := strings.Index(r.body, ">crm<"); at < strings.Index(r.body, ">wiki<") || at < strings.Index(r.body, ">siem<") {
			t.Errorf("%s: a recipient that gets data comes before those that get none", lang)
		}
	}
}

// TestRecipients_PageStates: nobody gets data, the locked store and the
// hosting provider in another country.
func TestRecipients_PageStates(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.has(e.get(pathRecipients), "recipients.none")
	e.core.set(func(f *fakeCore) {
		f.privacy.recipients = core.Recipients{Unread: true, Items: []core.Recipient{{Kind: core.RecipientHosting, Path: "privacy.hosting", Location: "DE"}}}
	})
	r := e.get(pathRecipients)
	e.has(r, "recipients.unread", "recipients.none")
	e.hasNot(r, "recipients.hosting.own", "recipients.closed.text")
	if !strings.Contains(r.body, "another country: Germany") {
		t.Error("the country of the hosting provider is not named")
	}
	e.core.set(func(f *fakeCore) { f.role = core.RoleOperator })
	if r := e.get(pathRecipients); r.Code != http.StatusForbidden {
		t.Errorf("an operator: %d", r.Code)
	}
}

// TestRecipients_NewApp: a new application is not created without a place,
// nor for a country that needs a ground without one; a place outside the list
// does not reach the core.
func TestRecipients_NewApp(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, place, basis, field string
		called                    int
	}{
		{"no place", "", "", fPlace, 0},
		{"not a country", "XX", "", fPlace, 0},
		{"a country no data goes to", "RU", "contract 1", fPlace, 0},
		{"no ground", "US", "", fBasis, 1},
		{"a ground too long", "US", strings.Repeat("a", maxBasis+1), fBasis, 0},
		{"with a ground", "US", "contract 1", "", 1},
		{"no ground needed", "DE", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := consoleEnv(t, core.RoleAdmin)
			form := newAppForm()
			form.Set(fPlace, tc.place)
			form.Set(fBasis, tc.basis)
			r := e.act(pathAppNew, form)
			if n := e.core.called("app-create tickets"); n != tc.called {
				t.Errorf("the core was asked %d times, want %d", n, tc.called)
			}
			if tc.field == "" {
				if a := e.core.con.apps["tickets"]; r.Code != http.StatusOK || a.DataLocation != tc.place || a.TransferBasis != tc.basis {
					t.Errorf("%d, kept %q %q", r.Code, a.DataLocation, a.TransferBasis)
				}
				return
			}
			if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="`+tc.field+`-error">`+template.HTMLEscapeString(e.text("capp.error."+tc.field))) {
				t.Errorf("%d: the field %s is not marked", r.Code, tc.field)
			}
			if tc.place == "US" && !strings.Contains(r.body, `<option value="US" selected>`) {
				t.Error("the country chosen is lost")
			}
		})
	}
}

// TestRecipients_NewAppForm: the form asks for the place with nothing chosen,
// and not in the mode proxy, where the place does not matter.
func TestRecipients_NewAppForm(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	r := e.get(pathAppNew)
	e.has(r, "capp.form.place_part", "capp.field.data_location_none", "capp.field.data_location_free", "capp.field.data_location_basis")
	if !strings.Contains(r.body, `<option value="" selected>`) || strings.Contains(r.body, `value="RU"`) || strings.Contains(r.body, `value="BY"`) {
		t.Error("the list of places is not as it should be")
	}
	e.core.set(func(f *fakeCore) { f.mode = core.ModeProxy })
	e.hasNot(e.get(pathAppNew), "capp.form.place_part")
}

// TestRecipients_FileApp: the console sets the place over the file, names
// the value of the file and returns to it; the place cannot be taken away.
func TestRecipients_FileApp(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	form := url.Values{"name": {"wiki"}, "title": {"Wiki"}, "group": {"CN=wiki-users,OU=Groups,DC=example,DC=org"}, "second_factor": {"1"},
		fPlace: {"US"}, fBasis: {"contract 1"}}
	if r := e.act(pathAppEdit, form); r.Code != http.StatusSeeOther {
		t.Fatalf("saved: %d", r.Code)
	}
	if got := e.core.con.edits["wiki"]; strOr(got.DataLocation) != "US" || strOr(got.TransferBasis) != "contract 1" {
		t.Errorf("kept %q %q", strOr(got.DataLocation), strOr(got.TransferBasis))
	}
	r := e.get(pathAppEdit + "?name=wiki")
	if !strings.Contains(r.body, e.text("capp.set_here", "value", e.text("recipients.own"))) || !strings.Contains(r.body, `<option value="US" selected>`) {
		t.Error("the value of the file is not named, or the one in force is not chosen")
	}
	// The ground is needed while the country is set here.
	form.Set("reset", fBasis)
	if r := e.act(pathAppEdit, form); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="transfer_basis-error"`) {
		t.Errorf("the ground returned to the file: %d", r.Code)
	}
	form.Set("reset", fPlace)
	if r := e.act(pathAppEdit, form); r.Code != http.StatusSeeOther || e.core.con.edits["wiki"].DataLocation != nil {
		t.Errorf("the place returned to the file: %d %+v", r.Code, e.core.con.edits["wiki"])
	}
	form.Del("reset")
	form.Set(fPlace, "")
	if r := e.act(pathAppEdit, form); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `id="data_location-error"`) {
		t.Errorf("the place taken away: %d", r.Code)
	}
}

// TestRecipients_ClosedMark: a closed application is marked in the list, on
// its page and on the overview, with where to set the place; a role that may
// not set it gets no link.
func TestRecipients_ClosedMark(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		for i := range f.apps {
			if n := f.apps[i].Name; n == "wiki" || n == "crm" {
				f.apps[i].Closed = core.PlaceMissing
			}
		}
		f.alerts = []core.Alert{{Cause: core.AlertRecipients, Accounts: 2, Names: []string{"crm", "wiki"}}}
	})
	const set = `href="/apps/edit?name=wiki#data_location"`
	r := e.get(pathApps)
	e.has(r, "recipients.state.closed")
	if !strings.Contains(r.body, set) || strings.Contains(r.body, `name=crm#data_location`) {
		t.Error("the list does not lead to the place of the application the admin panel may change")
	}
	r = e.get(appHref("wiki"))
	e.has(r, "recipients.closed.title", "recipients.problem.no_place")
	if !strings.Contains(r.body, set) {
		t.Error("the page does not lead to the place")
	}
	// The check of what the application sees says why nobody is found.
	if r := e.act(pathAppTest, url.Values{"app": {"wiki"}, "filter": {"(uid=j.smith)"}, "scope": {"sub"}}); !strings.Contains(r.body, template.HTMLEscapeString(e.text("apps.test.closed"))) {
		t.Errorf("the check of a closed application: %d", r.Code)
	}
	// The file does not let the console change crm: the page names the key.
	if r := e.get(appHref("crm")); !strings.Contains(r.body, "<code>[profile.crm] data_location</code>") || strings.Contains(r.body, "crm#data_location") {
		t.Error("the page does not name the key of the file")
	}
	r = e.get(pathHome)
	e.has(r, "overview.alert.recipients", "overview.alert.recipients_open")
	if !strings.Contains(r.body, `<span class="strong">2 recipients get no data</span>`) || !strings.Contains(r.body, "Closed recipients: 2 (crm, wiki).") {
		t.Error("the overview does not say how many recipients are closed")
	}
	e.core.set(func(f *fakeCore) { f.alerts = nil })
	e.hasNot(e.get(pathHome), "recipients.title")
}
