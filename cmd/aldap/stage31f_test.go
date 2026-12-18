package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/webapi"
)

const domainUsers = "CN=Domain Users,CN=Users,DC=test,DC=aldap"

// startApps runs a vault configuration with two applications that keep
// copies: app («Wiki») selects the members of Domain Users in two
// subtrees, plain the whole of OU=Office.
func startApps(t *testing.T) *panelRun {
	t.Helper()
	p := startPanelGroups(t, "vault", roleGroups, "[profile.plain.cache]\nmode = \"replica\"\nsync_interval = \"1h\"\n",
		"title = \"Wiki\"\nfilter = \"(&(objectCategory=person)(objectClass=user)(memberOf="+domainUsers+"))\"\n")
	waitFor(t, func() bool { return copySynced(p.ctl, "plain") })
	return p
}

// noServiceAccount fails when a rendering names the service account of
// the directory or a password.
func noServiceAccount(t *testing.T, what string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ToLower(string(b))
	for _, bad := range []string{strings.ToLower(tSvcDN), "svc-aldap", strings.ToLower(clientPassword), strings.ToLower(tSvcPW)} {
		if strings.Contains(s, bad) {
			t.Fatalf("%s shows %q: %s", what, bad, b)
		}
	}
}

// TestStage31f_Apps is TESTING.md 231: a person in two applications shows
// both with how the person is included; the page of an application shows
// the count of its copy and the searches its sync sends; the technical
// login shows no password; the service account of the directory appears
// nowhere (SPEC §32.9).
func TestStage31f_Apps(t *testing.T) {
	p := startApps(t)
	ctx := context.Background()
	view, err := p.ctl.ProfileView("app")
	if err != nil {
		t.Fatal(err)
	}
	noServiceAccount(t, "the page of the application", view)
	if view.Title != "Wiki" || view.People == nil {
		t.Fatalf("view %+v", view)
	}
	if !slices.Equal(view.Selection.Groups, []string{domainUsers}) || len(view.Selection.Searches) != 2 || !view.Selection.DisabledExcluded {
		t.Fatalf("selection %+v", view.Selection)
	}
	for _, s := range view.Selection.Searches {
		if !strings.Contains(s.Filter, "(memberOf="+domainUsers+")") || !strings.Contains(s.Filter, "1.2.840.113556.1.4.803") {
			t.Errorf("search %+v", s)
		}
	}
	people, err := p.ctl.ProfileUsers(ctx, "app", api.PeopleQuery{Page: 1, PerPage: api.MaxPerPage})
	if err != nil {
		t.Fatal(err)
	}
	noServiceAccount(t, "the people of the application", people)
	if people.Total != *view.People || people.Total == 0 {
		t.Fatalf("the page shows %d people, the list %d", *view.People, people.Total)
	}
	for _, pr := range people.People {
		if pr.Via != api.ViaGroup || pr.ViaDN != domainUsers {
			t.Fatalf("person %+v", pr)
		}
	}
	settings := map[string]api.Setting{}
	for _, s := range view.Settings {
		settings[s.Key] = s
	}
	if s := settings["title"]; s.Value != `"Wiki"` || s.Origin != api.OriginFile {
		t.Errorf("title %+v", s)
	}
	if s := settings["transport"]; s.Origin != api.OriginFile {
		t.Errorf("transport %+v", s)
	}
	if s := settings["cache.sync_jitter"]; s.Origin != api.OriginDefault {
		t.Errorf("a default %+v", s)
	}
	fields := map[string]api.FieldRule{}
	for _, f := range view.Fields {
		fields[f.Name] = f
	}
	if len(view.Fields) != 6 || fields["mail"].From != "" || fields["displayName"].From != "" {
		t.Errorf("fields %+v", view.Fields)
	}

	// A person of both applications.
	alice, err := p.ctl.UserList(ctx, webapi.UserQuery{Q: "Alice Adams", Filter: webapi.FilterAll, Page: 1, PerPage: 10})
	if err != nil || len(alice.Users) != 1 || alice.Users[0].Account != "alice.adams" {
		t.Fatalf("search by the name of the person: %+v %v", alice, err)
	}
	apps := alice.Users[0].Apps
	if len(apps) != 2 || apps[0].Profile != "app" || apps[0].Title != "Wiki" || apps[0].Via != api.ViaGroup || apps[0].ViaDN != domainUsers ||
		apps[1].Profile != "plain" || apps[1].Via != api.ViaSubtree || apps[1].ViaDN != "OU=Office,DC=test,DC=aldap" {
		t.Fatalf("applications of the person %+v", apps)
	}
	if f := alice.Users[0].Fields; len(f) != 2 || f[0].Name != "displayName" || f[0].Values[0] != "Alice Adams" || f[1].Name != "mail" {
		t.Fatalf("fields of the person %+v", f)
	}
	only, err := p.ctl.UserList(ctx, webapi.UserQuery{Filter: webapi.FilterAll, App: "plain", Page: 1, PerPage: api.MaxPerPage})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range only.Users {
		if !slices.Contains(u.Profiles, "plain") {
			t.Fatalf("the filter by application lists %+v", u)
		}
	}
	if _, err := p.ctl.UserList(ctx, webapi.UserQuery{Filter: webapi.FilterAll, App: "nope", Page: 1, PerPage: 10}); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("an unknown application: %v", err)
	}
	if _, err := p.ctl.ProfileUsers(ctx, "nope", api.PeopleQuery{Page: 1, PerPage: 10}); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("people of an unknown application: %v", err)
	}
	if _, err := p.ctl.ProfileView("nope"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("an unknown application: %v", err)
	}
}

// TestStage31f_TechLogin covers the technical login of an application
// (SPEC §32.9): its sign-ins and refusals are counted, its password is
// never shown, an application without one has none.
func TestStage31f_TechLogin(t *testing.T) {
	p := startApps(t)
	before := p.ctl.TechLogins()
	if len(before) != 1 || before[0].Profile != "app" || before[0].DN != tClientDN || before[0].LastLogin != nil || before[0].Failures != 0 {
		t.Fatalf("technical logins %+v", before)
	}
	if err := p.r.ldaps(t).Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	if err := p.r.ldaps(t).Bind(tClientDN, "wrong-"+clientPassword); err == nil {
		t.Fatal("a wrong password was taken")
	}
	after := p.ctl.TechLogins()
	noServiceAccount(t, "the technical logins", after)
	if len(after) != 1 || after[0].LastLogin == nil || time.Since(*after[0].LastLogin) > time.Minute || after[0].Failures != 1 || after[0].Origin != api.OriginFile {
		t.Fatalf("after two sign-ins %+v", after)
	}
	view, err := p.ctl.ProfileView("plain")
	if err != nil || view.TechLogin != nil {
		t.Fatalf("an application without a technical login: %+v %v", view.TechLogin, err)
	}
}

// TestStage31f_CardFields is TESTING.md 232 for the console: the card
// shows the fields of user_fields and its view names them in the privacy
// log (SPEC §32.10).
func TestStage31f_CardFields(t *testing.T) {
	p := startApps(t)
	ctx := privacy.WithActor(context.Background(), privacy.Actor{By: "admin.one", Role: "admin"})
	card, err := p.ctl.UserCard(ctx, "alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	if len(card.Apps) != 2 || len(card.Fields) != 2 {
		t.Fatalf("card %+v %+v", card.Apps, card.Fields)
	}
	entries, err := p.r.d.state.vault.plog.Entries(card.Key)
	if err != nil {
		t.Fatal(err)
	}
	var view *privacy.LogEntry
	for i := range entries {
		if entries[i].Action == privacy.ActView {
			view = &entries[i]
		}
	}
	if view == nil || !slices.Equal(view.What, []string{"displayName", "mail"}) || view.By != "admin.one" {
		t.Fatalf("the view in the privacy log %+v", view)
	}
}
