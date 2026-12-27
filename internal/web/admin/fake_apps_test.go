package admin

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"aldap/internal/web/core"
)

// The pages of the applications in the fake core (SPEC §32.9).

func (f *fakeCore) AdminApp(_ context.Context, who core.Caller, name string) (core.AppPage, error) {
	if err := f.readAdmin(who, "app "+name); err != nil {
		return core.AppPage{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.apps {
		if a.Name == name {
			page := sampleAppPage(a)
			page.Settings = append(page.Settings, f.extraSettings...)
			if f.mode == core.ModeProxy {
				page.TechLogin = nil
			}
			page.Console, page.RepeatedCodes = f.consoleOf(a), f.repeats
			if a.Origin == core.AppFromConsole {
				page.Settings, page.Fields, page.TechLogin = nil, nil, nil
			}
			return page, nil
		}
	}
	return core.AppPage{}, coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) AdminTechLogins(_ context.Context, who core.Caller) ([]core.TechLogin, error) {
	if err := f.readAdmin(who, "logins"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []core.TechLogin{}
	for _, a := range f.apps {
		if l := sampleAppPage(a).TechLogin; l != nil {
			out = append(out, *l)
		}
	}
	return out, nil
}

func (f *fakeCore) AdminAppTest(_ context.Context, who core.Caller, name string, req core.AppTest) (core.AppTestResult, error) {
	if err := f.act(who, "app-test "+name+" "+req.Filter, core.RoleAdmin, false); err != nil {
		return core.AppTestResult{}, err
	}
	if !strings.HasPrefix(req.Filter, "(") || !strings.HasSuffix(req.Filter, ")") {
		return core.AppTestResult{}, coreError(http.StatusBadRequest, "bad_request")
	}
	f.mu.Lock()
	closed := slices.ContainsFunc(f.apps, func(a core.App) bool { return a.Name == name && a.Closed != "" })
	f.mu.Unlock()
	if closed {
		return core.AppTestResult{Closed: true, Entries: []core.TestEntry{}}, nil
	}
	return core.AppTestResult{ResultCode: 0, DeniedAttrs: []string{"userPassword"}, DeniedTerms: []string{},
		UpstreamQueries: 0, EffectiveFilter: "(&" + req.Filter + "(memberOf=CN=wiki-users,OU=Groups,DC=example,DC=org))",
		Entries:    []core.TestEntry{{DN: "uid=j.smith,dc=example,dc=org", Attrs: map[string][]string{"uid": {"j.smith"}, "mail": {"j.smith@example.org"}}}},
		DurationMS: 1.2}, nil
}

// sampleApps are the applications of the overview with their names for
// people and the people of their copies (admin-apps.html).
func sampleApps() []core.App {
	apps := sampleOverview().Apps
	titles := map[string]string{"chat": "Chat", "wiki": "Wiki", "crm": "CRM"}
	people := map[string]*int{"chat": ptr(1108), "wiki": ptr(212)}
	for i := range apps {
		apps[i].Title, apps[i].People = titles[apps[i].Name], people[apps[i].Name]
		apps[i].Origin, apps[i].Editable = core.AppFromFile, apps[i].Name != "crm"
	}
	return apps
}

// sampleAppPage is the page of docs/ui/mockups/*/admin-app.html for
// wiki; the other applications get the same rules with their names.
func sampleAppPage(a core.App) core.AppPage {
	tech := map[string]string{"chat": "cn=chat-reader,ou=services,dc=example,dc=org", "wiki": "cn=wiki-reader,ou=services,dc=example,dc=org",
		"crm": "cn=crm-sync,ou=services,dc=example,dc=org"}
	last := map[string]time.Time{"chat": day(12, 10, 10, 41), "wiki": day(12, 10, 10, 40), "crm": day(12, 9, 23, 15)}
	group := "CN=" + a.Name + "-users,OU=Groups,DC=example,DC=org"
	filter := "(&(objectCategory=person)(objectClass=user)(memberOf=" + group + ")(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
	page := core.AppPage{App: a,
		Selection: core.Selection{Searches: []core.Search{{Base: "OU=Staff,DC=example,DC=org", Filter: filter}},
			Sources: []core.Search{{Base: "OU=Staff,DC=example,DC=org"}}, Groups: []string{group}, DisabledExcluded: true},
		Fields: []core.FieldRule{{Name: "uid"}, {Name: "mail"}, {Name: "displayName", From: "cn"}, {Name: "uidNumber", Computed: true},
			{Name: "telephoneNumber", Mask: "***{last4}"}},
		Settings: []core.AppSetting{
			{Key: "listen", Pattern: "profile.<name>.listen", Value: `[":6637"]`, Origin: core.OriginFile}, {Key: "transport", Pattern: "profile.<name>.transport", Value: `"ldaps"`, Origin: core.OriginDefault},
			{Key: "upstream", Pattern: "profile.<name>.upstream", Value: `"corp"`, Origin: core.OriginFile}, {Key: "auth", Pattern: "profile.<name>.auth", Value: `"local"`, Origin: core.OriginFile},
			{Key: "second_factor", Pattern: "profile.<name>.second_factor", Value: `"totp"`, Origin: core.OriginFile}, {Key: "transition_until", Pattern: "profile.<name>.transition_until", Value: `"2027-06-30"`, Origin: core.OriginConsole},
			{Key: "virtual_base", Pattern: "profile.<name>.virtual_base", Value: `"dc=example,dc=org"`, Origin: core.OriginFile},
			{Key: "bases", Pattern: "profile.<name>.bases", Value: `["OU=Staff,DC=example,DC=org"]`, Origin: core.OriginFile},
			{Key: "filter", Pattern: "profile.<name>.filter", Value: `"(memberOf=` + group + `)"`, Origin: core.OriginFile},
			{Key: "attrs.allow", Pattern: "profile.<name>.attrs.allow", Value: `["uid", "mail", "displayName", "uidNumber", "telephoneNumber"]`, Origin: core.OriginFile},
			{Key: "cache.mode", Pattern: "profile.<name>.cache.mode", Value: `"replica"`, Origin: core.OriginFile},
			{Key: "client_bind.dn", Pattern: "profile.<name>.client_bind.dn", Value: `"` + tech[a.Name] + `"`, Origin: core.OriginFile},
			{Key: "client_bind.password_file", Pattern: "profile.<name>.client_bind.password_file", Value: `"/run/secrets/` + a.Name + `_bind"`, Origin: core.OriginFile},
		}}
	if dn, ok := tech[a.Name]; ok {
		at := last[a.Name]
		page.TechLogin = &core.TechLogin{Profile: a.Name, Title: a.Title, DN: dn, Origin: core.OriginFile, LastLogin: &at, Since: day(12, 1, 8, 0)}
		if a.Name == "crm" {
			page.TechLogin.Failures = 3
			page.TechLogin.Addresses = []core.AddressFailures{
				{Address: "192.0.2.34", Failures: 2, Last: at.Add(-time.Minute)},
				{Address: "192.0.2.77", Failures: 1, Last: at.Add(-95 * time.Minute)},
			}
		}
	}
	return page
}

// sampleUserApp is how a sample person is included in an application:
// chat and wiki by a group, crm by its filter.
func sampleUserApp(name string) core.UserApp {
	a := core.UserApp{Profile: name, Title: map[string]string{"chat": "Chat", "wiki": "Wiki", "crm": "CRM"}[name], Via: core.ViaFilter}
	switch name {
	case "chat":
		a.Via, a.ViaDN = core.ViaGroup, "CN=chat-users,OU=Groups,DC=example,DC=org"
	case "wiki":
		a.Via, a.ViaDN = core.ViaGroup, "CN=wiki-users,OU=Groups,DC=example,DC=org"
	}
	return a
}

// appUsers is the list of users of one application: the people of its
// copy, of whom the sample shows those included; nil for an unknown one.
func (f *fakeCore) appUsers(q core.UserQuery) core.UserPage {
	out := core.UserPage{Users: []core.User{}, Page: q.Page, PerPage: q.PerPage, Counts: f.users.Counts}
	for _, u := range f.users.Users {
		for _, a := range u.Apps {
			if a.Profile == q.App {
				out.Users = append(out.Users, u)
			}
		}
	}
	out.Total = len(out.Users)
	for _, a := range f.apps {
		if a.Name == q.App && a.People != nil {
			out.Total = *a.People
		}
	}
	return out
}
