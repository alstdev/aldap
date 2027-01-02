package webapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/diag"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/web/core"
)

// The tests of this file run the client of the web containers
// (internal/web/core) against this server over TLS: the two sides share
// no types, so the contract is checked here.

// fill sets every field of v to a value that is not zero, so a field one
// side lacks or names differently shows in the comparison.
func fill(v reflect.Value, n *int) {
	*n++
	switch v.Kind() {
	case reflect.String:
		v.SetString("s" + string(rune('a'+*n%26)))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(*n))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(uint64(*n))
	case reflect.Float32, reflect.Float64:
		v.SetFloat(float64(*n) + 0.5)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), n)
	case reflect.Slice:
		if v.Type() == reflect.TypeOf(json.RawMessage(nil)) {
			v.SetBytes([]byte(`{"k":"v"}`))
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), n)
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		if v.Type().Key().Kind() == reflect.String && v.Type().Elem().Kind() == reflect.Interface {
			v.SetMapIndex(reflect.ValueOf("k"), reflect.ValueOf("v"))
		}
		if v.Type().Key().Kind() == reflect.String && v.Type().Elem().Kind() == reflect.Int {
			v.SetMapIndex(reflect.ValueOf("k"), reflect.ValueOf(*n))
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Date(2026, 12, 9, 10, 0, *n%60, 0, time.UTC)))
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() && v.Type().Field(i).Tag.Get("json") != "-" {
				fill(f, n)
			}
		}
	case reflect.Interface:
		v.Set(reflect.ValueOf(json.RawMessage(`{"k":"v"}`)))
	default:
		panic("fill: a field of kind " + v.Kind().String())
	}
}

// generic turns a value into the form of its JSON.
func generic(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// richPanel answers with every field set.
type richPanel struct {
	*fakePanel
	overview Overview
	held     api.HeldSnapshot
	users    UserPage
	card     UserCard
	locks    []Lock
	blocks   []api.Block
	events   []events.Record
	apps     []App
	admins   []Admin
	names    []HeldName
	settings Settings
	guard    Guard
	inds     []Indicator
	query    UserQuery
	eventQ   EventQuery
	appPage  AppPage
	logins   []api.TechLogin
	testReq  vdir.TestRequest
}

func (p *richPanel) AppPage(name string) (AppPage, error) {
	if name != p.appPage.Name {
		return AppPage{}, api.ErrNotFound
	}
	return p.appPage, nil
}

func (p *richPanel) TechLogins() []api.TechLogin { return p.logins }

func (p *richPanel) TestProfile(_ context.Context, _ string, req vdir.TestRequest) (vdir.TestResult, error) {
	p.testReq = req
	return vdir.TestResult{Result: listener.Result{Code: 4}, DeniedAttrs: []string{"userPassword"}, DeniedTerms: []string{"pwdLastSet"},
		UpstreamFilter: "(&(uid=dan)(objectClass=user))", UpstreamRequests: []vdir.UpstreamRequest{{Base: "ou=staff,dc=example,dc=org", Filter: "(uid=dan)"}},
		PostFilter: "(x=1)", UpstreamQueries: 1, Honeytoken: "trap", Duration: 1500 * time.Microsecond,
		Entries: []listener.Entry{{DN: "uid=dan,ou=people,dc=example,dc=org", Attrs: []listener.Attribute{{Name: "mail", Values: []string{"dan@example.org"}}}}}}, nil
}

func (p *richPanel) UserList(_ context.Context, q UserQuery) (UserPage, error) {
	p.query = q
	return p.users, nil
}

func (p *richPanel) UserCard(_ context.Context, account string) (UserCard, error) {
	if account != p.card.Account {
		return UserCard{}, api.ErrNotFound
	}
	return p.card, nil
}

func (p *richPanel) Locks() []Lock                { return p.locks }
func (p *richPanel) Blocks() ([]api.Block, error) { return p.blocks, nil }
func (p *richPanel) Apps() []App                  { return p.apps }
func (p *richPanel) Admins() ([]Admin, error)     { return p.admins, nil }
func (p *richPanel) LostAdmins() ([]LostAdmin, error) {
	t := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	return []LostAdmin{{Account: "m.bondar", Key: "k-lost", Role: config.RoleOperator, Group: "cn=ops", Waiting: true, State: api.LostActive, Since: t, Checked: &t, Deletes: &t}}, nil
}
func (p *richPanel) HeldNames() ([]HeldName, error) { return p.names, nil }

func (p *richPanel) CheckUpstreams() error       { return nil }
func (p *richPanel) Guard() Guard                { return p.guard }
func (p *richPanel) Indicators() []Indicator     { return p.inds }
func (p *richPanel) Settings() (Settings, error) { return p.settings, nil }
func (p *richPanel) Events(q EventQuery) ([]events.Record, string) {
	p.eventQ = q
	return p.events, api.EventsFromHistory
}

func (p *richPanel) SignIns(context.Context, signin.Query, bool) (SigninList, error) {
	return SigninList{Source: api.EventsFromBuffer, Records: []events.Record{}}, nil
}

func (p *richPanel) Overview(context.Context) (Overview, error) { return p.overview, nil }

func (p *richPanel) Held(profile string) (api.HeldSnapshot, error) {
	if profile != p.held.Profile {
		return api.HeldSnapshot{}, api.ErrNotHeld
	}
	return p.held, nil
}

func fromLoopback(w *config.Web, _ *config.Ratelimit, _ *Options) {
	for i := range w.Clients {
		w.Clients[i].AllowCIDRs = []string{"127.0.0.0/8"}
	}
}

// liveClient serves the environment over TLS and returns a strict client.
func liveClient(t *testing.T, e *env, token string) *core.Client {
	t.Helper()
	srv := httptest.NewTLSServer(e.s.Handler())
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	c, err := core.New(core.Options{URL: srv.URL, CA: ca, Token: token, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWebClient_AdminContract(t *testing.T) {
	t.Parallel()
	panel := &richPanel{fakePanel: &fakePanel{}}
	n := 0
	fill(reflect.ValueOf(&panel.overview).Elem(), &n)
	fill(reflect.ValueOf(&panel.held).Elem(), &n)
	panel.held.Profile = "chat"
	for _, v := range []any{&panel.users, &panel.card, &panel.locks, &panel.blocks, &panel.events, &panel.apps, &panel.admins, &panel.names, &panel.settings, &panel.guard, &panel.inds,
		&panel.appPage, &panel.logins} {
		fill(reflect.ValueOf(v).Elem(), &n)
	}
	panel.card.Account = "j.smith/../x"
	// The session of the test has no permission of the server: a key of
	// level 3 is not on the page, and a secret shows no value (SPEC
	// §33.3); TestAppPage_Level3 covers the permission.
	for i := range panel.appPage.Settings {
		if panel.appPage.Settings[i].Secret {
			panel.appPage.Settings[i].Value, panel.appPage.Settings[i].Level3 = "", false
		}
	}
	if ov := panel.overview; ov.Users == 0 || ov.WithPassword == nil || len(ov.Apps) != 1 || ov.Apps[0].Transition == nil || len(ov.Events) != 1 || ov.Upstreams[0].Servers[0].Since == nil {
		t.Fatalf("the sample overview has empty fields: %+v", ov)
	}
	e, dir := dirEnv(t, withPanel(panel), fromLoopback)
	c := liveClient(t, e, adminToken)
	ctx := context.Background()
	who := core.Caller{Addr: netip.MustParseAddr(browserIP), Agent: "Mozilla/5.0 (test)\x00é"}
	followCookie(&who)

	info, err := c.AdminInfo(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	if info.Password != core.PasswordDirectory || !reflect.DeepEqual(info.Kinds, []string{core.KindEmergency, core.KindDirectory}) {
		t.Fatalf("info: %+v", info)
	}

	// Every refusal of a sign-in is the same error.
	for name, try := range map[string][3]string{
		"wrong password": {rescueUser, "wrong password 1", e.code()},
		"wrong code":     {rescueUser, rescuePass, "000000"},
		"unknown name":   {"nobody", rescuePass, e.code()},
	} {
		if _, err := c.AdminLogin(ctx, who, core.KindEmergency, try[0], try[1], try[2], testKey.text); !errors.Is(err, core.ErrCredentials) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	e.clk.add(31 * time.Second) // the code of the refused attempts is spent

	login, err := c.AdminLogin(ctx, who, core.KindEmergency, rescueUser, rescuePass, e.code(), testKey.text)
	if err != nil {
		t.Fatal(err)
	}
	if login.Session == "" || login.CSRF == "" || login.Account != rescueUser || login.Kind != core.KindEmergency || login.Role != core.RoleAdmin {
		t.Fatalf("login: account %q kind %q role %q", login.Account, login.Kind, login.Role)
	}
	who.Session, who.CSRF = login.Session, login.CSRF

	sess, err := c.AdminSession(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Account != rescueUser || sess.Role != core.RoleAdmin || !sess.Expires.After(e.clk.now()) {
		t.Fatalf("session: %+v", sess)
	}

	ov, err := c.AdminOverview(ctx, who)
	if err != nil {
		t.Fatal(err)
	}
	// Nor does it show the values of the weaker settings (SPEC §42.1).
	for i := range panel.overview.Warnings {
		panel.overview.Warnings[i].Message = ""
	}
	if got, want := generic(t, ov), generic(t, panel.overview); !reflect.DeepEqual(got, want) {
		t.Fatalf("overview differs:\n got %v\nwant %v", got, want)
	}

	held, err := c.AdminHeld(ctx, who, "chat")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := generic(t, held), generic(t, panel.held); !reflect.DeepEqual(got, want) {
		t.Fatalf("held differs:\n got %v\nwant %v", got, want)
	}
	if _, err := c.AdminHeld(ctx, who, "wiki/../x"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("nothing held: %v", err)
	}

	// The reading pages: every field of every answer arrives.
	same := func(name string, got, want any, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if g, w := generic(t, got), generic(t, want); !reflect.DeepEqual(g, w) {
			t.Fatalf("%s differs:\n got %v\nwant %v", name, g, w)
		}
	}
	page, err := c.AdminUsers(ctx, who, core.UserQuery{Q: "smith & co", Filter: core.FilterLocked, Page: 3, PerPage: 7})
	same("users", page, panel.users, err)
	if q := panel.query; q.Q != "smith & co" || q.Filter != FilterLocked || q.Page != 3 || q.PerPage != 7 {
		t.Fatalf("query of the list: %+v", q)
	}
	if u := panel.users.Users[0]; u.PasswordSet == nil || u.LastFailure == nil || u.Link == nil || len(panel.users.Counts) != 1 {
		t.Fatalf("the sample list has empty fields: %+v", panel.users)
	}
	card, err := c.AdminUser(ctx, who, panel.card.Account)
	same("card", card, panel.card, err)
	if panel.card.Checked == nil || panel.card.Block == nil || len(panel.card.Locks) != 1 || len(panel.card.History) != 1 {
		t.Fatalf("the sample card has empty fields: %+v", panel.card)
	}
	if _, err := c.AdminUser(ctx, who, "nobody"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("an unknown account: %v", err)
	}
	locks, err := c.AdminLocks(ctx, who)
	same("locks", locks, panel.locks, err)
	blocks, err := c.AdminBlocks(ctx, who)
	same("blocks", blocks, panel.blocks, err)
	evs, err := c.AdminEvents(ctx, who, core.EventQuery{Limit: 25, Types: []string{"lock", "unlock"}})
	same("events", evs.Records, panel.events, err)
	if evs.Source != core.SourceHistory {
		t.Fatalf("the events come from %q", evs.Source)
	}
	if q := panel.eventQ; !q.Tail || q.Limit != 25 || len(q.Types) != 2 || q.Types[1] != "unlock" {
		t.Fatalf("query of the events: %+v", q)
	}
	apps, err := c.AdminApps(ctx, who)
	same("apps", apps, panel.apps, err)
	app, err := c.AdminApp(ctx, who, panel.appPage.Name)
	same("app", app, panel.appPage, err)
	if a := panel.appPage; a.TechLogin == nil || a.People == nil || len(a.Settings) != 1 || len(a.Selection.Searches) != 1 || len(a.Fields) != 1 {
		t.Fatalf("the sample application has empty fields: %+v", a)
	}
	if _, err := c.AdminApp(ctx, who, "nope/../x"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("an unknown application: %v", err)
	}
	logins, err := c.AdminTechLogins(ctx, who)
	same("logins", logins, panel.logins, err)
	if _, err := c.AdminUsers(ctx, who, core.UserQuery{App: "chat & co", Filter: core.FilterAll}); err != nil || panel.query.App != "chat & co" {
		t.Fatalf("the list of an application: %+v %v", panel.query, err)
	}
	if u := panel.users.Users[0]; len(u.Apps) != 1 || len(u.Fields) != 1 {
		t.Fatalf("the sample list has no applications and fields: %+v", u)
	}
	admins, err := c.AdminAdmins(ctx, who)
	same("admins", admins, panel.admins, err)
	if panel.admins[0].Link == nil {
		t.Fatalf("the sample administrators have empty fields: %+v", panel.admins)
	}
	names, err := c.AdminHeldNames(ctx, who)
	same("held names", names, panel.names, err)
	settings, err := c.AdminSettings(ctx, who)
	same("settings", settings, panel.settings, err)
	guard, err := c.AdminGuard(ctx, who)
	same("guard", guard, panel.guard, err)
	inds, err := c.AdminIndicators(ctx, who)
	same("indicators", inds, panel.inds, err)
	if g := panel.guard; !g.Lockdown || g.Source == "" || !g.Anomaly || g.LearningUntil == nil || len(panel.inds) != 1 || !panel.inds[0].Locked {
		t.Fatalf("the sample guard and indicators have empty fields: %+v %+v", panel.guard, panel.inds)
	}
	if s := panel.settings; s.Policy == nil || s.Page == nil || s.Link.StoredS == nil || s.Policy.Stored.MinLength == nil || s.Page.Stored.Generator.Kind == nil {
		t.Fatalf("the sample settings have empty fields: %+v", s)
	}

	// The actions of the panel: every call reaches its handler with its
	// values, and a sensitive one asks for a fresh code first.
	e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
	if err := c.AdminUnblock(ctx, who, "alice"); !errors.Is(err, core.ErrStepUp) {
		t.Fatalf("a sensitive action with an old 2FA check: %v", err)
	}
	if err := c.AdminStepUp(ctx, who, "000000"); !errors.Is(err, core.ErrCode) {
		t.Fatalf("step-up with a wrong code: %v", err)
	}
	if err := c.AdminStepUp(ctx, who, e.code()); err != nil {
		t.Fatalf("step-up: %v", err)
	}
	panel.reset()
	until := e.clk.now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	var sent core.SettingsUpdate
	fill(reflect.ValueOf(&sent).Elem(), &n)
	var userLink, appLink, adminLink core.Link
	for name, call := range map[string]func() error{
		"block":            func() error { return c.AdminBlock(ctx, who, "j.smith/../x", "left & gone", &until) },
		"block for good":   func() error { return c.AdminBlock(ctx, who, "alice", "left", nil) },
		"unblock":          func() error { return c.AdminUnblock(ctx, who, "alice") },
		"link":             func() (err error) { userLink, err = c.AdminUserLink(ctx, who, "alice"); return err },
		"link revoke":      func() error { return c.AdminUserLinkRevoke(ctx, who, "alice") },
		"totp link":        func() (err error) { appLink, err = c.AdminUserTOTPLink(ctx, who, "alice"); return err },
		"totp link revoke": func() error { return c.AdminUserTOTPLinkRevoke(ctx, who, "alice") },
		"password remove":  func() error { return c.AdminPasswordRemove(ctx, who, "alice") },
		"totp reset":       func() error { return c.AdminTOTPReset(ctx, who, "alice") },
		"unlock":           func() error { return c.AdminUnlock(ctx, who, core.TargetIP, "203.0.113.24", "", "") },
		"unlock in an app": func() error {
			return c.AdminUnlock(ctx, who, core.TargetAccount, "j.smith/../x", core.ScopeApp, "chat")
		},
		"transition":        func() error { return c.AdminTransition(ctx, who, "chat", &until) },
		"transition reset":  func() error { return c.AdminTransition(ctx, who, "chat", nil) },
		"admin link":        func() (err error) { adminLink, err = c.AdminAdminLink(ctx, who, "bob"); return err },
		"admin link revoke": func() error { return c.AdminAdminLinkRevoke(ctx, who, "bob/../x") },
		"reload":            func() error { return c.AdminReload(ctx, who) },
		"backup now": func() error {
			cp, err := c.AdminBackupNow(ctx, who)
			if err == nil && (cp.File == "" || cp.Taken.IsZero() || cp.Bytes == 0) {
				err = fmt.Errorf("the copy: %+v", cp)
			}
			return err
		},
		"settings": func() error { _, err := c.AdminSettingsPut(ctx, who, sent); return err },
		"approve":  func() error { return c.AdminHeldDecide(ctx, who, "chat", core.DecisionApprove, "h1") },
		"reject":   func() error { return c.AdminHeldDecide(ctx, who, "chat", core.DecisionReject, "h1") },
		"names": func() error {
			out, err := c.AdminDecideNames(ctx, who, core.NameSame, []core.NamePair{{Key: "k2", Former: "k1"}, {Key: "k3"}})
			if err == nil && (out.As != core.NameSame || len(out.Decided) != 2 || out.Decided[0] != (core.NameDecided{Account: "name of k2", Key: "k2", Former: "k1"}) ||
				len(out.Waiting) != 0 || len(out.Links) != 1) {
				err = fmt.Errorf("the decision: %+v", out)
			}
			return err
		},
		"lock": func() error {
			l, err := c.AdminLock(ctx, who, core.TargetAccount, "j.smith/../x", 90*time.Minute, "ticket & 42")
			if err == nil && (l.Key != "j.smith/../x" || l.Reason != "ticket & 42" || l.Source != "panel") {
				err = fmt.Errorf("the lock: %+v", l)
			}
			return err
		},
		"lockdown on":  func() error { return c.AdminSetLockdown(ctx, who, true) },
		"lockdown off": func() error { return c.AdminSetLockdown(ctx, who, false) },
		"sync":         func() error { return c.AdminSync(ctx, who, "chat") },
		"learn": func() error {
			until, err := c.AdminLearn(ctx, who, 36*time.Hour)
			if err == nil && until.IsZero() {
				err = errors.New("no end of the learning")
			}
			return err
		},
	} {
		if err := call(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	noted := map[string]bool{}
	for _, call := range panel.noted() {
		noted[call] = true
	}
	for _, want := range []string{
		"block j.smith/../x by " + rescueUser, "block alice by " + rescueUser, "unblock alice by " + rescueUser, "link alice by " + rescueUser,
		"totp-link alice by " + rescueUser, "totp-link-revoke alice by " + rescueUser, "password-remove alice by " + rescueUser,
		"link-revoke alice by " + rescueUser, "totp-reset alice by " + rescueUser + " as admin", "unlock ip 203.0.113.24",
		"unlock account j.smith/../x app chat",
		"transition chat " + until.Format(time.RFC3339), "transition chat reset", "admin-link bob by " + rescueUser, "set-settings",
		"names same [{k2 k1} {k3 }] by " + rescueUser + " from panel",
		"decide chat true by " + rescueUser, "decide chat false by " + rescueUser,
		`lock account j.smith/../x 1h30m0s "ticket & 42"`, "set-lockdown true", "set-lockdown false", "sync chat", "learn 36h0m0s",
		"admin-link-revoke bob/../x by " + rescueUser, "reload", "backup-now",
	} {
		if !noted[want] {
			t.Errorf("the core was not asked %q; calls: %v", want, panel.noted())
		}
	}
	if len(noted) != 26 {
		t.Errorf("%d calls of the admin panel for 26 actions: %v", len(noted), panel.noted())
	}
	res, err := c.AdminAppTest(ctx, who, "chat", core.AppTest{Base: "ou=people,dc=example,dc=org", Scope: "one", Filter: "(uid=dan)", Attrs: []string{"mail"}, SizeLimit: 5})
	if err != nil {
		t.Fatal(err)
	}
	// Without the permission of the server the decoy is not marked and
	// the alarm names the administrator (SPEC §33.3).
	if q := panel.testReq; q.Filter != "(uid=dan)" || q.Base != "ou=people,dc=example,dc=org" || q.SizeLimit != 5 || len(q.Attrs) != 1 || q.By == "" || q.Quiet {
		t.Errorf("the test the core received: %+v", q)
	}
	if res.ResultCode != 4 || len(res.Entries) != 1 || res.Entries[0].Attrs["mail"][0] != "dan@example.org" || res.EffectiveFilter == "" || len(res.UpstreamRequests) != 1 ||
		res.DurationMS != 1.5 || res.Honeytoken != "" || len(res.DeniedAttrs) != 1 || len(res.DeniedTerms) != 1 || res.PostFilter == "" || res.UpstreamQueries != 1 {
		t.Errorf("the test result: %+v", res)
	}
	if _, err := c.AdminAppTest(ctx, who, "chat", core.AppTest{}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("a test without a filter: %v", err)
	}
	if userLink.Account != "alice" || userLink.Code != "AAAA-BBBB-CCCC" || userLink.Purpose != vault.PurposePassword ||
		appLink.Account != "alice" || appLink.Purpose != vault.PurposeTOTP ||
		adminLink.Account != "bob" || adminLink.Code != "DDDD-EEEE-FFFF" || adminLink.Purpose != vault.PurposeConsole {
		t.Errorf("links: %+v %+v %+v", userLink, appLink, adminLink)
	}
	if got, want := generic(t, panel.lastSet), generic(t, sent); !reflect.DeepEqual(got, want) {
		t.Errorf("the settings the core received differ:\n got %v\nwant %v", got, want)
	}
	if sent.Policy == nil || sent.Policy.History == nil || sent.LinkTTLS == nil || sent.Page == nil || sent.Page.Generator.Kind == nil || sent.Page.SupportContacts == nil {
		t.Fatalf("the sample settings have empty fields: %+v", sent)
	}

	// The permission of the server: the configuration is refused without
	// it, a request without the signature of the browser too; a signed
	// request shows its code, and once approved the configuration comes.
	if _, err := c.AdminConfig(ctx, who); !errors.Is(err, core.ErrPermit) {
		t.Fatalf("config without the permission: %v", err)
	}
	if _, err := c.AdminStoreUnlock(ctx, who); !errors.Is(err, core.ErrPermit) {
		t.Fatalf("the key of the store without the permission: %v", err)
	}
	if _, err := c.AdminPermitRequest(ctx, who, core.RequestSession, "", ""); !errors.Is(err, core.ErrUnsigned) {
		t.Fatalf("an unsigned request: %v", err)
	}
	ch, err := c.AdminChallenge(ctx, who, core.ActionRequest, core.RequestSession)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := c.AdminPermitRequest(ctx, who, core.RequestSession, ch.Challenge, testKey.sign(t, ActionMessage(ch.Challenge, core.ActionRequest, core.RequestSession)))
	if err != nil || pm.State != core.PermitPending || len(pm.Code) != requestCodeLen || pm.Expires == nil || pm.Store {
		t.Fatalf("request: %+v %v", pm, err)
	}
	if _, err := e.s.ApproveRequest(context.Background(), pm.Code, 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	if s, err := c.AdminSession(ctx, who); err != nil || !s.Permit.Active() || s.Permit.Until == nil {
		t.Fatalf("session with the permission: %+v %v", s.Permit, err)
	}
	if st, err := c.AdminStoreUnlock(ctx, who); err != nil || st.State != "unlocked" || !st.Configured {
		t.Fatalf("the key of the store: %+v %v", st, err)
	}
	if _, err := c.AdminRecording(ctx, who, "chat"); err != nil {
		t.Fatalf("the recording without a file: %v", err)
	}
	var refusal *core.Error
	if err := c.AdminRecord(ctx, who, "chat", true); !errors.As(err, &refusal) || refusal.Code != core.CodeNoRecordFile {
		t.Fatalf("a start without a file: %v", err)
	}
	panel.mu.Lock()
	panel.recFiles = map[int]string{0: sampleRecording, 1: "{\"base\":\"\"}\n"}
	panel.mu.Unlock()
	if err := c.AdminRecord(ctx, who, "chat", true); err != nil {
		t.Fatalf("start: %v", err)
	}
	rec, err := c.AdminRecording(ctx, who, "chat")
	if err != nil || !rec.File || !rec.On || len(rec.Files) != 2 || rec.Files[0].Bytes != int64(len(sampleRecording)) || rec.Files[1].Index != 1 || rec.Files[1].Modified.IsZero() {
		t.Fatalf("the recording: %+v %v", rec, err)
	}
	file, err := c.AdminRecordingFile(ctx, who, "chat", 0)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	got, err := io.ReadAll(file)
	if cerr := file.Close(); err != nil || cerr != nil || string(got) != sampleRecording {
		t.Fatalf("the file: %q %v %v", got, err, cerr)
	}
	if _, err := c.AdminRecordingFile(ctx, who, "chat", 7); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("no such file: %v", err)
	}
	rep, err := c.AdminReplay(ctx, who, "chat", 0)
	// The rich panel answers every search with one entry.
	if err != nil || rep.Total != 3 || rep.Same != 0 || len(rep.Diffs) != 3 || rep.Diffs[0].Line != 2 || rep.Diffs[0].ExtraCount != 1 || len(rep.Diffs[0].Extra) != 1 ||
		len(rep.Diffs[2].ResultCode) != 2 || rep.Diffs[2].ResultCode[0] != 32 {
		t.Fatalf("replay: %+v %v", rep, err)
	}
	if _, err := c.AdminReplay(ctx, who, "chat", 1); !errors.As(err, &refusal) || refusal.Code != core.CodeRecordingInvalid {
		t.Fatalf("a file that does not parse: %v", err)
	}
	bundle, err := c.AdminDiagnostics(ctx, who)
	if err != nil {
		t.Fatalf("the diagnostic bundle: %v", err)
	}
	gz, err := io.ReadAll(bundle)
	if cerr := bundle.Close(); err != nil || cerr != nil || len(gz) < 2 || gz[0] != 0x1f || gz[1] != 0x8b {
		t.Fatalf("the diagnostic bundle: %d bytes %v %v", len(gz), err, cerr)
	}
	if core.DiagnosticsFileName != diag.FileName {
		t.Errorf("the admin panel names the bundle %q, aldapctl %q", core.DiagnosticsFileName, diag.FileName)
	}
	panel.config = ConfigView{Keys: []config.KeyView{{Key: "server.mode", Value: `"proxy"`, Origin: config.OriginFile}, {Key: "web.admin.emergency_password_hash", Secret: true}},
		Errors: []config.Issue{{Path: "server.listen", Msg: "bad"}}}
	cv, err := c.AdminConfig(ctx, who)
	if err != nil || len(cv.Keys) != 2 || cv.Keys[0].Origin != config.OriginFile || !cv.Keys[1].Secret || len(cv.Errors) != 1 || cv.Errors[0].Path != "server.listen" {
		t.Fatalf("config: %+v %v", cv, err)
	}

	// A write without the token of the session is refused.
	noToken := who
	noToken.CSRF = ""
	if err := c.AdminLogout(ctx, noToken); !errors.Is(err, core.ErrCSRF) {
		t.Fatalf("logout without the token: %v", err)
	}
	if err := c.AdminLogout(ctx, who); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AdminSession(ctx, who); !errors.Is(err, core.ErrSession) {
		t.Fatalf("after sign-out: %v", err)
	}
	if _, err := c.AdminOverview(ctx, who); !errors.Is(err, core.ErrSession) {
		t.Fatalf("overview after sign-out: %v", err)
	}

	// A console link: the check, then the app (the fake asks for no
	// console password).
	a := dir.byName("bob")
	anon := core.Caller{Addr: who.Addr}
	if _, err := c.AdminLinkCheck(ctx, anon, "bob", "0000-0000-0000"); !errors.Is(err, core.ErrLink) {
		t.Fatalf("wrong link: %v", err)
	}
	if steps, err := c.AdminLinkCheck(ctx, anon, "bob", a.link); err != nil || steps.Account != "bob" || steps.Password {
		t.Fatalf("check: %+v %v", steps, err)
	}
	if _, err := c.AdminLinkPassword(ctx, anon, "bob", a.link, "example admin panel password", ""); !errors.Is(err, core.ErrStep) {
		t.Fatalf("an admin panel password the link does not take: %v", err)
	}
	if err := c.AdminLinkAppConfirm(ctx, anon, "bob", a.link, "000000"); !errors.Is(err, core.ErrStep) {
		t.Fatalf("confirmation before the app step: %v", err)
	}
	enr, err := c.AdminLinkAppStart(ctx, anon, "bob", a.link)
	if err != nil {
		t.Fatal(err)
	}
	if enr.Account != "bob" || enr.Secret == "" || enr.URI == "" {
		t.Fatalf("enrolment without a secret")
	}
	if err := c.AdminLinkAppConfirm(ctx, anon, "bob", a.link, "000000"); !errors.Is(err, core.ErrCode) {
		t.Fatalf("wrong code: %v", err)
	}
	dir.mu.Lock()
	pending := append([]byte(nil), a.pending...)
	dir.mu.Unlock()
	if err := c.AdminLinkAppConfirm(ctx, anon, "bob", a.link, e.codeOf(pending)); err != nil {
		t.Fatal(err)
	}

	// The address and the browser of the person reach the events.
	var seen bool
	for _, ev := range e.ev.all() {
		if ev.ClientIP != "" && ev.ClientIP != browserIP {
			t.Errorf("event %s carries address %s", ev.Event, ev.ClientIP)
		}
		seen = seen || ev.ClientIP == browserIP
	}
	if !seen {
		t.Error("no event carries the address of the browser")
	}
}

func TestWebClient_Refusals(t *testing.T) {
	t.Parallel()
	e, _ := dirEnv(t, withPanel(&fakePanel{}), fromLoopback)
	ctx := context.Background()
	who := core.Caller{Addr: netip.MustParseAddr(browserIP)}
	// A wrong token, the token of the other role and a call without the
	// address of the browser are faults of the deployment.
	for name, c := range map[string]*core.Client{
		"unknown token": liveClient(t, e, "unknown-token-0123456789abcdef-0123456789"),
		"other role":    liveClient(t, e, portalToken),
	} {
		_, err := c.AdminInfo(ctx, who)
		if !errors.Is(err, core.ErrUnavailable) || errors.Is(err, core.ErrSession) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := liveClient(t, e, adminToken)
	if _, err := c.AdminInfo(ctx, core.Caller{}); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("no address: %v", err)
	}
	if _, err := c.AdminSession(ctx, who); !errors.Is(err, core.ErrSession) {
		t.Errorf("no session: %v", err)
	}
	bad := who
	bad.Session, bad.CSRF = "not-a-session", "x"
	if _, err := c.AdminOverview(ctx, bad); !errors.Is(err, core.ErrSession) {
		t.Errorf("unknown session: %v", err)
	}
}

// TestWebClient_Bounds: the bounds the forms of the panel show are the
// ones the core checks.
func TestWebClient_Bounds(t *testing.T) {
	t.Parallel()
	for name, pair := range map[string][2]int{
		"min_length, least": {core.PolicyMinLength, vault.MinPolicyLength}, "min_length, most": {core.PolicyMaxMinLength, vault.MaxPolicyLength},
		"max_length": {core.PolicyMaxLength, vault.MaxPasswordLength}, "history": {core.PolicyMaxHistory, vault.MaxHistory},
		"words, least": {core.GeneratorMinWords, vault.MinGeneratorWords}, "words, most": {core.GeneratorMaxWords, vault.MaxGeneratorWords},
		"length, least": {core.GeneratorMinLength, vault.MinGeneratorLength}, "length, most": {core.GeneratorMaxLength, vault.MaxGeneratorLength},
		"org_name": {core.OrgNameMaxLen, vault.MaxOrgName}, "support_contacts": {core.SupportMaxLen, vault.MaxSupportContacts},
		"controller_name": {core.ControllerNameMaxLen, config.MaxControllerName}, "privacy contact": {core.PrivacyContactMaxLen, config.MaxPrivacyContact},
		"controller_address": {core.ControllerAddressMaxLen, config.MaxControllerAddress},
		"notice text":        {core.NoticeTextMaxLen, privacy.MaxText},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: the admin panel has %d, the core %d", name, pair[0], pair[1])
		}
	}
	if core.GeneratorWords != vault.GeneratorWords || core.GeneratorChars != vault.GeneratorChars {
		t.Error("the kinds of the generator differ")
	}
	if core.DecisionApprove != "approve" || core.DecisionReject != "reject" {
		t.Error("the decisions differ")
	}
	reasons := []string{privacy.ReasonController, privacy.ReasonAddress, privacy.ReasonContact, privacy.ReasonFields, privacy.ReasonSource, privacy.ReasonRecipients,
		privacy.ReasonGrace, privacy.ReasonAnonymise, privacy.ReasonChanges, privacy.ReasonBackups, privacy.ReasonEvents, privacy.ReasonBrowsers, privacy.ReasonValues, privacy.ReasonLocks, privacy.ReasonApprovals, privacy.ReasonText}
	if !slices.Equal(core.NoticeReasons, reasons) {
		t.Errorf("the reasons of an out-of-date notice differ: %v, %v", core.NoticeReasons, reasons)
	}
}
