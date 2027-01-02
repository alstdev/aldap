package main

// This file: the applications for the console and aldapctl (SPEC §32.9):
// the settings and the selection of a profile, the people of its copy,
// how each person is included, the fields of [web.admin] user_fields and
// the technical logins.

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// clientBindLog keeps in memory the binds of the technical login of each
// profile that reached the check of its password: the last successful one
// and the refused ones of the last day, counted per hour, together and per
// address (SPEC §42.7). It starts empty with the process
// (docs/DECISIONS.md, «Technical logins»).
type clientBindLog struct {
	mu    sync.Mutex
	since time.Time
	by    map[string]*clientBinds
	// tech knows the addresses the logins signed in from (nil: tests).
	tech *techAddrs
}

type clientBinds struct {
	last  time.Time
	fails failDay
	addrs map[string]*addrFails
}

// addrFails are the refused binds of one address.
type addrFails struct {
	fails failDay
	last  time.Time
}

// maxLoginAddrs bounds the addresses kept per profile: a new one takes the
// place of the one that failed the longest ago.
const maxLoginAddrs = 100

// failDay counts the refused binds of the last 24 hours, per hour.
type failDay [24]failHour

// failHour counts the refused binds of one hour (hour = Unix time / 3600).
type failHour struct {
	hour int64
	n    int
}

func (d *failDay) add(at time.Time) {
	h := at.Unix() / 3600
	slot := &d[h%24]
	if slot.hour != h {
		*slot = failHour{hour: h}
	}
	slot.n++
}

func (d *failDay) count(now time.Time) int {
	cur, n := now.Unix()/3600, 0
	for _, s := range d {
		if s.n > 0 && s.hour > cur-24 && s.hour <= cur {
			n += s.n
		}
	}
	return n
}

// failedFrom counts a refused bind of an address.
func (b *clientBinds) failedFrom(ip string, at time.Time) {
	a := b.addrs[ip]
	if a == nil {
		if b.addrs == nil {
			b.addrs = map[string]*addrFails{}
		}
		if len(b.addrs) >= maxLoginAddrs {
			oldest := ""
			for k, x := range b.addrs {
				if oldest == "" || x.last.Before(b.addrs[oldest].last) {
					oldest = k
				}
			}
			delete(b.addrs, oldest)
		}
		a = &addrFails{}
		b.addrs[ip] = a
	}
	a.fails.add(at)
	a.last = at
}

func newClientBindLog(now time.Time) *clientBindLog {
	return &clientBindLog{since: now.UTC(), by: map[string]*clientBinds{}}
}

// ClientBind implements vdir.ClientBindLog.
func (l *clientBindLog) ClientBind(profile, ip string, ok bool, chars int, at time.Time) {
	if l == nil {
		return
	}
	switch {
	case l.tech == nil:
	case ok:
		l.tech.signedIn(profile, ip, chars, at)
	default:
		l.tech.failed(profile, ip, at)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.by[profile]
	if b == nil {
		b = &clientBinds{}
		l.by[profile] = b
	}
	if ok {
		if at.After(b.last) {
			b.last = at
		}
		return
	}
	b.fails.add(at)
	b.failedFrom(ip, at)
}

// get returns the last successful bind of the profile (zero: none) and
// the refused binds of the last day at now: how many, and per address, the
// latest first. An address without one in the last day is forgotten.
func (l *clientBindLog) get(profile string, now time.Time) (last time.Time, fails int, by []api.AddressFailures) {
	if l == nil {
		return time.Time{}, 0, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.by[profile]
	if b == nil {
		return time.Time{}, 0, nil
	}
	for ip, a := range b.addrs {
		n := a.fails.count(now)
		if n == 0 {
			delete(b.addrs, ip)
			continue
		}
		by = append(by, api.AddressFailures{Address: ip, Failures: n, Last: a.last.UTC()})
	}
	slices.SortFunc(by, func(x, y api.AddressFailures) int {
		return cmp.Or(y.Last.Compare(x.Last), cmp.Compare(x.Address, y.Address))
	})
	return b.last, b.fails.count(now), by
}

// served returns the served profile of a name (nil: none).
func (d *daemon) served(name string) *servedProfile {
	for _, sp := range d.profiles {
		if sp.name == name {
			return sp
		}
	}
	return nil
}

// copyOf returns the current copy of a profile.
func (d *daemon) copyOf(name string) (any, bool) {
	sp := d.served(name)
	if sp == nil || sp.cache == nil || sp.cache.replica == nil {
		return nil, false
	}
	data, _, ok := sp.cache.replica.Current()
	return data, ok
}

// ProfileView implements api.Apps.
func (c *controller) ProfileView(name string) (api.ProfileView, error) {
	d := c.daemon()
	p, ok := d.cfg.Profiles[name]
	if !ok {
		return api.ProfileView{}, fmt.Errorf("profile %q: %w", name, api.ErrNotFound)
	}
	out := api.ProfileView{Title: p.Title, Settings: d.profileSettings(name, p, false), Fields: fieldRules(p), TechLogin: d.techLogin(name, p),
		Selection: api.Selection{Searches: []vdir.SelectionSearch{}, Sources: []vdir.SelectionSearch{}}}
	for _, info := range c.Profiles() {
		if info.Name == name {
			out.ProfileInfo = info
		}
	}
	if sp := d.served(name); sp != nil && sp.dir != nil {
		sel, err := sp.dir.Selection()
		if err != nil {
			return api.ProfileView{}, fmt.Errorf("profile %q: %w", name, err)
		}
		out.Selection = api.SelectionOf(&sel)
	}
	out.People = d.peopleOf(name)
	out.RepeatedCodes = d.repeatedCodes(name)
	return out, nil
}

// peopleOf counts the people of the copy of a profile (nil: no copy).
func (d *daemon) peopleOf(name string) *int {
	data, ok := d.copyOf(name)
	if !ok {
		return nil
	}
	n := 0
	for _, a := range vdir.ReplicaAccounts(data) {
		if !a.NoID {
			n++
		}
	}
	return &n
}

// profileSettings lists the keys of a profile; the end of the transition
// period set in the console replaces the one of the file. The trap
// accounts render as "***" unless decoys is set: only the console asks
// for them, and the web API shows them with the permission of the server
// only (SPEC §33.3).
func (d *daemon) profileSettings(name string, p *config.Profile, decoys bool) []api.Setting {
	return d.settingsOf(name, p, decoys, p.Settings())
}

// consoleSettings lists every key of the profile for the page of the
// application in the console (SPEC §33.10); the web API hides the keys of
// level 3 without the permission of the server.
func (d *daemon) consoleSettings(name string, p *config.Profile) []api.Setting {
	return d.settingsOf(name, p, true, p.AllSettings())
}

func (d *daemon) settingsOf(name string, p *config.Profile, decoys bool, settings []config.ProfileSetting) []api.Setting {
	var console *api.Setting
	if v := d.state.vault; v != nil && v.pw != nil && v.own == nil && !v.Locked() && p.Auth == "local" && d.cfg.ConsoleDecides(vault.TransitionKey(name)) {
		if t, ok, err := v.pw.TransitionOverride(name); err == nil && ok {
			console = &api.Setting{Key: "transition_until", Value: fmt.Sprintf("%q", t.UTC().Format(time.DateOnly)), Origin: api.OriginConsole}
		}
	}
	out := []api.Setting{}
	for _, s := range settings {
		if console != nil && s.Key == console.Key {
			// The value of the console takes the place of the key.
			console.Pattern = s.Pattern
			out = append(out, *console)
			console = nil
			continue
		}
		origin := s.Origin
		if origin == "" {
			origin = api.OriginDefault
		}
		value := s.Value
		if s.Decoy && !decoys {
			value = `"***"`
		}
		out = append(out, api.Setting{Key: s.Key, Value: value, Origin: origin, Secret: s.Secret, Level3: s.Level3, Pattern: s.Pattern, Empty: s.Empty})
	}
	if console != nil {
		out = append(out, *console)
	}
	return out
}

// fieldRules lists how the application gets each attribute of
// attrs.allow: the rules, never the values.
func fieldRules(p *config.Profile) []api.FieldRule {
	out := make([]api.FieldRule, 0, len(p.Attrs.Allow))
	for _, a := range p.Attrs.Allow {
		r := api.FieldRule{Name: a, From: lookupFold(p.Attrs.Map, a), Mask: lookupFold(p.Attrs.Mask, a)}
		_, r.Computed = findFold(p.Attrs.Computed, a)
		if r.Computed {
			r.From = ""
		}
		out = append(out, r)
	}
	return out
}

func lookupFold(m map[string]string, key string) string {
	v, _ := findFold(m, key)
	return v
}

func findFold(m map[string]string, key string) (string, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// techLogin describes the technical login of a profile (nil: none). Its
// password is never read here.
func (d *daemon) techLogin(name string, p *config.Profile) *api.TechLogin {
	if p.ClientBind.DN == "" {
		return nil
	}
	origin := p.Origin("client_bind.dn")
	if origin == "" {
		origin = api.OriginFile
	}
	t := &api.TechLogin{Profile: name, Title: p.Title, DN: p.ClientBind.DN, Origin: origin}
	now := time.Now()
	last, fails, by := d.state.clientBinds.get(name, now)
	if !last.IsZero() {
		last = last.UTC()
		t.LastLogin = &last
	}
	t.Failures, t.Addresses = fails, by
	if l := d.state.clientBinds; l != nil {
		t.Since = l.since
	}
	return t
}

// TechLogins implements api.Apps.
func (c *controller) TechLogins() []api.TechLogin {
	d := c.daemon()
	out := []api.TechLogin{}
	for _, name := range sortedKeys(d.cfg.Profiles) {
		if t := d.techLogin(name, d.cfg.Profiles[name]); t != nil {
			out = append(out, *t)
		}
	}
	return out
}

// ProfileUsers implements api.Apps.
func (c *controller) ProfileUsers(ctx context.Context, name string, q api.PeopleQuery) (api.PeoplePage, error) {
	d := c.daemon()
	p, ok := d.cfg.Profiles[name]
	if !ok {
		return api.PeoplePage{}, fmt.Errorf("profile %q: %w", name, api.ErrNotFound)
	}
	if p.Cache.Mode != "replica" {
		return api.PeoplePage{}, fmt.Errorf("profile %q: %w", name, api.ErrNotReplica)
	}
	page, err := c.UserList(ctx, webapi.UserQuery{Q: q.Q, Filter: webapi.FilterAll, App: name, Page: q.Page, PerPage: q.PerPage})
	if err != nil {
		return api.PeoplePage{}, err
	}
	out := api.PeoplePage{People: make([]api.Person, 0, len(page.Users)), Total: page.Total, Page: page.Page, PerPage: page.PerPage}
	for i := range page.Users {
		u := &page.Users[i]
		pr := api.Person{Account: u.Account, Key: u.Key, DN: u.DN, UPN: u.UPN, Access: u.Access, Blocked: u.Blocked, Held: u.Held, NoTOTP: u.NoTOTP && asksCode(p), Fields: u.Fields}
		for _, a := range u.Apps {
			if a.Profile == name {
				pr.Via, pr.ViaDN = a.Via, a.ViaDN
			}
		}
		out.People = append(out.People, pr)
	}
	return out, nil
}

// rowContext computes, once per list, what the rows show of the
// applications and the copies: the selection of each profile and the
// copies with user_fields.
type rowContext struct {
	d      *daemon
	fields []string
	sels   map[string]*vdir.Selection
	copies map[string]any
}

func (d *daemon) newRowContext() *rowContext {
	return &rowContext{d: d, fields: d.cfg.Web.Admin.UserFields, sels: map[string]*vdir.Selection{}, copies: map[string]any{}}
}

// selection returns the selection of a profile (nil: none).
func (rc *rowContext) selection(name string) *vdir.Selection {
	if s, ok := rc.sels[name]; ok {
		return s
	}
	var out *vdir.Selection
	if sp := rc.d.served(name); sp != nil && sp.dir != nil {
		if s, err := sp.dir.Selection(); err == nil {
			out = &s
		}
	}
	rc.sels[name] = out
	return out
}

func (rc *rowContext) copyOf(name string) any {
	if data, ok := rc.copies[name]; ok {
		return data
	}
	data, _ := rc.d.copyOf(name)
	rc.copies[name] = data
	return data
}

// apps lists the applications of an account and how it is included.
func (rc *rowContext) apps(ca *copyAccount) []api.UserApp {
	out := make([]api.UserApp, 0, len(ca.profiles))
	for _, name := range ca.profiles {
		a := api.UserApp{Profile: name, Via: api.ViaFilter}
		if p := rc.d.cfg.Profiles[name]; p != nil {
			a.Title = p.Title
		}
		if s := rc.selection(name); s != nil {
			a.Via, a.ViaDN = s.Via(ca.acct.DN)
		}
		out = append(out, a)
	}
	return out
}

// userFields reads [web.admin] user_fields of an account from its copies:
// each field from the first copy that keeps it.
func (rc *rowContext) userFields(ca *copyAccount) []api.UserField {
	if len(rc.fields) == 0 || ca.lost != nil {
		return nil
	}
	var out []api.UserField
	seen := map[string]bool{}
	for _, name := range ca.profiles {
		for _, a := range vdir.ReplicaUserFields(rc.copyOf(name), ca.acct.Key(), rc.fields) {
			if k := strings.ToLower(a.Name); !seen[k] {
				seen[k] = true
				out = append(out, api.UserField{Name: a.Name, Values: a.Values})
			}
		}
	}
	// In the order of user_fields.
	ordered := make([]api.UserField, 0, len(out))
	for _, f := range rc.fields {
		for _, u := range out {
			if strings.EqualFold(u.Name, f) {
				ordered = append(ordered, u)
			}
		}
	}
	return ordered
}

// fieldNames names the fields a card shows, for the privacy log.
func fieldNames(fs []api.UserField) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Name
	}
	return out
}

// AppPage implements webapi.Panel.
func (c *controller) AppPage(name string) (webapi.AppPage, error) {
	view, err := c.ProfileView(name)
	if err != nil {
		// An application of the console that does not apply has a page
		// of its own, so that it can be changed or deleted.
		for _, a := range c.daemon().unappliedApps() {
			if a.Name == name {
				return webapi.AppPage{App: a, Console: c.daemon().appConsole(name)}, nil
			}
		}
		return webapi.AppPage{}, err
	}
	var app webapi.App
	for _, a := range c.Apps() {
		if a.Name == name {
			app = a
		}
	}
	settings := view.Settings
	if p, ok := c.daemon().cfg.Profiles[name]; ok {
		// The web API drops the rows of level 3 without the permission
		// of the server.
		settings = c.daemon().consoleSettings(name, p)
	}
	return webapi.AppPage{App: app, Settings: settings, Selection: view.Selection, Fields: view.Fields, TechLogin: view.TechLogin,
		RepeatedCodes: view.RepeatedCodes, Console: c.daemon().appConsole(name)}, nil
}

// TestProfile implements webapi.Panel.
func (c *controller) TestProfile(ctx context.Context, profile string, req vdir.TestRequest) (vdir.TestResult, error) {
	return c.Test(ctx, profile, req)
}
