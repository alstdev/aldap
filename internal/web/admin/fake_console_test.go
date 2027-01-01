package admin

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"aldap/internal/config"
	"aldap/internal/web/core"
)

// The applications of the console in the fake core (SPEC §32.11).

// testAppPassword is the technical password the fake core gives.
const testAppPassword = "Q9v2kT7mLp4xWz8RcN3bHy6sFd1qJg5eUa0r"

// fakeConsole is what the configuration file lets the console change and
// what the console keeps.
type fakeConsole struct {
	info *core.ConsoleInfo
	// listen is console_listen of the file.
	listen []string
	apps   map[string]core.ConsoleApp
	edits  map[string]core.AppValues
	// issued counts the technical passwords given.
	issued int
	// passwords holds the passwords of the file of the applications that
	// check them themselves (auth = "local").
	passwords map[string]core.AppValues
	// inactive holds the lock for inactivity of the file of the
	// applications with mode = "proxy" in vault and standalone.
	inactive map[string]core.AppValues
	// places holds the place of the data the file gives an application;
	// "own" for the others.
	places map[string]core.AppValues
}

// consoleApps lets the console create applications on two addresses.
func consoleApps(f *fakeCore) {
	f.con.info = &core.ConsoleInfo{Apps: true, Groups: []string{core.GroupPortal, core.GroupPolicy, core.GroupGenerator, core.GroupLink, core.GroupPrivacy}}
	f.con.listen = []string{":6640", ":6641"}
	f.con.apps, f.con.edits = map[string]core.ConsoleApp{}, map[string]core.AppValues{}
}

// withHelpdesk adds the application of the console of the mockups.
func withHelpdesk(f *fakeCore) {
	consoleApps(f)
	a := core.ConsoleApp{Name: "helpdesk", Title: "Help desk", Listen: ":6640", Base: "OU=Staff,DC=example,DC=org",
		Group: "CN=helpdesk-users,OU=Groups,DC=example,DC=org", Attrs: []string{"uid", "mail", "displayName"},
		BindDN: "cn=helpdesk-reader,ou=services,dc=example,dc=org", Created: testNow, CreatedBy: testUser, Changed: testNow, ChangedBy: testUser,
		DataLocation: core.PlaceOwn}
	f.con.apps[a.Name] = a
	f.apps = append(f.apps, core.App{Name: a.Name, Title: a.Title, Listen: []string{a.Listen}, Auth: "upstream", SecondFactor: "none", Cache: "none",
		People: ptr(31), Origin: core.AppFromConsole, Editable: true})
}

// freeListen lists the addresses of console_listen no other application
// of the console takes; own keeps that of the application own.
func (f *fakeCore) freeListen(own string) []string {
	var out []string
	for _, l := range f.con.listen {
		taken := false
		for name, a := range f.con.apps {
			taken = taken || (a.Listen == l && name != own)
		}
		if !taken {
			out = append(out, l)
		}
	}
	return out
}

// consoleOf is what the console may do with an application.
func (f *fakeCore) consoleOf(a core.App) core.AppConsole {
	totp := f.mode != core.ModeProxy
	if a.Origin == core.AppFromConsole {
		c := core.AppConsole{Origin: core.AppFromConsole, Editable: f.con.info != nil && f.con.info.Apps, TOTP: totp, Recipient: totp}
		if app, ok := f.con.apps[a.Name]; ok {
			c.App, c.Listen = &app, f.freeListen(a.Name)
		}
		if !c.Editable {
			c.Key = "[web.admin] console_apps = true"
		}
		return c
	}
	title, group, on := a.Title, "CN="+a.Name+"-users,OU=Groups,DC=example,DC=org", a.SecondFactor != "none"
	c := core.AppConsole{Origin: core.AppFromFile, SecondFactor: a.SecondFactor, Editable: a.Editable, TOTP: totp, SecretInFile: true,
		File: &core.AppValues{Title: &title, Group: &group, SecondFactor: &on}}
	if !c.Editable {
		c.Key = "profile." + a.Name + `.console = "edit"`
	}
	if pw, ok := f.con.passwords[a.Name]; ok {
		c.Passwords = true
		c.File.Password, c.File.AppPassword, c.File.AppPasswordMaxAgeS = pw.Password, pw.AppPassword, pw.AppPasswordMaxAgeS
	}
	if c.Recipient = totp; totp {
		place, ok := f.con.places[a.Name]
		if !ok {
			place = core.AppValues{DataLocation: ptr(core.PlaceOwn), TransferBasis: ptr("")}
		}
		c.File.DataLocation, c.File.TransferBasis = place.DataLocation, place.TransferBasis
	}
	if in, ok := f.con.inactive[a.Name]; ok {
		c.Inactivity = true
		c.File.InactiveAfter, c.File.InactiveWarning, c.File.InactiveRestore = in.InactiveAfter, in.InactiveWarning, in.InactiveRestore
	}
	if e, ok := f.con.edits[a.Name]; ok {
		c.Stored = &e
	}
	return c
}

func (f *fakeCore) AdminAppForm(_ context.Context, who core.Caller) (core.AppForm, error) {
	if err := f.read(who, "app-form"); err != nil {
		return core.AppForm{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return core.AppForm{Listen: f.freeListen(""), TOTP: f.mode != core.ModeProxy, Place: f.mode != core.ModeProxy}, nil
}

// fieldError is a refusal of the core that names the field.
func appFieldRefusal(field string) error {
	return &core.Error{Status: http.StatusBadRequest, Code: "bad_request", Field: field, Message: "text of the core, never shown"}
}

// checkConsoleApp refuses what the core refuses: an unbalanced filter
// and an address outside the free ones.
func (f *fakeCore) checkConsoleApp(req core.AppRequest, own string) error {
	switch {
	case strings.Count(req.Filter, "(") != strings.Count(req.Filter, ")"):
		return appFieldRefusal("filter")
	case !slices.Contains(f.freeListen(own), req.Listen):
		return appFieldRefusal("listen")
	case strings.HasPrefix(req.Base, "OU=Clash"):
		return appFieldRefusal("config")
	case strings.HasPrefix(req.Base, "OU=NoCodes"):
		return appFieldRefusal("second_factor")
	}
	if f.mode == core.ModeProxy {
		return nil
	}
	return refusedPlace(req.DataLocation, req.TransferBasis)
}

// refusedPlace refuses a place the core does not save.
func refusedPlace(location, basis string) error {
	switch config.PlaceProblem(location, basis) {
	case "":
		return nil
	case config.PlaceNoBasis:
		return appFieldRefusal("transfer_basis")
	}
	return appFieldRefusal("data_location")
}

func (f *fakeCore) AdminAppCreate(_ context.Context, who core.Caller, req core.AppRequest) (core.AppPassword, error) {
	if err := f.act(who, "app-create "+req.Name, core.RoleAdmin, true); err != nil {
		return core.AppPassword{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.con.info == nil || !f.con.info.Apps {
		return core.AppPassword{}, coreError(http.StatusForbidden, "not_allowed")
	}
	if slices.ContainsFunc(f.apps, func(a core.App) bool { return a.Name == req.Name }) {
		return core.AppPassword{}, coreError(http.StatusConflict, "exists")
	}
	if err := f.checkConsoleApp(req, ""); err != nil {
		return core.AppPassword{}, err
	}
	f.con.apps[req.Name] = core.ConsoleApp{Name: req.Name, Title: req.Title, Listen: req.Listen, Base: req.Base, Group: req.Group,
		Filter: req.Filter, Attrs: req.Attrs, SecondFactor: req.SecondFactor, BindDN: req.BindDN, Created: testNow, CreatedBy: testUser,
		DataLocation: req.DataLocation, TransferBasis: req.TransferBasis}
	f.apps = append(f.apps, core.App{Name: req.Name, Title: req.Title, Listen: []string{req.Listen}, Auth: "upstream", SecondFactor: "none",
		Cache: "none", Origin: core.AppFromConsole, Editable: true})
	f.con.issued++
	return core.AppPassword{Name: req.Name, BindDN: req.BindDN, Password: testAppPassword}, nil
}

func (f *fakeCore) AdminAppUpdate(_ context.Context, who core.Caller, name string, req core.AppRequest) (core.App, error) {
	if err := f.act(who, "app-update "+name, core.RoleAdmin, true); err != nil {
		return core.App{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	old, ok := f.con.apps[name]
	if !ok {
		return core.App{}, coreError(http.StatusNotFound, "not_found")
	}
	if err := f.checkConsoleApp(req, name); err != nil {
		return core.App{}, err
	}
	old.Title, old.Listen, old.Base, old.Group, old.Filter, old.Attrs, old.SecondFactor, old.BindDN =
		req.Title, req.Listen, req.Base, req.Group, req.Filter, req.Attrs, req.SecondFactor, req.BindDN
	old.DataLocation, old.TransferBasis = req.DataLocation, req.TransferBasis
	f.con.apps[name] = old
	for i := range f.apps {
		if f.apps[i].Name == name {
			f.apps[i].Title, f.apps[i].Listen = req.Title, []string{req.Listen}
			return f.apps[i], nil
		}
	}
	return core.App{}, nil
}

func (f *fakeCore) AdminAppEdit(_ context.Context, who core.Caller, name string, req core.AppValues) (core.App, error) {
	if err := f.act(who, "app-edit "+name, core.RoleAdmin, true); err != nil {
		return core.App{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.apps, func(a core.App) bool { return a.Name == name })
	if i < 0 {
		return core.App{}, coreError(http.StatusNotFound, "not_found")
	}
	if !f.apps[i].Editable || f.apps[i].Origin != core.AppFromFile {
		return core.App{}, coreError(http.StatusForbidden, "not_allowed")
	}
	if req.Group != nil && strings.HasPrefix(*req.Group, "CN=bad") {
		return core.App{}, appFieldRefusal("group")
	}
	file := f.consoleOf(f.apps[i]).File
	var kept core.AppValues
	if req.Title != nil && *req.Title != *file.Title {
		kept.Title = req.Title
	}
	if req.Group != nil && *req.Group != *file.Group {
		kept.Group = req.Group
	}
	if req.SecondFactor != nil && *req.SecondFactor != *file.SecondFactor {
		kept.SecondFactor = req.SecondFactor
	}
	if req.DataLocation != nil && *req.DataLocation != *file.DataLocation {
		kept.DataLocation = req.DataLocation
	}
	if req.TransferBasis != nil && *req.TransferBasis != *file.TransferBasis {
		kept.TransferBasis = req.TransferBasis
	}
	if file.DataLocation != nil {
		if err := refusedPlace(strOr(req.DataLocation), strOr(req.TransferBasis)); err != nil {
			return core.App{}, err
		}
	}
	if req.Password != nil || req.AppPassword != nil || req.AppPasswordMaxAgeS != nil {
		if file.Password == nil {
			return core.App{}, appFieldRefusal("password")
		}
		if req.Password != nil && *req.Password != *file.Password {
			kept.Password = req.Password
		}
		if req.AppPassword != nil && *req.AppPassword != *file.AppPassword {
			kept.AppPassword = req.AppPassword
		}
		if req.AppPasswordMaxAgeS != nil && *req.AppPasswordMaxAgeS != *file.AppPasswordMaxAgeS {
			kept.AppPasswordMaxAgeS = req.AppPasswordMaxAgeS
		}
	}
	if req.InactiveAfter != nil || req.InactiveWarning != nil || req.InactiveRestore != nil {
		if file.InactiveRestore == nil {
			return core.App{}, appFieldRefusal("inactive_after")
		}
		for _, k := range []struct{ req, file, kept **string }{
			{&req.InactiveAfter, &file.InactiveAfter, &kept.InactiveAfter},
			{&req.InactiveWarning, &file.InactiveWarning, &kept.InactiveWarning},
			{&req.InactiveRestore, &file.InactiveRestore, &kept.InactiveRestore},
		} {
			if *k.req != nil && **k.req != strOr(*k.file) {
				*k.kept = *k.req
			}
		}
	}
	if kept == (core.AppValues{}) {
		delete(f.con.edits, name)
	} else {
		f.con.edits[name] = kept
	}
	return f.apps[i], nil
}

func (f *fakeCore) AdminAppDelete(_ context.Context, who core.Caller, name string) error {
	if err := f.act(who, "app-delete "+name, core.RoleAdmin, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.con.apps[name]; !ok {
		return coreError(http.StatusNotFound, "not_found")
	}
	delete(f.con.apps, name)
	f.apps = slices.DeleteFunc(f.apps, func(a core.App) bool { return a.Name == name })
	return nil
}

func (f *fakeCore) AdminAppPassword(_ context.Context, who core.Caller, name string) (core.AppPassword, error) {
	if err := f.act(who, "app-password "+name, core.RoleAdmin, true); err != nil {
		return core.AppPassword{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.con.apps[name]
	if !ok {
		// The password of an application of the file is not reissued.
		return core.AppPassword{}, coreError(http.StatusBadRequest, "bad_request")
	}
	f.con.issued++
	return core.AppPassword{Name: name, BindDN: a.BindDN, Password: testAppPassword}, nil
}

func (f *fakeCore) AdminAppExport(_ context.Context, who core.Caller, name string) (core.AppExport, error) {
	if err := f.read(who, "app-export "+name); err != nil {
		return core.AppExport{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.con.apps[name]
	if !ok {
		return core.AppExport{}, coreError(http.StatusNotFound, "not_found")
	}
	return core.AppExport{Name: name, TOML: "[profile." + name + "]\ntitle = \"" + a.Title + "\"\n"}, nil
}

func (f *fakeCore) AdminNoticeClose(_ context.Context, who core.Caller, fingerprint string) error {
	return f.noticeAction(who, "notice-close ", fingerprint)
}

func (f *fakeCore) AdminNoticeReset(_ context.Context, who core.Caller, fingerprint string) error {
	return f.noticeAction(who, "notice-reset ", fingerprint)
}

func (f *fakeCore) noticeAction(who core.Caller, name, fingerprint string) error {
	if err := f.act(who, name+fingerprint, core.RoleAdmin, false); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.con.info == nil || f.con.info.Notice == nil || f.con.info.Notice.Fingerprint != fingerprint {
		return coreError(http.StatusBadRequest, "bad_request")
	}
	f.con.info.Notice = nil
	return nil
}
