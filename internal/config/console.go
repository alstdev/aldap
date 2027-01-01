package config

// This file: what the console may change (SPEC §32.11) and the profiles
// of the applications created in the console, given as TOML.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"aldap/internal/secret"
)

// Values of profile.<name>.console.
const (
	ConsoleRead = "read"
	ConsoleEdit = "edit"
)

// OriginConsole is the origin of a key whose value the console set.
const OriginConsole = "console"

// Groups of settings of [web.admin] console_edit.
const (
	GroupPortal    = "portal"
	GroupPolicy    = "policy"
	GroupGenerator = "generator"
	GroupLink      = "link"
	GroupPrivacy   = "privacy"
)

// ConsoleGroups lists the groups of console_edit in the order of the
// settings page.
var ConsoleGroups = []string{GroupPortal, GroupPolicy, GroupGenerator, GroupLink, GroupPrivacy}

// ConsoleMayCreate reports whether the console may create applications;
// the applications it created apply only then.
func (c *Config) ConsoleMayCreate() bool {
	return c.Web.Admin.ConsoleApps && !c.Web.Admin.ConsoleReadOnly
}

// ConsoleMayEdit reports whether the console may change the profile
// name without a request confirmed on the server: a profile of the file
// with console = "edit", an application of the console while console_apps
// allows it. Which of its values apply is ConsoleDecides. A name that is not
// a profile of c can only be an application of the console: c is then the
// configuration of the file.
func (c *Config) ConsoleMayEdit(name string) bool {
	p := c.Profiles[name]
	switch {
	case c.Web.Admin.ConsoleReadOnly:
		return false
	case p == nil || p.FromConsole():
		return c.Web.Admin.ConsoleApps
	}
	return p.Console == ConsoleEdit
}

// ConsoleDecides reports whether a value of key set in the console applies
// (SPEC §32.11). The environment always wins. A key the file gives is
// decided by the file, unless it lets the console change it: console =
// "edit" for a key of its profile, the group in console_edit for a key of a
// group. A key nobody gave is decided by the console, but for the filter of
// a profile, which says who may sign in: that one needs the permission. An
// application of the console is decided by console_apps.
func (c *Config) ConsoleDecides(key string) bool {
	if c.Web.Admin.ConsoleReadOnly {
		return false
	}
	name, rest, inProfile := c.profileOf(key)
	if inProfile && (c.Profiles[name] == nil || c.Profiles[name].FromConsole()) {
		return c.ConsoleMayEdit(name)
	}
	allowed := inProfile && c.ConsoleMayEdit(name) || !inProfile && slices.Contains(c.Web.Admin.ConsoleEdit, GroupOf(key))
	switch c.GivenBy(key) {
	case OriginEnvironment:
		return false
	case "":
		return allowed || !inProfile || rest != "filter"
	}
	return allowed
}

// GivenBy returns who gives key a value apart from the console:
// OriginFile, OriginEnvironment or "" for nobody.
func (c *Config) GivenBy(key string) string {
	if name, rest, ok := c.profileOf(key); ok {
		if p := c.Profiles[name]; p != nil {
			return p.givenBy(rest)
		}
		return ""
	}
	key = stripIndexes(key)
	if o := c.origins[key]; o != OriginConsole {
		return o
	}
	return c.given[key]
}

// givenBy is GivenBy for a key of the profile.
func (p *Profile) givenBy(key string) string {
	key = stripIndexes(key)
	if o := p.origin[key]; o != OriginConsole {
		return o
	}
	return p.given[key]
}

// profileOf splits a key of a profile into its name and the key in it; the
// longest name of a profile of c wins, and a name that c does not have ends
// at the first dot.
func (c *Config) profileOf(key string) (name, rest string, ok bool) {
	tail, ok := strings.CutPrefix(key, "profile.")
	if !ok {
		return "", "", false
	}
	for n := range c.Profiles {
		if strings.HasPrefix(tail, n+".") && len(n) > len(name) {
			name = n
		}
	}
	if name == "" {
		name, _, _ = strings.Cut(tail, ".")
	}
	return name, strings.TrimPrefix(strings.TrimPrefix(tail, name), "."), true
}

// GroupOf is the group of console_edit of a key; "" for a key of no group.
func GroupOf(key string) string {
	if !slices.Contains(groupKeys, key) {
		return ""
	}
	for _, g := range []struct{ prefix, group string }{{"vault.policy.", GroupPolicy}, {"vault.generator.", GroupGenerator},
		{"vault.link.", GroupLink}, {"web.portal.", GroupPortal}, {"privacy.", GroupPrivacy}} {
		if strings.HasPrefix(key, g.prefix) {
			return g.group
		}
	}
	return ""
}

// GroupKeys lists the keys of the group g of console_edit.
func GroupKeys(g string) []string {
	var out []string
	for _, k := range groupKeys {
		if GroupOf(k) == g {
			out = append(out, k)
		}
	}
	return out
}

// consoleGroupModes are the modes in which a group of settings exists:
// the password page, its rules and the personal data belong to vault and
// standalone; the links of the console exist with every [store]. In proxy
// the group of personal data exists with its section (PrivacySection) and
// the group of the user page with the page (DirectoryCodes, SPEC §40.6).
var consoleGroupModes = map[string][]string{
	GroupPortal: {"vault", "standalone"}, GroupPolicy: {"vault", "standalone"}, GroupGenerator: {"vault", "standalone"},
	GroupLink: {"proxy", "vault", "standalone"}, GroupPrivacy: {"vault", "standalone"},
}

// GroupExists reports whether the group g of console_edit has settings in
// this configuration.
func (c *Config) GroupExists(g string) bool {
	return slices.Contains(consoleGroupModes[g], c.Server.Mode) || g == GroupPrivacy && c.PrivacySection() || g == GroupPortal && c.DirectoryCodes()
}

// PrivacySection reports whether the personal data section (SPEC §27)
// works: in vault and standalone always, in proxy with the 2FA of people
// in the store (SPEC §35.5).
func (c *Config) PrivacySection() bool {
	return c.Server.Mode == "vault" || c.Server.Mode == "standalone" || c.DirectoryCodes()
}

// validateConsole checks the permissions of the console (SPEC §32.11).
func validateConsole(c *Config, rep *Report) {
	a := &c.Web.Admin
	seen := map[string]bool{}
	for i, g := range a.ConsoleEdit {
		path := fmt.Sprintf("web.admin.console_edit[%d]", i)
		switch {
		case consoleGroupModes[g] == nil:
			rep.errorf(path, "%q is not a group: portal, policy, generator, link or privacy", g)
		case seen[g]:
			rep.errorf(path, "%q is listed twice", g)
		case !c.GroupExists(g):
			rep.warnf(path, "%q has no settings with server.mode = %s", g, c.Server.Mode)
		}
		seen[g] = true
	}
	if len(a.ConsoleEdit) > 0 && !c.Store.Enabled() {
		rep.errorf("web.admin.console_edit", "the values of the admin panel are kept in the store: [store] is required")
	}
	if a.ConsoleApps && !c.Store.Enabled() {
		rep.errorf("web.admin.console_apps", "the applications of the admin panel are kept in the store: [store] is required")
	}
	validateConsoleListen(c, rep)
	edit := false
	for _, name := range sortedKeys(c.Profiles) {
		p := c.Profiles[name]
		switch p.Console {
		case ConsoleRead:
		case ConsoleEdit:
			edit = true
			if !c.Store.Enabled() {
				rep.errorf("profile."+name+".console", "the values of the admin panel are kept in the store: [store] is required")
			}
		default:
			rep.errorf("profile."+name+".console", "must be read or edit")
		}
	}
	if a.ConsoleReadOnly && (a.ConsoleApps || len(a.ConsoleEdit) > 0 || edit) {
		rep.warnf("web.admin.console_read_only", "true: the admin panel only shows, whatever console_apps, console_edit and profile.<name>.console allow, and no value saved in the admin panel applies")
	}
}

// validateConsoleListen checks the addresses of the applications of the
// console: host:port, each once, none of a profile of the file.
func validateConsoleListen(c *Config, rep *Report) {
	a := &c.Web.Admin
	used := map[string]string{}
	for _, name := range sortedKeys(c.Profiles) {
		for _, addr := range c.Profiles[name].Listen {
			used[addr] = "profile." + name
		}
	}
	seen := map[string]bool{}
	for i, addr := range a.ConsoleListen {
		path := fmt.Sprintf("web.admin.console_listen[%d]", i)
		if strings.HasPrefix(addr, ListenSystemdPrefix) {
			rep.errorf(path, "%q: an application of the admin panel listens on host:port", addr)
			continue
		}
		if _, _, ok := checkListen(rep, path, addr); !ok {
			continue
		}
		switch {
		case seen[addr]:
			rep.errorf(path, "%q is listed twice", addr)
		case used[addr] != "" && !consoleOrigin(c.Profiles[strings.TrimPrefix(used[addr], "profile.")]):
			rep.errorf(path, "%q is used by %s: an address of the admin panel serves an application of the admin panel only", addr, used[addr])
		}
		seen[addr] = true
	}
	switch {
	case len(a.ConsoleListen) > 0 && !a.ConsoleApps:
		rep.warnf("web.admin.console_listen", "set without console_apps = true: no application of the admin panel uses it")
	case a.ConsoleApps && len(a.ConsoleListen) == 0:
		rep.warnf("web.admin.console_apps", "true without console_listen: the admin panel has no address for a new application")
	}
}

// consoleOrigin reports a profile the console created.
func consoleOrigin(p *Profile) bool {
	return p != nil && p.Origin("listen") == OriginConsole
}

// FromConsole reports a profile the console created (SPEC §32.11).
func (p *Profile) FromConsole() bool { return consoleOrigin(p) }

// AddConsoleProfile decodes the TOML text of one [profile.<name>] table
// made by the console and adds it to c with every key of origin console.
// The name must not be a profile of c. c is validated by the caller.
func (c *Config) AddConsoleProfile(name, text string) error {
	if _, ok := c.Profiles[name]; ok {
		return fmt.Errorf("profile.%s: %w", name, ErrDuplicateName)
	}
	var doc struct {
		Profile map[string]toml.Primitive `toml:"profile"`
	}
	md, err := toml.Decode(text, &doc)
	if err != nil {
		return fmt.Errorf("profile.%s: %w", name, sanitizeTOMLError(err))
	}
	prim, ok := doc.Profile[name]
	if !ok || len(doc.Profile) != 1 {
		return fmt.Errorf("profile.%s: the text must hold this profile only", name)
	}
	p := DefaultProfile()
	if err := md.PrimitiveDecode(prim, p); err != nil {
		return fmt.Errorf("profile.%s: %w", name, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, k.String())
		}
		return fmt.Errorf("profile.%s: %w: %s", name, ErrUnknownKey, strings.Join(keys, ", "))
	}
	for _, key := range profileExplicitKeys {
		if md.IsDefined(append([]string{"profile", name}, strings.Split(key, ".")...)...) {
			p.markSet(key)
		}
	}
	for _, k := range md.Keys() {
		if len(k) > 2 && k[0] == "profile" && k[1] == name {
			p.setOrigin(strings.Join(k[2:], "."), OriginConsole)
		}
	}
	finalizeProfile(c, p)
	profiles := make(map[string]*Profile, len(c.Profiles)+1)
	for k, v := range c.Profiles {
		profiles[k] = v
	}
	profiles[name] = p
	c.Profiles = profiles
	return nil
}

// SetConsolePasswordHash sets the hash of the technical password of an
// application of the console, kept in the store.
func (p *Profile) SetConsolePasswordHash(h string) {
	p.ClientBind.PasswordHash = secret.Inline(h)
	p.setOrigin("client_bind.password_hash", OriginConsole)
}

// ProfileEdit holds the values the console sets over a profile of the
// file; nil keeps the value of the file.
type ProfileEdit struct {
	Title             *string
	Filter            *string
	SecondFactor      *string
	Password          *string
	AppPassword       *string
	AppPasswordMaxAge *Duration
	// InactiveAfter, InactiveWarning and InactiveRestore are the keys of
	// the lock for inactivity of the application (SPEC §34.5), as the
	// file writes them.
	InactiveAfter   *string
	InactiveWarning *string
	InactiveRestore *string
	// DataLocation and TransferBasis are where the application keeps the
	// data of people (SPEC §47.5).
	DataLocation  *string
	TransferBasis *string
}

// WithConsoleEdit puts in place of the profile name a copy with the
// values of e, each of origin console. The profile of the file is not
// changed: a configuration that shares it stays as it was.
func (c *Config) WithConsoleEdit(name string, e ProfileEdit) error {
	p, ok := c.Profiles[name]
	if !ok {
		return fmt.Errorf("profile.%s: no such profile", name)
	}
	q := *p
	q.forConsole()
	if e.Title != nil {
		q.Title = *e.Title
		q.setOrigin("title", OriginConsole)
	}
	if e.Filter != nil {
		q.Filter = *e.Filter
		q.setOrigin("filter", OriginConsole)
	}
	if e.SecondFactor != nil {
		q.SecondFactor = *e.SecondFactor
		q.setOrigin("second_factor", OriginConsole)
	}
	if e.Password != nil {
		q.Password = *e.Password
		q.setOrigin("password", OriginConsole)
	}
	if e.AppPassword != nil {
		q.AppPassword = *e.AppPassword
		q.setOrigin("app_password", OriginConsole)
	}
	if e.AppPasswordMaxAge != nil {
		q.AppPasswordMaxAge = *e.AppPasswordMaxAge
		q.setOrigin("app_password_max_age", OriginConsole)
	}
	for _, k := range []struct {
		key string
		v   *string
		to  *string
	}{{"inactive_after", e.InactiveAfter, &q.InactiveAfter}, {"inactive_warning", e.InactiveWarning, &q.InactiveWarning}, {"inactive_restore", e.InactiveRestore, &q.InactiveRestore},
		{"data_location", e.DataLocation, &q.DataLocation}, {"transfer_basis", e.TransferBasis, &q.TransferBasis}} {
		if k.v != nil {
			*k.to = *k.v
			q.setOrigin(k.key, OriginConsole)
		}
	}
	profiles := make(map[string]*Profile, len(c.Profiles))
	for k, v := range c.Profiles {
		profiles[k] = v
	}
	profiles[name] = &q
	c.Profiles = profiles
	return nil
}
