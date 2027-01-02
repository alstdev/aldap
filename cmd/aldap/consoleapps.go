package main

// This file: the applications of the console and the values the console
// sets over applications of the file (SPEC §32.11). They are kept in the
// store; every build of a daemon puts the ones the configuration file
// allows on top of the file, and the merged configuration passes the
// checks of aldap check or the file applies alone.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/appstore"
	"aldap/internal/cfgstore"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// consoleState is what the values of the console did at the build of a
// daemon.
type consoleState struct {
	// file is the configuration of the file; the daemon serves it with
	// the values of the console that apply.
	file *config.Config
	// invalid is why no value of the console applies: together with the
	// file they fail the checks.
	invalid string
	// left are the values left out alone, each group with its reason; the
	// others apply.
	left []leftOut
	// waits: the store was locked, and the console holds values the file
	// lets apply. None applies until the store opens, which invalid says.
	// waitsAPI: one of them may be of a key of the API read at the start.
	waits, waitsAPI bool
}

// leftOut is a group of values of the console that does not apply while
// the others do.
type leftOut struct {
	// kind is the kind of webapi.Unapplied the console shows.
	kind string
	// keys reports a key of the group.
	keys func(key string) bool
	why  string
}

// isLeft reports a key of one of the groups.
func isLeft(left []leftOut, key string) bool {
	return slices.ContainsFunc(left, func(l leftOut) bool { return l.keys(key) })
}

// applies reports whether a value of the console that the file allows
// applies.
func (c *consoleState) applies(key string) bool { return c.invalid == "" && !isLeft(c.left, key) }

// reasons are the reasons of the values that do not apply.
func (c *consoleState) reasons() []string {
	if c.invalid != "" {
		return []string{c.invalid}
	}
	out := make([]string, 0, len(c.left))
	for _, l := range c.left {
		out = append(out, l.why)
	}
	return out
}

// keyReadOnly is the setting that forbids every change in the console.
const keyReadOnly = "[web.admin] console_read_only = true"

// keyConsoleApps is the setting that allows the applications of the
// console.
const keyConsoleApps = "[web.admin] console_apps = true"

// placeholderHash stands for the hash of a technical password not made
// yet while a change is checked; it is never kept.
const placeholderHash = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// consoleSet is the values of the console a merge uses.
type consoleSet struct {
	apps  []appstore.App
	edits map[string]appstore.Edit
	// hash returns the hash of the technical password of an application.
	hash func(name string) (string, error)
}

// consoleValues reads the applications of the console and its changes of
// applications; ok is false without a store and when it keeps none.
func consoleValues(v *vaultState) (set consoleSet, ok bool, err error) {
	if v == nil || v.apps == nil {
		return consoleSet{}, false, nil
	}
	if set.apps, err = v.apps.Apps(); err != nil {
		return consoleSet{}, false, err
	}
	if set.edits, err = v.apps.Edits(); err != nil {
		return consoleSet{}, false, err
	}
	set.hash = func(name string) (string, error) {
		h, _, err := v.apps.PasswordHash(name)
		return h, err
	}
	return set, len(set.apps)+len(set.edits) > 0, nil
}

// applyConsole returns file with the values of the console that apply,
// or file alone and the reason when the merged configuration fails the
// checks. The values of level 3 go on the file first (SPEC §33.6), the
// applications and the values of §32.11 on top.
//
// The values of the groups of left stay out. While the store is locked no
// value can be read (heldBack).
func applyConsole(file *config.Config, v *vaultState, secrets secret.Resolver, log *slog.Logger, left []leftOut) (cfg *config.Config, st consoleState) {
	if v != nil && v.Locked() {
		return heldBack(file, v, log)
	}
	st.file, st.left = file, left
	values, err := levelValues(file, v, log, left)
	if err != nil {
		log.Error("the values of the admin panel cannot be read: the configuration file applies alone", "err", err)
		st.invalid = "the values of the admin panel cannot be read from the store"
		return file, st
	}
	set, ok, err := consoleValues(v)
	if err != nil {
		log.Error("the values of the admin panel cannot be read: the configuration file applies alone", "err", err)
		st.invalid = "the values of the admin panel cannot be read from the store"
		return file, st
	}
	for name, e := range set.edits {
		set.edits[name] = editOnly(name, e, func(key string) bool { return !isLeft(left, key) })
	}
	if !ok && len(values) == 0 {
		return file, st
	}
	merged, err := file.WithConsoleValues(values)
	if err == nil && ok {
		merged, err = mergeConsole(merged, set)
	}
	if err == nil {
		err = checkMerged(merged, secrets)
	}
	if err != nil && merged != nil && refusesPlain(merged) && slices.ContainsFunc(slices.Collect(maps.Keys(values)), isPlainKey) {
		// A sink or a channel of an older version without the permission of
		// SPEC §42.9 leaves out these values alone, not the others with them.
		log.Error("the values of the admin panel for the sinks of events and the notification channels are left out: a connection to another host is not encrypted", "err", err)
		return applyConsole(file, v, secrets, log, append(slices.Clone(left), leftOut{kind: webapi.UnappliedPlaintext, keys: isPlainKey, why: err.Error()}))
	}
	if err != nil {
		log.Error("the values of the admin panel do not apply: together with the configuration file they fail the checks", "err", err)
		st.invalid = err.Error()
		return file, st
	}
	return merged, st
}

// heldBack is applyConsole while the store is locked. The names of what the
// console holds are readable, its values are not: the file applies without
// them, but the API gives nobody more than the console may have left (SPEC
// §33.6). With a value for its tokens no token of the file opens it; the
// same holds for a value of a key read at the start, for which startConsole
// keeps the API off the network.
func heldBack(file *config.Config, v *vaultState, log *slog.Logger) (cfg *config.Config, st consoleState) {
	st.file = file
	keys, apps, err := heldNames(file, v)
	switch {
	case err != nil:
		log.Error("the names of the values of the admin panel cannot be read", "err", err)
		st.invalid = "the store is locked, and the names of the values of the admin panel cannot be read"
		st.waitsAPI = true
	case len(keys)+len(apps) == 0:
		return file, st
	default:
		st.invalid = "the store is locked: until it opens, the configuration file applies without the values the admin panel holds for " + shortList(slices.Concat(keys, apps))
		st.waitsAPI = slices.ContainsFunc(keys, apiStartKey)
	}
	st.waits = true
	if !st.waitsAPI && !slices.Contains(keys, keyTokens) {
		return file, st
	}
	st.invalid += "; the API accepts no token over the network until then"
	closed := *file
	closed.API.Tokens = nil
	return &closed, st
}

// keyTokens is the key of the tokens of the API.
const keyTokens = "api.token"

// maxShown bounds the names one message lists.
const maxShown = 20

// shortList joins the first names and counts the others.
func shortList(names []string) string {
	if len(names) <= maxShown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:maxShown], ", "), len(names)-maxShown)
}

// heldNames names what the console holds in a locked store and the file
// lets apply: the keys of the configuration, and the applications of the
// console or changed there.
func heldNames(file *config.Config, v *vaultState) (keys, apps []string, err error) {
	if v.cfgs != nil && !file.Web.Admin.ConsoleReadOnly {
		records, err := v.st.Keys(store.BucketConsoleConfig)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range records {
			key, ok := cfgstore.ValueKey(r)
			if !ok {
				continue
			}
			if _, err := file.ConsoleKey(key); err == nil {
				keys = append(keys, key)
			}
		}
	}
	if v.apps != nil {
		records, err := v.st.Keys(store.BucketConsoleApps)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range records {
			name, edit, ok := appstore.AppName(r)
			if !ok || edit && (file.Profiles[name] == nil || file.Web.Admin.ConsoleReadOnly) || !edit && !file.ConsoleMayCreate() {
				continue
			}
			if name = "profile." + name; !slices.Contains(apps, name) {
				apps = append(apps, name)
			}
		}
	}
	return keys, apps, nil
}

// levelValues reads the values of the console of level 3 that the file
// lets apply: none with console_read_only, none of a key the file no
// longer lets the console set and none of the groups of left; such a value
// is kept, not removed.
func levelValues(file *config.Config, v *vaultState, log *slog.Logger, left []leftOut) (map[string]string, error) {
	if v == nil || v.cfgs == nil || file.Web.Admin.ConsoleReadOnly {
		return nil, nil
	}
	stored, err := v.cfgs.Values()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(stored))
	for key, val := range stored {
		if _, err := file.ConsoleKey(key); err != nil {
			log.Warn("a value of the admin panel does not apply", "key", key, "err", err)
			continue
		}
		if !isLeft(left, key) {
			out[key] = val.Value
		}
	}
	return out, nil
}

// under is what the applications of the console and its changes of
// applications go on, as applyConsole does it: the file with the values of
// level 3 that apply. A change of them is checked on it, so what the console
// or aldapctl set counts like the file, the place of a recipient too
// (SPEC §47.5).
func (d *daemon) under() (*config.Config, error) {
	values, err := levelValues(d.fileConfig(), d.state.vault, slog.New(slog.DiscardHandler), d.console.left)
	if err != nil {
		return nil, fmt.Errorf("%w: the values of the admin panel cannot be read: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	cfg, err := d.fileConfig().WithConsoleValues(values)
	if err != nil {
		return nil, withFile(err)
	}
	return cfg, nil
}

// checkMerged runs the checks of aldap check on a merged configuration.
func checkMerged(cfg *config.Config, secrets secret.Resolver) error {
	rep := config.Validator{StrictFiles: true, Secrets: secrets}.Validate(cfg)
	if !rep.OK() {
		return errors.New(strings.TrimSpace(rep.Error()))
	}
	return nil
}

// mergeConsole puts the values of set that the file allows on top of a
// copy of file; file itself is not changed.
func mergeConsole(file *config.Config, set consoleSet) (*config.Config, error) {
	m := *file
	changed := false
	for _, name := range sortedKeys(set.edits) {
		p := file.Profiles[name]
		if p == nil || p.FromConsole() {
			continue
		}
		e := editOnly(name, set.edits[name], file.ConsoleDecides)
		if e.Empty() {
			continue
		}
		pe, err := profileEdit(p, e)
		if err != nil {
			return nil, fmt.Errorf("profile.%s: %w", name, err)
		}
		if err := m.WithConsoleEdit(name, pe); err != nil {
			return nil, err
		}
		changed = true
	}
	if file.ConsoleMayCreate() && len(set.apps) > 0 {
		env, err := appEnv(file)
		if err != nil {
			return nil, err
		}
		for _, a := range set.apps {
			if appUnapplied(file, a) != "" {
				continue
			}
			text, err := appstore.Table(a, env)
			if err != nil {
				return nil, fmt.Errorf("profile.%s: %w", a.Name, err)
			}
			if err := m.AddConsoleProfile(a.Name, text); err != nil {
				return nil, err
			}
			h, err := set.hash(a.Name)
			if err != nil {
				return nil, fmt.Errorf("profile.%s: the technical password: %w", a.Name, err)
			}
			m.Profiles[a.Name].SetConsolePasswordHash(h)
			changed = true
		}
	}
	if !changed {
		return file, nil
	}
	return &m, nil
}

// editField is a value of appstore.Edit with the key of the profile it
// sets: Group is the group of filter.
type editField struct {
	key string
	// text is the value as JSON text; "" when it is not set.
	text string
	drop func(e *appstore.Edit)
}

// editFields lists the values the console may set over an application of
// the file, in the order of the page.
// The group is the filter it makes of the one of p, the profile; without p
// its name alone.
func editFields(name string, e appstore.Edit, p *config.Profile) []editField {
	text := func(v any) string {
		if reflect.ValueOf(v).IsNil() {
			return ""
		}
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(b)
	}
	filter := text(e.Group)
	if e.Group != nil && p != nil {
		if f, err := appstore.WithGroup(p.Filter, *e.Group); err == nil {
			filter = text(&f)
		}
	}
	maxAge := ""
	if e.AppPasswordMaxAgeS != nil {
		maxAge = durationText(time.Duration(*e.AppPasswordMaxAgeS) * time.Second)
	}
	out := []editField{
		{"title", text(e.Title), func(e *appstore.Edit) { e.Title = nil }},
		{"filter", filter, func(e *appstore.Edit) { e.Group = nil }},
		{"second_factor", text(e.SecondFactor), func(e *appstore.Edit) { e.SecondFactor = nil }},
		{"password", text(e.Password), func(e *appstore.Edit) { e.Password = nil }},
		{"app_password", text(e.AppPassword), func(e *appstore.Edit) { e.AppPassword = nil }},
		{"app_password_max_age", maxAge, func(e *appstore.Edit) { e.AppPasswordMaxAgeS = nil }},
		{"inactive_after", text(e.InactiveAfter), func(e *appstore.Edit) { e.InactiveAfter = nil }},
		{"inactive_warning", text(e.InactiveWarning), func(e *appstore.Edit) { e.InactiveWarning = nil }},
		{"inactive_restore", text(e.InactiveRestore), func(e *appstore.Edit) { e.InactiveRestore = nil }},
		{"data_location", text(e.DataLocation), func(e *appstore.Edit) { e.DataLocation = nil }},
		{"transfer_basis", text(e.TransferBasis), func(e *appstore.Edit) { e.TransferBasis = nil }},
	}
	for i := range out {
		out[i].key = "profile." + name + "." + out[i].key
	}
	return out
}

// editOnly returns e, the values over the application name, with those
// whose key applies names.
func editOnly(name string, e appstore.Edit, applies func(key string) bool) appstore.Edit {
	for _, f := range editFields(name, e, nil) {
		if !applies(f.key) {
			f.drop(&e)
		}
	}
	return e
}

// profileEdit turns the values the console set over a profile of the
// file into the values of the profile.
func profileEdit(p *config.Profile, e appstore.Edit) (config.ProfileEdit, error) {
	pe := config.ProfileEdit{Title: e.Title}
	if e.Group != nil {
		f, err := appstore.WithGroup(p.Filter, *e.Group)
		if err != nil {
			return pe, err
		}
		pe.Filter = &f
	}
	// The console switches the second factor on and off; what an
	// application asks for is set in the file and stays.
	if e.SecondFactor != nil && *e.SecondFactor != p.AsksSecondFactor() {
		sf := config.SecondFactorNone
		if *e.SecondFactor {
			sf = config.SecondFactorTOTP
		}
		pe.SecondFactor = &sf
	}
	pe.Password, pe.AppPassword = e.Password, e.AppPassword
	if e.AppPasswordMaxAgeS != nil {
		d := config.Duration(time.Duration(*e.AppPasswordMaxAgeS) * time.Second)
		pe.AppPasswordMaxAge = &d
	}
	pe.InactiveAfter, pe.InactiveWarning, pe.InactiveRestore = e.InactiveAfter, e.InactiveWarning, e.InactiveRestore
	pe.DataLocation, pe.TransferBasis = e.DataLocation, e.TransferBasis
	return pe, nil
}

// appUnapplied returns the kind of webapi.Unapplied that keeps an
// application of the console from applying with the file, "" when it
// applies.
func appUnapplied(file *config.Config, a appstore.App) string {
	switch {
	case !file.ConsoleMayCreate():
		return webapi.UnappliedApp
	case file.Profiles[a.Name] != nil && !file.Profiles[a.Name].FromConsole():
		return webapi.UnappliedAppName
	case !slices.Contains(file.Web.Admin.ConsoleListen, a.Listen):
		return webapi.UnappliedAppListen
	}
	return ""
}

// appEnv describes the directory the applications of the console read.
func appEnv(cfg *config.Config) (appstore.Env, error) {
	env := appstore.Env{Mode: cfg.Server.Mode}
	if env.Mode == "standalone" {
		env.PersonFilter = config.DefaultOwnFilter
		return env, nil
	}
	name := cfg.Web.Admin.UpstreamName(cfg)
	u := cfg.Upstreams[name]
	if u == nil {
		return env, errors.New("the applications of the admin panel need [web.admin] upstream: the configuration has several upstreams")
	}
	env.Upstream, env.Kind = name, u.Kind
	if u.Kind == "ad" {
		env.PersonFilter = config.DefaultADFilter
	}
	return env, nil
}

// fileConfig is the configuration of the file of the running daemon.
func (d *daemon) fileConfig() *config.Config {
	if d.console.file != nil {
		return d.console.file
	}
	return d.cfg
}

// permKey is the setting that lets a stored value apply; with
// console_read_only, the setting to remove.
func permKey(file *config.Config, key string) (string, bool) {
	if file.Web.Admin.ConsoleReadOnly {
		return keyReadOnly, true
	}
	return key, false
}

// Console implements webapi.Panel.
func (c *controller) Console() webapi.ConsoleInfo {
	d := c.daemon()
	file := d.fileConfig()
	out := webapi.ConsoleInfo{Apps: file.ConsoleMayCreate(), Groups: editableGroups(file), ReadOnly: file.Web.Admin.ConsoleReadOnly}
	items, err := c.unapplied(d)
	if err != nil {
		d.log.Warn("the values of the admin panel that do not apply cannot be listed", "err", err)
		return out
	}
	if len(items) == 0 {
		return out
	}
	fp := fingerprint(items)
	if closed, err := d.state.vault.apps.NoticeClosed(); err == nil && closed == fp {
		return out
	}
	out.Notice = &webapi.ConsoleNotice{Items: items, Fingerprint: fp}
	return out
}

// fingerprint names a set of values that do not apply.
func fingerprint(items []webapi.Unapplied) string {
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// unapplied lists the values kept in the store that do not apply.
func (c *controller) unapplied(d *daemon) ([]webapi.Unapplied, error) {
	v := d.state.vault
	if d.console.waits {
		return []webapi.Unapplied{{Kind: webapi.UnappliedLocked, Detail: d.console.invalid}}, nil
	}
	if v == nil || v.Locked() {
		return nil, nil
	}
	stored, err := v.readStored()
	if err != nil {
		return nil, err
	}
	edits, err := v.apps.Edits()
	if err != nil {
		return nil, err
	}
	out, err := v.unappliedGroups(d.cfg, stored)
	if err != nil {
		return nil, err
	}
	out = append(out, unappliedTwice(d.cfg, stored, edits)...)
	unknown, err := v.unappliedUnknown(d.fileConfig())
	if err != nil {
		return nil, err
	}
	out = append(out, unknown...)
	apps, err := v.apps.Apps()
	if err != nil {
		return nil, err
	}
	ends, err := v.unappliedTransitions(d, apps)
	if err != nil {
		return nil, err
	}
	out = append(append(append(out, ends...), unappliedEdits(d.cfg, edits)...), unappliedApps(d.fileConfig(), apps)...)
	if d.console.invalid != "" {
		return append(out, webapi.Unapplied{Kind: webapi.UnappliedInvalid, Detail: d.console.invalid}), nil
	}
	for _, l := range d.console.left {
		out = append(out, webapi.Unapplied{Kind: l.kind, Detail: l.why})
	}
	return out, nil
}

// unappliedGroups lists the groups of settings with values kept in the
// store while console_read_only keeps every one from applying.
func (v *vaultState) unappliedGroups(cfg *config.Config, stored storedSettings) ([]webapi.Unapplied, error) {
	if !cfg.Web.Admin.ConsoleReadOnly {
		return nil, nil
	}
	var out []webapi.Unapplied
	for _, g := range config.ConsoleGroups {
		if !cfg.GroupExists(g) {
			continue
		}
		kept := slices.ContainsFunc(config.GroupKeys(g), func(k string) bool { _, ok := stored[k]; return ok })
		if p := v.section(); !kept && g == config.GroupPrivacy && p != nil {
			var err error
			if kept, err = p.DraftSaved(); err != nil { // the texts of the notice
				return nil, err
			}
		}
		if kept {
			out = append(out, webapi.Unapplied{Kind: webapi.UnappliedGroup, Group: g, Key: keyReadOnly, ReadOnly: true})
		}
	}
	return out, nil
}

// unappliedTwice lists the keys of the groups and of the applications of
// the file with another value in the store than the one of the file, or of
// the environment, which decides: they are set in two places. The end of a
// transition period has an item of its own.
func unappliedTwice(cfg *config.Config, stored storedSettings, edits map[string]appstore.Edit) []webapi.Unapplied {
	if cfg.Web.Admin.ConsoleReadOnly {
		return nil
	}
	by := map[string][]string{}
	add := func(key, text string) {
		if inForce, err := cfg.KeyValue(key); cfg.ConsoleDecides(key) || cfg.GivenBy(key) == "" || err == nil && inForce == text {
			return // it applies, or both places say the same
		}
		by[cfg.GivenBy(key)] = append(by[cfg.GivenBy(key)], key)
	}
	for _, g := range config.ConsoleGroups {
		if !cfg.GroupExists(g) {
			continue
		}
		for _, k := range config.GroupKeys(g) {
			if text, ok := stored[k]; ok {
				add(k, text)
			}
		}
	}
	for _, name := range sortedKeys(edits) {
		if cfg.Profiles[name] == nil {
			continue
		}
		for _, f := range editFields(name, edits[name], cfg.Profiles[name]) {
			if f.text != "" {
				add(f.key, f.text)
			}
		}
	}
	var out []webapi.Unapplied
	for _, origin := range sortedKeys(by) {
		out = append(out, webapi.Unapplied{Kind: webapi.UnappliedTwice, Origin: origin, Keys: by[origin]})
	}
	return out
}

// unappliedUnknown lists the values of level 3 of keys there are no more, or
// that only the file sets: no permission lets them apply.
func (v *vaultState) unappliedUnknown(file *config.Config) ([]webapi.Unapplied, error) {
	if v.cfgs == nil || file.Web.Admin.ConsoleReadOnly {
		return nil, nil
	}
	stored, err := v.cfgs.Values()
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, key := range sortedKeys(stored) {
		if _, err := file.ConsoleKey(key); err != nil {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	return []webapi.Unapplied{{Kind: webapi.UnappliedUnknown, Keys: keys, Value: "aldapctl console reset " + strings.Join(keys, " ")}}, nil
}

// unappliedTransitions lists the ends of transition periods kept in the
// store that do not apply, each with the end that does.
func (v *vaultState) unappliedTransitions(d *daemon, apps []appstore.App) ([]webapi.Unapplied, error) {
	if v.twofa == nil {
		return nil, nil
	}
	ends, err := v.twofa.TransitionOverrides()
	if err != nil {
		return nil, err
	}
	var out []webapi.Unapplied
	for _, name := range sortedKeys(ends) {
		key, p := vault.TransitionKey(name), d.cfg.Profiles[name]
		if p == nil && !slices.ContainsFunc(apps, func(a appstore.App) bool { return a.Name == name }) || d.cfg.ConsoleDecides(key) {
			continue
		}
		item := webapi.Unapplied{Kind: webapi.UnappliedTransition, Profile: name}
		switch given := d.cfg.GivenBy(key); {
		case d.cfg.Web.Admin.ConsoleReadOnly || given == "":
			item.Key, item.ReadOnly = permKey(d.cfg, appEditKey(d.cfg, name))
		default:
			file, stored := p.Transition().UTC(), ends[name].UTC()
			if item.Origin = given; file.Equal(stored) {
				continue // the same end in both places
			}
			item.File, item.Stored = &file, &stored
		}
		out = append(out, item)
	}
	return out, nil
}

// unappliedEdits lists the applications of the file with values in the
// store that the permissions of the file keep from applying: all of them
// with console_read_only, and who may sign in without console = "edit".
func unappliedEdits(cfg *config.Config, edits map[string]appstore.Edit) []webapi.Unapplied {
	var out []webapi.Unapplied
	for _, name := range sortedKeys(edits) {
		p := cfg.Profiles[name]
		if p == nil {
			continue
		}
		key := "profile." + name + ".filter"
		if cfg.Web.Admin.ConsoleReadOnly || edits[name].Group != nil && cfg.GivenBy(key) == "" && !cfg.ConsoleDecides(key) {
			item := webapi.Unapplied{Kind: webapi.UnappliedEdit, Profile: name}
			item.Key, item.ReadOnly = permKey(cfg, editKey(name, p))
			out = append(out, item)
		}
	}
	return out
}

// unappliedApps lists the applications of the console that do not apply.
func unappliedApps(file *config.Config, apps []appstore.App) []webapi.Unapplied {
	out := make([]webapi.Unapplied, 0, len(apps))
	for _, a := range apps {
		item := webapi.Unapplied{Kind: appUnapplied(file, a), Profile: a.Name}
		switch item.Kind {
		case "":
			continue
		case webapi.UnappliedApp:
			item.Key, item.ReadOnly = permKey(file, keyConsoleApps)
		case webapi.UnappliedAppListen:
			item.Key, item.Value = "[web.admin] console_listen", strconv.Quote(a.Listen)
		}
		out = append(out, item)
	}
	return out
}

// appEditKey names the setting that lets the console change the
// application name: of the file or of the console.
func appEditKey(file *config.Config, name string) string {
	if p := file.Profiles[name]; p != nil {
		return editKey(name, p)
	}
	return keyConsoleApps
}

// CloseNotice implements webapi.Panel.
func (c *controller) CloseNotice(fp, by string) error {
	d := c.daemon()
	v, err := c.consoleVault(d)
	if err != nil {
		return err
	}
	items, err := c.unapplied(d)
	if err != nil {
		return err
	}
	if len(items) == 0 || fingerprint(items) != fp {
		return fmt.Errorf("%w: the notice changed; open the page again", api.ErrBadRequest)
	}
	return v.apps.CloseNotice(fp, by)
}

// ResetNotice implements webapi.Panel: the values set in two places leave
// the store. None of them applies, so nothing in force changes; the log of
// values keeps what each was.
func (c *controller) ResetNotice(fp, by, ip string) error {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	d := c.daemon()
	v, err := c.consoleVault(d)
	if err != nil {
		return err
	}
	items, err := c.unapplied(d)
	if err != nil {
		return err
	}
	if len(items) == 0 || fingerprint(items) != fp {
		return fmt.Errorf("%w: the notice changed; open the page again", api.ErrBadRequest)
	}
	var keys []string
	for _, it := range items {
		switch {
		case it.Origin == "":
		case it.Kind == webapi.UnappliedTransition:
			keys = append(keys, vault.TransitionKey(it.Profile))
		default:
			keys = append(keys, it.Keys...)
		}
	}
	if len(keys) == 0 {
		return fmt.Errorf("%w: no value of the notice is set in two places", api.ErrBadRequest)
	}
	other, err := v.otherValues(d.cfg)
	if err != nil {
		return err
	}
	if err := v.dropOthers(keys, by); err != nil {
		return err
	}
	list := make([]changes.Change, 0, len(keys))
	for _, k := range keys {
		to, err := d.cfg.KeyValue(k)
		if err != nil {
			to = ""
		}
		list = append(list, valueChange(k, other[k].text, to, changes.OriginFile))
	}
	v.logValues(by, ip, list)
	return nil
}

// consoleVault returns the store of the values of the console, unlocked.
func (c *controller) consoleVault(d *daemon) (*vaultState, error) {
	v := d.state.vault
	switch {
	case v == nil || v.apps == nil:
		return nil, api.ErrNoStore
	case v.Locked():
		return nil, api.ErrStoreLocked
	}
	return v, nil
}

// AppForm implements webapi.Panel.
func (c *controller) AppForm() (webapi.AppForm, error) {
	d := c.daemon()
	v, err := c.consoleVault(d)
	if err != nil {
		return webapi.AppForm{}, err
	}
	file := d.fileConfig()
	if !file.ConsoleMayCreate() {
		return webapi.AppForm{}, notAllowed(file, keyConsoleApps)
	}
	apps, err := v.apps.Apps()
	if err != nil {
		return webapi.AppForm{}, err
	}
	return webapi.AppForm{Listen: freeListen(file, apps, ""), TOTP: mayAskCode(file, nil), Place: d.cfg.ClosesRecipients()}, nil
}

// freeListen lists the addresses of console_listen no application of
// the console takes, with the one of the application own.
func freeListen(file *config.Config, apps []appstore.App, own string) []string {
	out := []string{}
	for _, addr := range file.Web.Admin.ConsoleListen {
		taken := slices.ContainsFunc(apps, func(a appstore.App) bool { return a.Listen == addr && a.Name != own })
		if !taken {
			out = append(out, addr)
		}
	}
	return out
}

// appFromRequest makes an application of the console of a request.
func appFromRequest(name string, req webapi.AppRequest) appstore.App {
	attrs := make([]string, 0, len(req.Attrs))
	for _, a := range req.Attrs {
		if a = strings.TrimSpace(a); a != "" {
			attrs = append(attrs, a)
		}
	}
	return appstore.App{Name: name, Title: strings.TrimSpace(req.Title), Listen: strings.TrimSpace(req.Listen), Base: strings.TrimSpace(req.Base),
		Group: strings.TrimSpace(req.Group), Filter: strings.TrimSpace(req.Filter), Attrs: attrs, SecondFactor: req.SecondFactor,
		BindDN: strings.TrimSpace(req.BindDN), DataLocation: strings.TrimSpace(req.DataLocation), TransferBasis: strings.TrimSpace(req.TransferBasis)}
}

// checkApp checks an application of the console against the configuration
// under it (daemon.under) and the other applications: the address, the name,
// the merged configuration and the place of the data next to the one in
// force.
func checkApp(d *daemon, set consoleSet, a appstore.App, secrets secret.Resolver) error {
	if err := a.Validate(); err != nil {
		return badValue(err)
	}
	file, err := d.under()
	if err != nil {
		return err
	}
	if a.SecondFactor && !mayAskCode(file, nil) {
		return codeRefused("a second factor in server.mode = proxy needs a profile with a second_factor and a [[web.client]] with role = \"portal\" in the configuration file: people connect 2FA on the user page")
	}
	if !slices.Contains(freeListen(file, set.apps, a.Name), a.Listen) {
		return &webapi.FieldError{Field: "listen", Err: fmt.Errorf("%w: listen: %q is not a free address of [web.admin] console_listen", api.ErrBadRequest, a.Listen)}
	}
	merged, err := mergeConsole(file, set)
	if err == nil && lastCode(file, merged) {
		return codeRefused(lastCodeText)
	}
	if err == nil {
		err = checkMerged(merged, secrets)
	}
	if err != nil {
		return withFile(err)
	}
	return needPlaces(d.cfg, merged)
}

// mayAskCode reports whether the console may turn on the 2FA code of an
// application: always for own passwords; for passwords of the directory
// (p, or nil for an application of the console) where the file gives the
// copy of the directory and the user page the code needs (SPEC §35.1,
// §35.5).
func mayAskCode(file *config.Config, p *config.Profile) bool {
	if p != nil && p.Auth != "local" {
		return p.Mode == "proxy" && p.Cache.Mode == "replica" && file.Store.Enabled() && hasPortal(file)
	}
	return file.Server.Mode != "proxy" || file.DirectoryCodes() && hasPortal(file)
}

// hasPortal reports whether the file names a client of the user page.
func hasPortal(file *config.Config) bool {
	return slices.ContainsFunc(file.Web.Clients, func(c config.WebClient) bool { return c.Role == config.WebRolePortal })
}

// lastCodeText refuses to switch off the last 2FA code in proxy mode.
const lastCodeText = "at least one application keeps the 2FA code: in server.mode = proxy the user page works for such applications only; to switch the code off everywhere, change second_factor and remove the [[web.client]] with role = \"portal\" in the configuration file"

// lastCode reports whether the values of the console leave the user page
// of the proxy mode without an application that asks for a 2FA code.
func lastCode(file, merged *config.Config) bool {
	return file.Server.Mode == "proxy" && hasPortal(file) && !merged.DirectoryCodes()
}

// codeRefused is a refusal of the value of the 2FA code.
func codeRefused(why string) error {
	return &webapi.FieldError{Field: "second_factor", Err: fmt.Errorf("%w: %s", api.ErrBadRequest, why)}
}

// withApp returns set with a in place of the application of its name, and
// the hash of a new one standing in.
func withApp(set consoleSet, a appstore.App) consoleSet {
	out := consoleSet{edits: set.edits, apps: make([]appstore.App, 0, len(set.apps)+1)}
	found := false
	for _, x := range set.apps {
		if x.Name == a.Name {
			x, found = a, true
		}
		out.apps = append(out.apps, x)
	}
	if !found {
		out.apps = append(out.apps, a)
	}
	out.hash = func(name string) (string, error) {
		if h, err := set.hash(name); err == nil {
			return h, nil
		}
		return placeholderHash, nil
	}
	return out
}

// consoleChange runs one change of the values of the console: under the
// lock of configuration changes it checks, writes and reloads; when the
// reload fails the records of the name are put back. The values that
// changed go into the log of values.
func (c *controller) consoleChange(ctx context.Context, name, by, ip string, write func(v *vaultState) error) error {
	v, err := c.consoleVault(c.daemon())
	if err != nil {
		return err
	}
	snap, err := v.apps.Snapshot(name)
	if err != nil {
		return err
	}
	before := c.daemon().cfg
	if err := write(v); err != nil {
		return err
	}
	if err := c.reloadAs(ctx, by, ip); err != nil {
		if rerr := v.apps.Restore(snap); rerr != nil {
			c.daemon().log.Error("a change of the admin panel could not be undone", "profile", name, "err", rerr)
		}
		return fmt.Errorf("%w: the change could not be applied: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	v.logValues(by, ip, profileChanges(name, before, c.daemon().cfg))
	return nil
}

// keyPasswordHash is the key of the technical password of a profile.
func keyPasswordHash(name string) string { return "profile." + name + ".client_bind.password_hash" }

// CreateApp implements webapi.Panel.
func (c *controller) CreateApp(ctx context.Context, req webapi.AppRequest, by, ip string) (webapi.AppPassword, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	d := c.daemon()
	file := d.fileConfig()
	if !file.ConsoleMayCreate() {
		return webapi.AppPassword{}, notAllowed(file, keyConsoleApps)
	}
	if err := appstore.ValidName(req.Name); err != nil {
		return webapi.AppPassword{}, badValue(err)
	}
	if file.Profiles[req.Name] != nil {
		return webapi.AppPassword{}, fmt.Errorf("%w: %q is a profile of the configuration file", api.ErrExists, req.Name)
	}
	set, err := c.currentSet(d)
	if err != nil {
		return webapi.AppPassword{}, err
	}
	if slices.ContainsFunc(set.apps, func(a appstore.App) bool { return a.Name == req.Name }) {
		return webapi.AppPassword{}, fmt.Errorf("%w: %q is an application of the admin panel", api.ErrExists, req.Name)
	}
	a := appFromRequest(req.Name, req)
	if err := checkApp(d, withApp(set, a), a, c.o.Secrets); err != nil {
		return webapi.AppPassword{}, err
	}
	var pw string
	err = c.consoleChange(ctx, a.Name, by, ip, func(v *vaultState) error {
		var err error
		pw, err = v.apps.Create(a, by)
		return appstoreError(err)
	})
	if err != nil {
		return webapi.AppPassword{}, err
	}
	return webapi.AppPassword{Name: a.Name, BindDN: a.BindDN, Password: pw}, nil
}

// UpdateApp implements webapi.Panel.
func (c *controller) UpdateApp(ctx context.Context, name string, req webapi.AppRequest, by, ip string) (webapi.App, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	return c.updateApp(ctx, name, func(appstore.App) (webapi.AppRequest, error) { return req, nil }, by, ip)
}

// updateApp changes an application of the console to the request build
// makes of its current values; the caller holds cfgMu.
func (c *controller) updateApp(ctx context.Context, name string, build func(cur appstore.App) (webapi.AppRequest, error), by, ip string) (webapi.App, error) {
	d := c.daemon()
	file := d.fileConfig()
	set, err := c.currentSet(d)
	if err != nil {
		return webapi.App{}, err
	}
	i := slices.IndexFunc(set.apps, func(a appstore.App) bool { return a.Name == name })
	if i < 0 {
		return webapi.App{}, fmt.Errorf("application %q of the admin panel: %w", name, api.ErrNotFound)
	}
	if !file.ConsoleMayCreate() {
		return webapi.App{}, notAllowed(file, keyConsoleApps)
	}
	req, err := build(set.apps[i])
	if err != nil {
		return webapi.App{}, err
	}
	a := appFromRequest(name, req)
	if err := checkApp(d, withApp(set, a), a, c.o.Secrets); err != nil {
		return webapi.App{}, err
	}
	err = c.consoleChange(ctx, name, by, ip, func(v *vaultState) error {
		_, err := v.apps.Update(a, by)
		return appstoreError(err)
	})
	if err != nil {
		return webapi.App{}, err
	}
	return c.appByName(name), nil
}

// DeleteApp implements webapi.Panel. The technical password goes with
// the application.
func (c *controller) DeleteApp(ctx context.Context, name, by, ip string) error {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	d := c.daemon()
	file := d.fileConfig()
	set, err := c.currentSet(d)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(set.apps, func(a appstore.App) bool { return a.Name == name }) {
		return fmt.Errorf("application %q of the admin panel: %w", name, api.ErrNotFound)
	}
	if !file.ConsoleMayCreate() {
		return notAllowed(file, keyConsoleApps)
	}
	err = c.consoleChange(ctx, name, by, ip, func(v *vaultState) error {
		return appstoreError(v.apps.Delete(name))
	})
	if err == nil {
		d.log.Info("application of the admin panel deleted", "profile", name, "by", by)
	}
	return err
}

// ReissueApp implements webapi.Panel: the old password stops once the
// new configuration serves. A secret of the file is never reissued.
func (c *controller) ReissueApp(ctx context.Context, name, by, ip string) (webapi.AppPassword, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	d := c.daemon()
	file := d.fileConfig()
	set, err := c.currentSet(d)
	if err != nil {
		return webapi.AppPassword{}, err
	}
	i := slices.IndexFunc(set.apps, func(a appstore.App) bool { return a.Name == name })
	if i < 0 {
		if file.Profiles[name] != nil {
			return webapi.AppPassword{}, fmt.Errorf("%w: the technical password of %q is set in the configuration file; the admin panel does not change it", api.ErrBadRequest, name)
		}
		return webapi.AppPassword{}, fmt.Errorf("application %q of the admin panel: %w", name, api.ErrNotFound)
	}
	if !file.ConsoleMayCreate() {
		return webapi.AppPassword{}, notAllowed(file, keyConsoleApps)
	}
	var pw string
	err = c.consoleChange(ctx, name, by, ip, func(v *vaultState) error {
		var err error
		pw, err = v.apps.Reissue(name, by)
		return appstoreError(err)
	})
	if err != nil {
		return webapi.AppPassword{}, err
	}
	d.state.vault.logValues(by, ip, []changes.Change{{Field: keyPasswordHash(name), Secret: true, Origin: changes.OriginConsole}})
	return webapi.AppPassword{Name: name, BindDN: set.apps[i].BindDN, Password: pw}, nil
}

// EditApp implements webapi.Panel: the values over an application of the
// file. A value equal to the one of the file is not kept.
func (c *controller) EditApp(ctx context.Context, name string, req webapi.EditRequest, by, ip string) (webapi.App, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	return c.editApp(ctx, name, func(*appstore.Edit) webapi.EditRequest { return req }, by, ip)
}

// editApp keeps the values over an application of the file that build
// makes of those kept now (nil: none); the caller holds cfgMu.
func (c *controller) editApp(ctx context.Context, name string, build func(stored *appstore.Edit) webapi.EditRequest, by, ip string) (webapi.App, error) {
	d := c.daemon()
	file := d.fileConfig()
	p := file.Profiles[name]
	if p == nil {
		return webapi.App{}, fmt.Errorf("application %q of the configuration file: %w", name, api.ErrNotFound)
	}
	if !file.ConsoleMayEdit(name) {
		return webapi.App{}, notAllowed(file, editKey(name, p))
	}
	file, err := d.under()
	if err != nil {
		return webapi.App{}, err
	}
	p = file.Profiles[name]
	set, err := c.currentSet(d)
	if err != nil {
		return webapi.App{}, err
	}
	var stored *appstore.Edit
	if x, ok := set.edits[name]; ok {
		stored = &x
	}
	e, err := editOf(p, build(stored))
	if err != nil {
		return webapi.App{}, err
	}
	if e.SecondFactor != nil && *e.SecondFactor && !mayAskCode(file, p) {
		return webapi.App{}, codeRefused("a 2FA code before a password of the directory needs cache.mode = \"replica\" in the profile, [store] and a [[web.client]] with role = \"portal\": set them in the configuration file")
	}
	if err := e.Validate(); err != nil {
		return webapi.App{}, badValue(err)
	}
	if err := mayEditKeys(file, name, p, e, set.edits[name]); err != nil {
		return webapi.App{}, err
	}
	edits := make(map[string]appstore.Edit, len(set.edits)+1)
	for k, x := range set.edits {
		edits[k] = x
	}
	if e.Empty() {
		delete(edits, name)
	} else {
		edits[name] = e
	}
	set.edits = edits
	merged, err := mergeConsole(file, set)
	if err == nil && lastCode(file, merged) {
		return webapi.App{}, codeRefused(lastCodeText)
	}
	if err == nil {
		err = checkMerged(merged, c.o.Secrets)
	}
	if err != nil {
		return webapi.App{}, withFile(err)
	}
	if err := needPlaces(d.cfg, merged); err != nil {
		return webapi.App{}, err
	}
	err = c.consoleChange(ctx, name, by, ip, func(v *vaultState) error {
		return appstoreError(v.apps.SetEdit(name, e, by))
	})
	if err != nil {
		return webapi.App{}, err
	}
	return c.appByName(name), nil
}

// mayEditKeys refuses a change from the values was to e of an application of
// the file whose key the console does not decide: one an environment variable
// gives. Taking a value out is always allowed.
func mayEditKeys(file *config.Config, name string, p *config.Profile, e, was appstore.Edit) error {
	old := editFields(name, was, p)
	for i, f := range editFields(name, e, p) {
		if f.text != "" && f.text != old[i].text && !file.ConsoleDecides(f.key) {
			return closedKey(file, f.key, editKey(name, p))
		}
	}
	return nil
}

// PatchApp implements api.ConsoleApps (aldapctl app set): the values the
// request gives change and the others stay, with the checks and the
// permissions of UpdateApp and EditApp.
func (c *controller) PatchApp(ctx context.Context, name string, req api.AppPatch, by, ip string) error {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if c.daemon().fileConfig().Profiles[name] != nil {
		if req.Listen != nil || req.Base != nil || req.Filter != nil || req.Attrs != nil || req.BindDN != nil {
			return fmt.Errorf("%w: %q is an application of the configuration file: the admin panel changes only its title, group, 2FA code and passwords; the rest is set in the file", api.ErrBadRequest, name)
		}
		_, err := c.editApp(ctx, name, func(stored *appstore.Edit) webapi.EditRequest {
			var out webapi.EditRequest
			if stored != nil && !req.Reset {
				out = editValues(*stored)
			}
			out.Title = override(out.Title, req.Title)
			out.Group = override(out.Group, req.Group)
			out.SecondFactor = override(out.SecondFactor, req.SecondFactor)
			out.Password = override(out.Password, req.Password)
			out.AppPassword = override(out.AppPassword, req.AppPassword)
			out.AppPasswordMaxAgeS = override(out.AppPasswordMaxAgeS, req.AppPasswordMaxAgeS)
			out.InactiveAfter = override(out.InactiveAfter, req.InactiveAfter)
			out.InactiveWarning = override(out.InactiveWarning, req.InactiveWarning)
			out.InactiveRestore = override(out.InactiveRestore, req.InactiveRestore)
			out.DataLocation = override(out.DataLocation, req.DataLocation)
			out.TransferBasis = override(out.TransferBasis, req.TransferBasis)
			return out
		}, by, ip)
		return err
	}
	_, err := c.updateApp(ctx, name, func(cur appstore.App) (webapi.AppRequest, error) {
		if req.Password != nil || req.AppPassword != nil || req.AppPasswordMaxAgeS != nil || req.Reset {
			return webapi.AppRequest{}, fmt.Errorf("%w: %q is an application of the admin panel: passwords of applications and a return to the file apply to an application of the configuration file", api.ErrBadRequest, name)
		}
		if req.InactiveAfter != nil || req.InactiveWarning != nil || req.InactiveRestore != nil {
			return webapi.AppRequest{}, fmt.Errorf("%w: %q is an application of the admin panel: it follows [vault.policy] app_inactive_after and inactive_warning; an own rule of the lock for inactivity applies to an application of the configuration file", api.ErrBadRequest, name)
		}
		out := webapi.AppRequest{Title: cur.Title, Listen: cur.Listen, Base: cur.Base, Group: cur.Group, Filter: cur.Filter,
			Attrs: cur.Attrs, SecondFactor: cur.SecondFactor, BindDN: cur.BindDN, DataLocation: cur.DataLocation, TransferBasis: cur.TransferBasis}
		out.Title = *override(&out.Title, req.Title)
		out.Listen = *override(&out.Listen, req.Listen)
		out.Base = *override(&out.Base, req.Base)
		out.Group = *override(&out.Group, req.Group)
		out.Filter = *override(&out.Filter, req.Filter)
		out.Attrs = *override(&out.Attrs, req.Attrs)
		out.SecondFactor = *override(&out.SecondFactor, req.SecondFactor)
		out.BindDN = *override(&out.BindDN, req.BindDN)
		out.DataLocation = *override(&out.DataLocation, req.DataLocation)
		out.TransferBasis = *override(&out.TransferBasis, req.TransferBasis)
		return out, nil
	}, by, ip)
	return err
}

// override is v when it is set and cur otherwise.
func override[T any](cur, v *T) *T {
	if v != nil {
		return v
	}
	return cur
}

// editOf turns a request into the values kept: a value equal to the one
// of the file is dropped.
func editOf(p *config.Profile, req webapi.EditRequest) (appstore.Edit, error) {
	var e appstore.Edit
	if req.Title != nil {
		if t := strings.TrimSpace(*req.Title); t != p.Title {
			e.Title = &t
		}
	}
	if req.Group != nil {
		cur, ok := appstore.GroupOf(p.Filter)
		g := strings.TrimSpace(*req.Group)
		switch {
		case !ok:
			return e, &webapi.FieldError{Field: "group", Err: fmt.Errorf("%w: the filter of the configuration file names several groups or a group inside OR or NOT; the admin panel does not change the group", api.ErrBadRequest)}
		case !strings.EqualFold(g, cur):
			e.Group = &g
		}
	}
	if req.SecondFactor != nil && *req.SecondFactor != p.AsksSecondFactor() {
		sf := *req.SecondFactor
		e.SecondFactor = &sf
	}
	if (req.Password != nil || req.AppPassword != nil || req.AppPasswordMaxAgeS != nil) && p.Auth != "local" {
		return e, &webapi.FieldError{Field: "password", Err: fmt.Errorf("%w: the application checks passwords in the directory (auth = \"upstream\"); passwords of applications need auth = \"local\"", api.ErrBadRequest)}
	}
	if req.Password != nil && *req.Password != passwordOf(p) {
		v := *req.Password
		e.Password = &v
	}
	if req.AppPassword != nil && *req.AppPassword != appPasswordOf(p) {
		v := *req.AppPassword
		e.AppPassword = &v
	}
	if req.AppPasswordMaxAgeS != nil && *req.AppPasswordMaxAgeS != seconds(p.AppPasswordMaxAge.D()) {
		v := *req.AppPasswordMaxAgeS
		e.AppPasswordMaxAgeS = &v
	}
	e.DataLocation, e.TransferBasis = otherText(req.DataLocation, p.DataLocation), otherText(req.TransferBasis, p.TransferBasis)
	if err := inactiveEdit(p, req, &e); err != nil {
		return e, err
	}
	return e, nil
}

// otherText is the text of a request without the spaces around it when it is
// not that of the file, else nil.
func otherText(req *string, file string) *string {
	if req == nil || strings.TrimSpace(*req) == file {
		return nil
	}
	v := strings.TrimSpace(*req)
	return &v
}

// inactiveEdit keeps the keys of the lock for inactivity of the request
// that differ from the file (SPEC §34.5): a profile with mode = proxy
// only; the checks of aldap check run over the merged configuration.
func inactiveEdit(p *config.Profile, req webapi.EditRequest, e *appstore.Edit) error {
	if req.InactiveAfter == nil && req.InactiveWarning == nil && req.InactiveRestore == nil {
		return nil
	}
	if p.Mode != "proxy" {
		return &webapi.FieldError{Field: "inactive_after", Err: fmt.Errorf("%w: the lock for inactivity applies to a profile with mode = proxy", api.ErrBadRequest)}
	}
	for _, k := range []struct {
		req  *string
		file string
		to   **string
	}{{req.InactiveAfter, p.InactiveAfter, &e.InactiveAfter}, {req.InactiveWarning, p.InactiveWarning, &e.InactiveWarning}} {
		if k.req != nil && normInactive(*k.req) != normInactive(k.file) {
			v := normInactive(*k.req)
			*k.to = &v
		}
	}
	if r := req.InactiveRestore; r != nil && restoreOf(*r) != p.InactiveRestoreBy() {
		v := restoreOf(*r)
		e.InactiveRestore = &v
	}
	return nil
}

// normInactive writes a value of inactive_after or inactive_warning in
// one form: empty, off or a duration as Go writes it ("720h0m0s"); a
// value that does not parse stays as it is, for the checks to refuse.
func normInactive(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == config.InactiveOff {
		return s
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	return d.String()
}

// restoreOf is a value of inactive_restore with its default.
func restoreOf(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return config.InactiveRestoreSelf
	}
	return s
}

// editValues are the values the console keeps over an application of
// the file.
func editValues(e appstore.Edit) webapi.AppValues {
	return webapi.AppValues{Title: e.Title, Group: e.Group, SecondFactor: e.SecondFactor,
		Password: e.Password, AppPassword: e.AppPassword, AppPasswordMaxAgeS: e.AppPasswordMaxAgeS,
		InactiveAfter: e.InactiveAfter, InactiveWarning: e.InactiveWarning, InactiveRestore: e.InactiveRestore,
		DataLocation: e.DataLocation, TransferBasis: e.TransferBasis}
}

// passwordOf and appPasswordOf are password and app_password of p with
// their defaults.
func passwordOf(p *config.Profile) string {
	if p.Password == "" {
		return config.PasswordMain
	}
	return p.Password
}

func appPasswordOf(p *config.Profile) string {
	if p.AppPassword == "" {
		return config.AppPasswordGenerated
	}
	return p.AppPassword
}

// currentSet reads the values of the console for a change.
func (c *controller) currentSet(d *daemon) (consoleSet, error) {
	v, err := c.consoleVault(d)
	if err != nil {
		return consoleSet{}, err
	}
	set, _, err := consoleValues(v)
	return set, err
}

// badValue refuses a value of the console that does not pass the checks
// of the store of applications, naming its field.
func badValue(err error) error {
	out := fmt.Errorf("%w: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	var fe *appstore.FieldError
	if errors.As(err, &fe) {
		return &webapi.FieldError{Field: fe.Field, Err: out}
	}
	return out
}

// withFile refuses values that do not pass the checks together with the
// configuration file.
func withFile(err error) error {
	return &webapi.FieldError{Field: webapi.FieldConfig,
		Err: fmt.Errorf("%w: together with the configuration file: %v", api.ErrBadRequest, err)} //nolint:errorlint // one sentinel, the cause as text
}

// appstoreError maps the errors of the store of applications.
func appstoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, appstore.ErrNotFound):
		return fmt.Errorf("%w: %v", api.ErrNotFound, err) //nolint:errorlint // one sentinel, the cause as text
	case errors.Is(err, appstore.ErrExists):
		return fmt.Errorf("%w: %v", api.ErrExists, err) //nolint:errorlint // one sentinel, the cause as text
	case errors.Is(err, appstore.ErrInvalid):
		return badValue(err)
	}
	return err
}

// appByName returns the application name as the running daemon lists
// it.
func (c *controller) appByName(name string) webapi.App {
	for _, a := range c.Apps() {
		if a.Name == name {
			return a
		}
	}
	return webapi.App{ProfileInfo: api.ProfileInfo{Name: name}}
}

// ExportApp implements webapi.Panel: an application of the console as a
// table of the configuration file, without its password.
func (c *controller) ExportApp(name string) (webapi.AppExport, error) {
	d := c.daemon()
	v, err := c.consoleVault(d)
	if err != nil {
		return webapi.AppExport{}, err
	}
	a, err := v.apps.App(name)
	if err != nil {
		return webapi.AppExport{}, appstoreError(err)
	}
	env, err := appEnv(d.fileConfig())
	if err != nil {
		return webapi.AppExport{}, fmt.Errorf("%w: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	text, err := appstore.Export(a, env)
	if err != nil {
		return webapi.AppExport{}, err
	}
	return webapi.AppExport{Name: name, TOML: text}, nil
}

// appConsole describes what the console may do with an application.
func (d *daemon) appConsole(name string) webapi.AppConsole {
	file := d.fileConfig()
	out := webapi.AppConsole{Origin: webapi.OriginFile, TOTP: mayAskCode(file, file.Profiles[name])}
	v := d.state.vault
	var apps []appstore.App
	var edits map[string]appstore.Edit
	if v != nil && v.apps != nil && !v.Locked() {
		apps, _ = v.apps.Apps()   //nolint:errcheck // without them the page shows the file
		edits, _ = v.apps.Edits() //nolint:errcheck // without them the page shows the file
	}
	if p := file.Profiles[name]; p != nil {
		out.Editable = file.ConsoleMayEdit(name) && v != nil
		if !out.Editable {
			out.Key, out.ReadOnly = permKey(file, editKey(name, p))
		}
		group, ok := appstore.GroupOf(p.Filter)
		second := p.AsksSecondFactor()
		out.File = &webapi.AppValues{Title: &p.Title, Group: &group, SecondFactor: &second}
		out.SecondFactor = p.SecondFactor
		if p.Auth == "local" {
			// The passwords the application takes (SPEC §31.2, §31.9).
			pw, app, age := passwordOf(p), appPasswordOf(p), seconds(p.AppPasswordMaxAge.D())
			out.File.Password, out.File.AppPassword, out.File.AppPasswordMaxAgeS = &pw, &app, &age
			out.Passwords = true
		}
		out.GroupFixed = !ok
		out.SecretInFile = p.ClientBind.PasswordSource().IsSet() || p.ClientBind.PasswordHash.IsSet()
		if p.Mode == "proxy" && (file.Server.Mode == "vault" || file.Server.Mode == "standalone") {
			// The lock for inactivity of the application (SPEC §34.5).
			after, warning, restore := p.InactiveAfter, p.InactiveWarning, p.InactiveRestoreBy()
			out.File.InactiveAfter, out.File.InactiveWarning, out.File.InactiveRestore = &after, &warning, &restore
			out.Inactivity = true
		}
		if out.Recipient = d.cfg.ClosesRecipients() && p.IsRecipient(); out.Recipient {
			out.File.DataLocation, out.File.TransferBasis = &p.DataLocation, &p.TransferBasis
		}
		if e, ok := edits[name]; ok {
			sv := editValues(e)
			out.Stored = &sv
		}
		return out
	}
	out.Origin, out.Recipient = webapi.OriginConsole, d.cfg.ClosesRecipients()
	out.Editable = file.ConsoleMayCreate()
	if !out.Editable {
		out.Key, out.ReadOnly = permKey(file, keyConsoleApps)
	}
	if i := slices.IndexFunc(apps, func(a appstore.App) bool { return a.Name == name }); i >= 0 {
		a := apps[i]
		out.App = &a
		out.Listen = freeListen(file, apps, name)
	}
	return out
}

// consoleReloadTimeout bounds the reload that applies the values of the
// console once the store is unlocked.
const consoleReloadTimeout = time.Minute

// watchUnlock makes the controller reload once the store opens and the
// console holds values: before, the file applied without them.
func (c *controller) watchUnlock(v *vaultState) {
	f := c.applyWaiting
	v.onUnlock.Store(&f)
	c.applyWaiting() // the store may have opened since the daemon was built
}

// applyWaiting reloads when the daemon in force was built while the store
// was locked, the store is open now and the console holds values. It runs
// after the unlock and after a reload, whichever comes last.
func (c *controller) applyWaiting() {
	waits := func() bool {
		d := c.daemon()
		return d.console.waits && !d.state.vault.Locked()
	}
	if !waits() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), consoleReloadTimeout)
		defer cancel()
		if !waits() {
			return // another reload applied them
		}
		if err := c.Reload(ctx); err != nil {
			c.daemon().log.Error("the values of the admin panel are not applied after the unlock", "err", err)
		}
	}()
}
