package main

// This file: the age of passwords (SPEC §31.9): the limits in force (the
// file with the values the console keeps), their record in the store and
// the end of the age of each password.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// ageLimits are the limits of the age in force; 0 = no limit.
type ageLimits struct {
	Main, Console, Warning time.Duration
	// Apps holds every profile that takes a password of its application.
	Apps map[string]time.Duration
	// OnSignIn is breached_on_sign_in in force (SPEC §31.9).
	OnSignIn string
}

// age returns the limit of kind.
func (l ageLimits) age(kind string) vault.Age {
	a := vault.Age{Warning: l.Warning}
	switch {
	case kind == vault.AgeMain:
		a.Max = l.Main
	case kind == vault.AgeConsole:
		a.Max = l.Console
	case strings.HasPrefix(kind, vault.AgeApp("")):
		a.Max = l.Apps[strings.TrimPrefix(kind, vault.AgeApp(""))]
	}
	return a
}

// kinds are the limits by kind as the store records them.
func (l ageLimits) kinds() map[string]time.Duration {
	out := map[string]time.Duration{vault.AgeMain: l.Main, vault.AgeConsole: l.Console}
	for name, d := range l.Apps {
		out[vault.AgeApp(name)] = d
	}
	return out
}

// withAgeOverride puts the values the console keeps on top of l.
func withAgeOverride(l ageLimits, o vault.PolicyOverride) ageLimits {
	if o.MaxAge != nil {
		l.Main = time.Duration(*o.MaxAge) * time.Second
	}
	if o.ConsoleMaxAge != nil {
		l.Console = time.Duration(*o.ConsoleMaxAge) * time.Second
	}
	if o.ExpireWarning != nil {
		l.Warning = time.Duration(*o.ExpireWarning) * time.Second
	}
	if o.BreachedOnSignIn != nil && consoleOnSignIn(l.OnSignIn, *o.BreachedOnSignIn) {
		l.OnSignIn = *o.BreachedOnSignIn
	}
	return l
}

// consoleOnSignIn reports whether the console may put stored in place of
// file for breached_on_sign_in: only warn or off, and never in place of
// must_change, which comes only from the configuration file (SPEC §31.9).
func consoleOnSignIn(file, stored string) bool {
	return file != config.BreachedOnSignInMustChange &&
		(stored == config.BreachedOnSignInWarn || stored == config.BreachedOnSignInOff)
}

// checkOnSignIn checks breached_on_sign_in the console keeps; cur is the
// value stored now. A value sent back unchanged passes.
func checkOnSignIn(cfg *config.Config, o, cur vault.PolicyOverride) error {
	if o.BreachedOnSignIn == nil || (cur.BreachedOnSignIn != nil && *cur.BreachedOnSignIn == *o.BreachedOnSignIn) {
		return nil
	}
	if cfg.Vault.Policy.BreachedOnSignIn == config.BreachedOnSignInMustChange {
		return fmt.Errorf("%w: vault.policy.breached_on_sign_in = \"must_change\" in the file: the admin panel cannot change it", api.ErrBadRequest)
	}
	if !consoleOnSignIn("", *o.BreachedOnSignIn) {
		return fmt.Errorf("%w: vault.policy.breached_on_sign_in: must be warn or off; must_change is set only in the file", api.ErrBadRequest)
	}
	return nil
}

// ageLimitsOf are the limits in force under cfg; false when the values
// the console keeps apply but cannot be read (the store is locked).
// Outside vault and standalone passwords have no age.
func (v *vaultState) ageLimitsOf(cfg *config.Config) (ageLimits, bool) {
	p := cfg.Vault.Policy
	l := ageLimits{Warning: p.ExpireWarning.D(), Apps: map[string]time.Duration{}, OnSignIn: config.BreachedOnSignInOff}
	if cfg.Server.Mode != "vault" && cfg.Server.Mode != "standalone" {
		return l, true
	}
	l.Main, l.Console, l.OnSignIn = p.MaxAge.D(), p.ConsoleMaxAge.D(), p.BreachedOnSignIn
	for name, prof := range cfg.Profiles {
		if prof.Password == config.PasswordPerProfile || prof.Password == config.PasswordMainOrProfile {
			l.Apps[name] = prof.AppPasswordMaxAge.D()
		}
	}
	if v.pw != nil && cfg.ConsoleMayEditGroup(config.GroupPolicy) {
		o, err := v.pw.PolicyOverride()
		if err != nil {
			return l, false
		}
		l = withAgeOverride(l, o)
	}
	return l, true
}

// configureAges follows cfg: the limits in force are recorded.
func (v *vaultState) configureAges(cfg *config.Config) {
	v.ageCfg.Store(cfg)
	v.noteAges()
}

// noteAges records the limits in force in the store, then keeps them for
// the checks: after the start, an unlock, a reload and a change in the
// console. While the values the console keeps cannot be read (the store
// is locked) the limits seen last stay in force.
func (v *vaultState) noteAges() {
	cfg := v.ageCfg.Load()
	if cfg == nil || v.pw == nil {
		return
	}
	l, ok := v.ageLimitsOf(cfg)
	if !ok {
		return
	}
	// Recorded first: a limit turned on or shortened counts from the
	// record, never from before it.
	if err := v.pw.NoteAges(l.kinds()); err != nil && !errors.Is(err, store.ErrLocked) {
		v.logger().Error("limits of the age of passwords not recorded: a limit counts from the next record", "err", err)
	}
	v.ageNow.Store(&l)
}

// limits are the limits in force now; false before they were read.
func (v *vaultState) limits() (ageLimits, bool) {
	if l := v.ageNow.Load(); l != nil {
		return *l, true
	}
	return ageLimits{}, false
}

// expires is the end of the age of a password of kind set at set (the
// zero time: no limit) and its state at now.
func (v *vaultState) expires(l ageLimits, kind string, set, now time.Time) (time.Time, string) {
	a := l.age(kind)
	end := v.pw.Expires(kind, set, a)
	return end, vault.AgeStateOf(end, now, a.Warning)
}

// passwordExpired reports the password of kind (vault.AgeMain,
// vault.AgeConsole, vault.AgeApp) of the account key past its age. A
// password that cannot be read is not past it: the check of the password
// answers for it.
func (v *vaultState) passwordExpired(key, kind string) bool {
	if v.pw == nil {
		return false
	}
	l, ok := v.limits()
	if !ok || l.age(kind).Max <= 0 {
		return false
	}
	set, err := v.setAt(key, kind)
	if err != nil || set.IsZero() {
		return false
	}
	_, state := v.expires(l, kind, set, vaultClock())
	return state == vault.AgeExpired
}

// setAt is when the password of kind of the account key was set; the
// zero time without one.
func (v *vaultState) setAt(key, kind string) (time.Time, error) {
	switch kind {
	case vault.AgeMain:
		t, _, err := v.pw.PasswordSetAt(key)
		return t, err
	case vault.AgeConsole:
		t, _, err := v.pw.ConsolePasswordSetAt(key)
		return t, err
	}
	profile := strings.TrimPrefix(kind, vault.AgeApp(""))
	apps, err := v.pw.AppPasswords(key)
	if err != nil {
		return time.Time{}, err
	}
	for _, a := range apps {
		if a.Profile == profile {
			return a.Set, nil
		}
	}
	return time.Time{}, nil
}

// mustChange reports that the own password of the account must be
// changed before anything else and why: webapi.CauseExpired past its age,
// CauseAdmin or CauseBreached (SPEC §31.9), "" when it breaks the policy
// or is breached as an imported or kept password (vault.MustChange).
func (v *vaultState) mustChange(key string) (must bool, cause string, err error) {
	must, err = v.pw.MustChange(key)
	if err != nil {
		return false, "", err
	}
	if v.passwordExpired(key, vault.AgeMain) {
		return true, webapi.CauseExpired, nil
	}
	if f, err := v.pw.FlagsOf(key, vault.AgeMain); err == nil && f.Required != "" {
		return true, f.Required, nil
	}
	return must, "", nil
}

// ageOf is when the age of a password of kind set at set ends and its
// state; nil and "" without a limit.
func (v *vaultState) ageOf(kind string, set time.Time) (*time.Time, string) {
	l, ok := v.limits()
	if !ok || l.age(kind).Max <= 0 || set.IsZero() {
		return nil, ""
	}
	end, state := v.expires(l, kind, set, vaultClock())
	end = end.UTC()
	return &end, state
}

// ageView is the age of passwords in the settings: the stored values are
// in force while the console may change the group policy.
func ageView(cfg *config.Config, stored vault.PolicyOverride) api.AgeSettings {
	p := cfg.Vault.Policy
	file := ageLimits{Main: p.MaxAge.D(), Console: p.ConsoleMaxAge.D(), Warning: p.ExpireWarning.D()}
	eff := file
	if cfg.ConsoleMayEditGroup(config.GroupPolicy) {
		eff = withAgeOverride(file, stored)
	}
	return api.AgeSettings{ConfiguredMaxS: seconds(file.Main), ConfiguredConsoleMaxS: seconds(file.Console), ConfiguredWarningS: seconds(file.Warning),
		MaxS: seconds(eff.Main), ConsoleMaxS: seconds(eff.Console), WarningS: seconds(eff.Warning),
		MinMaxS: seconds(config.VaultMinMaxAge), MaxMaxS: seconds(config.VaultMaxMaxAge),
		MinWarningS: seconds(config.VaultMinExpireWarning), MaxWarningS: seconds(config.VaultMaxExpireWarning)}
}

// checkAgeSettings checks the stored age of passwords against the bounds
// of the configuration file (config.ValidatePasswordAge), in seconds so
// that no value overflows a time.Duration.
func checkAgeSettings(o vault.PolicyOverride) error {
	limit := func(key string, s *int64) error {
		if s == nil || *s == 0 || (*s >= seconds(config.VaultMinMaxAge) && *s <= seconds(config.VaultMaxMaxAge)) {
			return nil
		}
		return fmt.Errorf("%w: vault.policy.%s: must be 0 (no limit) or between %d and %d seconds", api.ErrBadRequest, key,
			seconds(config.VaultMinMaxAge), seconds(config.VaultMaxMaxAge))
	}
	if err := limit("max_age", o.MaxAge); err != nil {
		return err
	}
	if err := limit("console_max_age", o.ConsoleMaxAge); err != nil {
		return err
	}
	if w := o.ExpireWarning; w != nil && (*w < seconds(config.VaultMinExpireWarning) || *w > seconds(config.VaultMaxExpireWarning)) {
		return fmt.Errorf("%w: vault.policy.expire_warning: must be between %d and %d seconds", api.ErrBadRequest,
			seconds(config.VaultMinExpireWarning), seconds(config.VaultMaxExpireWarning))
	}
	return nil
}

// PasswordExpiry implements api.PasswordAges: when the age of each
// password ends and which must be changed (SPEC §31.9). Only the accounts
// of the copy: another one has no access to sign in with. Each account a
// client of the API receives is an entry of the log of actions with
// personal data (SPEC §27.6).
func (c *controller) PasswordExpiry(ctx context.Context, q api.ExpiryQuery) (api.PasswordExpiryList, error) {
	out := api.PasswordExpiryList{Passwords: []api.PasswordExpiry{}}
	d := c.daemon()
	v, l, err := d.ageStore()
	if err != nil {
		return out, err
	}
	kinds := map[string]bool{}
	for kind, limit := range l.kinds() {
		kinds[kind] = true
		out.On = out.On || limit > 0
	}
	now := vaultClock()
	f := expiryFilter{q: q, limit: now.Add(l.Warning)}
	if q.Within != nil {
		f.limit = now.Add(*q.Within)
	}
	if q.Account != "" {
		ca, err := d.findCopyAccount(q.Account)
		if err != nil {
			return out, err
		}
		f.key = ca.acct.Key()
	}
	set, err := v.pw.SetTimes(kinds)
	if err != nil {
		return out, vaultAPIError(err)
	}
	var roles map[string]string
	if q.Lower {
		if roles, err = d.panelRoles(); err != nil {
			return out, err
		}
	}
	refs := d.copyRefs()
	sent := map[string]bool{}
	for _, s := range set {
		ref, ok := refs[s.Key]
		if !ok || q.Lower && (s.Kind == vault.AgeConsole || roles[s.Key] != "") {
			continue
		}
		e, state := v.expiryOf(l, s, ref, now, q.Console)
		countExpiry(&out, e, state)
		if f.keeps(s.Key, e) {
			out.Passwords = append(out.Passwords, e)
			sent[s.Key] = true
		}
	}
	slices.SortFunc(out.Passwords, comparePasswordExpiry)
	if privacy.ActorOf(ctx).Role == privacy.RoleAPI {
		if err := d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActExport, What: []string{whatPasswordAge}}, sortedKeys(sent)...); err != nil {
			return api.PasswordExpiryList{}, err
		}
	}
	return out, nil
}

// expiryFilter keeps the entries an api.ExpiryQuery asks for: key is the
// account it names, limit the end of the period.
type expiryFilter struct {
	q     api.ExpiryQuery
	key   string
	limit time.Time
}

func (f expiryFilter) keeps(key string, e api.PasswordExpiry) bool {
	if (f.q.Kind != "" && f.q.Kind != e.Kind) || (f.key != "" && key != f.key) {
		return false
	}
	if f.q.Breached {
		return e.Breached
	}
	if f.key != "" && f.q.Within == nil {
		return true
	}
	return endsWithin(e, f.limit)
}

// countExpiry counts e in out by its state: an ended age first, then a
// change asked for, then an age that ends within the warning period.
func countExpiry(out *api.PasswordExpiryList, e api.PasswordExpiry, state string) {
	switch {
	case e.State == api.AgeExpired:
		out.Expired++
	case e.State == api.AgeMustChange:
		out.MustChange++
	case state == vault.AgeExpiring:
		out.Expiring++
	}
	if e.Breached {
		out.Breached++
	}
}

// ageStore is the store of own passwords and the limits of the age in
// force.
func (d *daemon) ageStore() (*vaultState, ageLimits, error) {
	v := d.state.vault
	if v == nil || v.pw == nil {
		return nil, ageLimits{}, api.ErrNotVault
	}
	if v.Locked() {
		return nil, ageLimits{}, api.ErrStoreLocked
	}
	l, ok := v.limits()
	if !ok {
		return nil, ageLimits{}, api.ErrStoreLocked
	}
	return v, l, nil
}

// accountRef names an account of the copy in the list of the age: its
// name and its identifier in the directory.
type accountRef struct {
	name, id string
}

// copyRefs are the accounts of the directory copy by key.
func (d *daemon) copyRefs() map[string]accountRef {
	refs := map[string]accountRef{}
	for _, ca := range d.copyAccounts() {
		if k := ca.acct.Key(); k != "" {
			refs[k] = accountRef{name: ca.acct.Name(), id: accountID(ca.acct)}
		}
	}
	return refs
}

// accountID is the identifier of the account in the directory:
// objectGUID as a UUID (ad), else the value of id_attribute, entryUUID in
// the own directory (standalone); "" for an account keyed by its DN.
func accountID(a dirstate.Account) string {
	if len(a.GUID) == 16 {
		return dirstate.GUIDString([]byte(a.GUID))
	}
	return a.ID
}

// expiryOf is the entry of the list for the password s of the account
// ref and the state of its age (vault.AgeOK without a limit). The mark of
// a breached password is shown to the console only.
func (v *vaultState) expiryOf(l ageLimits, s vault.SetTime, ref accountRef, now time.Time, console bool) (api.PasswordExpiry, string) {
	e := api.PasswordExpiry{Account: ref.name, ID: ref.id, Kind: s.Kind, State: api.AgeNever, Breached: console && s.Flags.Breached}
	if p, ok := vault.AgeProfile(s.Kind); ok {
		e.Kind, e.Profile = api.AgeKindApp, p
	}
	state := vault.AgeOK
	if l.age(s.Kind).Max > 0 {
		end, st := v.expires(l, s.Kind, s.Set, now)
		end = end.UTC()
		e.Date, e.State, state = &end, api.AgeDate, st
		if st == vault.AgeExpired {
			e.State = api.AgeExpired
		}
	}
	if e.State != api.AgeExpired && s.Flags.Required != "" {
		e.State = api.AgeMustChange
	}
	return e, state
}

// endsWithin reports a password past its age, one that must be changed
// or one whose age ends by limit.
func endsWithin(e api.PasswordExpiry, limit time.Time) bool {
	switch e.State {
	case api.AgeExpired, api.AgeMustChange:
		return true
	case api.AgeDate:
		return !e.Date.After(limit)
	}
	return false
}

// comparePasswordExpiry orders the list: the earliest end first, the
// passwords without a limit last.
func comparePasswordExpiry(a, b api.PasswordExpiry) int {
	switch {
	case a.Date != nil && b.Date == nil:
		return -1
	case a.Date == nil && b.Date != nil:
		return 1
	case a.Date != nil:
		if c := a.Date.Compare(*b.Date); c != 0 {
			return c
		}
	}
	if c := strings.Compare(a.Account, b.Account); c != 0 {
		return c
	}
	return strings.Compare(a.Kind+"/"+a.Profile, b.Kind+"/"+b.Profile)
}

// day is the unit of the attributes of shadow(5).
const day = 24 * time.Hour

// shadowAge returns, for vdir.LocalOptions.Shadow, the age of the
// password the profile accepts (mode is profile.<name>.password): with
// main_or_per_profile the password that stays valid longer.
func (v *vaultState) shadowAge(profile, mode string) func(key string) (vdir.ShadowAge, bool) {
	kinds := []string{vault.AgeMain}
	switch mode {
	case config.PasswordPerProfile:
		kinds = []string{vault.AgeApp(profile)}
	case config.PasswordMainOrProfile:
		kinds = []string{vault.AgeMain, vault.AgeApp(profile)}
	}
	return func(key string) (vdir.ShadowAge, bool) {
		l, ok := v.limits()
		if !ok {
			return vdir.ShadowAge{}, false
		}
		var best vdir.ShadowAge
		var bestEnd time.Time
		found := false
		for _, kind := range kinds {
			set, err := v.setAt(key, kind)
			if err != nil || set.IsZero() {
				continue
			}
			a := l.age(kind)
			if a.Max <= 0 {
				// No limit: the account keeps a password without an end.
				return vdir.ShadowAge{LastChange: set.Unix() / int64(day/time.Second)}, true
			}
			end := v.pw.Expires(kind, set, a)
			if found && !end.After(bestEnd) {
				continue
			}
			found, bestEnd = true, end
			maxDays := int64((a.Max + day - 1) / day)
			best = vdir.ShadowAge{LastChange: end.Unix()/int64(day/time.Second) - maxDays, Max: maxDays,
				Warning: int64((a.Warning + day - 1) / day)}
		}
		return best, found
	}
}
