package config

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Bounds and values of the lock for inactivity (SPEC §34).
const (
	InactiveMin            = 24 * time.Hour
	InactiveMax            = 87600 * time.Hour
	InactiveWarningMin     = 24 * time.Hour
	InactiveWarningMax     = 2160 * time.Hour
	InactiveWarningDefault = 336 * time.Hour
	InactiveOff            = "off"
	InactiveRestoreSelf    = "self"
	InactiveRestoreAdmin   = "admin"
)

// parseInactive reads a value that is empty (inherit), off or a duration.
func parseInactive(s string) (d time.Duration, off bool, err error) {
	s = strings.TrimSpace(s)
	switch s {
	case "":
		return 0, false, nil
	case InactiveOff:
		return 0, true, nil
	}
	d, err = time.ParseDuration(s)
	if err != nil {
		return 0, false, fmt.Errorf("must be off or a duration such as \"336h\"")
	}
	return d, false, nil
}

// InactiveWarningOf is the warning period before a lock for inactivity
// of [vault.policy]: 0 with off (only the event), 336h when empty.
func (p *VaultPolicy) InactiveWarningOf() time.Duration {
	d, off, err := parseInactive(p.InactiveWarning)
	switch {
	case off:
		return 0
	case err != nil || d == 0:
		return InactiveWarningDefault
	}
	return d
}

// AppInactive returns the limit of the lock for inactivity of the
// application of p and its warning period under the policy pol: after = 0
// means no rule for the application (SPEC §34.1, §34.3).
func (p *Profile) AppInactive(pol *VaultPolicy) (after, warning time.Duration) {
	after = pol.AppInactiveAfter.D()
	if d, off, err := parseInactive(p.InactiveAfter); off {
		after = 0
	} else if err == nil && d > 0 {
		after = d
	}
	warning = pol.InactiveWarningOf()
	if d, off, err := parseInactive(p.InactiveWarning); off {
		warning = 0
	} else if err == nil && d > 0 {
		warning = d
	}
	return after, warning
}

// InactiveRestoreBy is who gives access to the application back after it
// was taken away for inactivity: InactiveRestoreSelf or
// InactiveRestoreAdmin.
func (p *Profile) InactiveRestoreBy() string {
	if p.InactiveRestore == InactiveRestoreAdmin {
		return InactiveRestoreAdmin
	}
	return InactiveRestoreSelf
}

// checkInactiveLimit checks a limit of the lock for inactivity: 0 (off) or
// InactiveMin-InactiveMax.
func checkInactiveLimit(rep *Report, path string, d time.Duration) {
	if d != 0 && (d < InactiveMin || d > InactiveMax) {
		rep.errorf(path, "must be 0s (off) or between 24h and 87600h")
	}
}

// checkInactiveWarning checks a value of inactive_warning: empty, off or
// InactiveWarningMin-InactiveWarningMax.
func checkInactiveWarning(rep *Report, path, s string) {
	d, off, err := parseInactive(s)
	switch {
	case err != nil:
		rep.errorf(path, "%v", err)
	case off || strings.TrimSpace(s) == "":
	case d < InactiveWarningMin || d > InactiveWarningMax:
		rep.errorf(path, "must be off or between 24h and 2160h")
	}
}

// validateInactivePolicy checks the keys of the lock for inactivity of
// [vault.policy] (SPEC §34): the bounds, and a warning shorter than each
// limit.
func validateInactivePolicy(path string, p *VaultPolicy, rep *Report) {
	checkInactiveLimit(rep, path+".inactive_lock_after", p.InactiveLockAfter.D())
	checkInactiveLimit(rep, path+".app_inactive_after", p.AppInactiveAfter.D())
	checkInactiveWarning(rep, path+".inactive_warning", p.InactiveWarning)
	w := p.InactiveWarningOf()
	for _, l := range []struct {
		key string
		d   time.Duration
	}{{"inactive_lock_after", p.InactiveLockAfter.D()}, {"app_inactive_after", p.AppInactiveAfter.D()}} {
		if l.d != 0 && w >= l.d {
			rep.errorf(path+".inactive_warning", "must be shorter than %s (%s)", l.key, l.d)
		}
	}
}

// inactiveOutsideVault refuses the keys of the lock for inactivity of
// [vault.policy] outside vault and standalone (SPEC §34.1).
func inactiveOutsideVault(path string, p *VaultPolicy, rep *Report) {
	for _, k := range []struct {
		key string
		set bool
	}{
		{"inactive_lock_after", p.InactiveLockAfter.D() != 0},
		{"app_inactive_after", p.AppInactiveAfter.D() != 0},
		{"inactive_warning", strings.TrimSpace(p.InactiveWarning) != ""},
	} {
		if k.set {
			rep.errorf(path+"."+k.key, "needs server.mode = vault or standalone")
		}
	}
}

// validateProfileInactive checks inactive_after, inactive_warning and
// inactive_restore of a profile (SPEC §34): only in vault and standalone
// and in a profile with mode = proxy; the warning in force shorter than
// the limit in force; a rule in force needs the copy of the directory,
// which lists who has access to the application.
func validateProfileInactive(path string, p *Profile, c *Config, rep *Report) {
	keys := []struct{ key, v string }{{"inactive_after", p.InactiveAfter}, {"inactive_warning", p.InactiveWarning}, {"inactive_restore", p.InactiveRestore}}
	own := false
	for _, k := range keys {
		own = own || strings.TrimSpace(k.v) != ""
	}
	if c != nil && c.Server.Mode != "vault" && c.Server.Mode != "standalone" || p.Mode != "proxy" {
		why := "needs server.mode = vault or standalone"
		if p.Mode != "proxy" {
			why = "needs mode = proxy"
		}
		for _, k := range keys {
			if strings.TrimSpace(k.v) != "" {
				rep.errorf(path+"."+k.key, "%s", why)
			}
		}
		return
	}
	if own {
		if d, _, err := parseInactive(p.InactiveAfter); err != nil {
			rep.errorf(path+".inactive_after", "%v", err)
			return
		} else if d != 0 {
			checkInactiveLimit(rep, path+".inactive_after", d)
		}
		checkInactiveWarning(rep, path+".inactive_warning", p.InactiveWarning)
		oneOf(rep, path+".inactive_restore", p.InactiveRestore, "", InactiveRestoreSelf, InactiveRestoreAdmin)
	}
	if c == nil {
		// The section alone: the rule in force needs [vault.policy].
		return
	}
	after, warning := p.AppInactive(&c.Vault.Policy)
	if after == 0 {
		return
	}
	if own && warning >= after {
		rep.errorf(path+".inactive_warning", "the warning in force (%s) must be shorter than the limit in force (%s)", warning, after)
	}
	if p.Cache.Mode != "replica" {
		rep.errorf(path+".inactive_after", "the limit in force (%s) needs cache.mode = replica: the copy lists who has access; set \"off\" to keep this application out of the rule", after)
	}
}

// CheckInactive checks the keys of the lock for inactivity as aldap check
// does, [vault.policy] and every profile: the values the console keeps
// pass the same checks. The errors are joined, one per line.
func (c *Config) CheckInactive() error {
	rep := &Report{}
	validateInactivePolicy("vault.policy", &c.Vault.Policy, rep)
	names := make([]string, 0, len(c.Profiles))
	for name := range c.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		validateProfileInactive("profile."+name, c.Profiles[name], c, rep)
	}
	if rep.OK() {
		return nil
	}
	return rep
}

// InactiveWarningText writes a warning period in seconds as the key
// inactive_warning takes it: 0 is "off".
func InactiveWarningText(s int64) string {
	if s <= 0 {
		return InactiveOff
	}
	return (time.Duration(s) * time.Second).String()
}
