package config

import (
	"sort"
	"time"
)

// DirectoryLockoutWarn is the value of account_directory.max_failures
// from which aldap check warns: the common lockout threshold of a
// directory is 5, and ALDAP must lock before it (SPEC §38.1, G-05).
const DirectoryLockoutWarn = 5

// lockScopeKeys are the keys whose meaning changed with the lock scope
// per application (SPEC §38.4).
var lockScopeKeys = []string{"ratelimit.account.max_failures"}

// lockScopeNewTables are the sections added with it.
var lockScopeNewTables = []string{"ratelimit.account_total", "ratelimit.account_directory"}

// explainLockScope tells once that a value kept from an older file now
// counts in one application (SPEC §38.4): while the file sets one of the
// changed keys and none of the new sections. Setting any key of a new
// section ends the explanation; it works without the store.
func explainLockScope(c *Config, rep *Report) {
	for _, t := range lockScopeNewTables {
		for _, k := range []string{t, t + ".max_failures", t + ".window", t + ".lock_duration"} {
			if c.Origin(k) != "" {
				return
			}
		}
	}
	var paths []string
	for _, k := range lockScopeKeys {
		if c.Origin(k) == OriginFile {
			paths = append(paths, k)
		}
	}
	for name, p := range c.Profiles {
		for _, k := range lockScopeKeys {
			if p.Origin(k) == OriginFile {
				paths = append(paths, "profile."+name+"."+k)
			}
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		rep.warnf(path, "now counts wrong passwords in one application only and locks sign-in to that application; "+
			"ratelimit.account_total.* (default 10 in 10m) locks everywhere and ratelimit.account_directory.* (default 4 in 10m) locks the auth = upstream profiles; "+
			"set either section to confirm and silence this note (CHANGELOG 0.57.0)")
	}
}

// MaxWindow is the longest failure window of the limits: the sweep keeps
// failures that long.
func (r Ratelimit) MaxWindow() time.Duration {
	out := r.IP.Window.D()
	for _, w := range []Duration{r.Account.Window, r.AccountTotal.Window, r.AccountDirectory.Window} {
		if w.D() > out {
			out = w.D()
		}
	}
	return out
}
