package config

import (
	"sort"
	"time"
)

// DirectoryLockoutWarn is the value of account_directory.max_failures
// from which aldap check warns: the common lockout threshold of a
// directory is 5, and ALDAP must lock before it (SPEC §38.1, G-05).
const DirectoryLockoutWarn = 5

// DirectoryCounterReset is how long a directory commonly keeps counting
// wrong passwords after the last one (30 minutes): a shorter
// account_directory.window forgets failures the directory still counts.
const DirectoryCounterReset = 30 * time.Minute

// lockScopeNotes are the keys whose meaning changed with the lock scope
// per application and what aldap check tells about each (SPEC §38.4).
var lockScopeNotes = []struct{ key, note string }{
	{"ratelimit.account.max_failures", "now counts wrong passwords in one application only and locks sign-in to that application; " +
		"ratelimit.account_total.* (default 10 in 10m) locks everywhere and ratelimit.account_directory.* (default 4 in 35m) locks the auth = upstream profiles; " +
		"set either section to confirm and silence this note (CHANGELOG 0.57.0)"},
	{"ratelimit.ip.max_failures", "now counts different accounts with a wrong password from one address in one application (default 100) " +
		"and locks the address in that application only; repeated wrong passwords of one account do not lock the address; " +
		"set ratelimit.account_total or ratelimit.account_directory to confirm and silence this note (CHANGELOG 0.58.0)"},
}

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
	type note struct{ path, text string }
	var notes []note
	for _, n := range lockScopeNotes {
		if c.Origin(n.key) == OriginFile {
			notes = append(notes, note{n.key, n.note})
		}
		for name, p := range c.Profiles {
			if p.Origin(n.key) == OriginFile {
				notes = append(notes, note{"profile." + name + "." + n.key, n.note})
			}
		}
	}
	sort.Slice(notes, func(i, j int) bool { return notes[i].path < notes[j].path })
	for _, n := range notes {
		rep.warnf(n.path, "%s", n.text)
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
