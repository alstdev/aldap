package main

// This file: what the console and the CLI show about the profiles that ask
// for a 2FA code (SPEC §35.1): who has not connected 2FA yet, and an
// application that repeats a sign-in with a used code.

import (
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/upstream"
)

// repeatWindow is how soon after a sign-in a refused repeat of its code
// from the same address is one of an application that kept the password.
const repeatWindow = 10 * time.Minute

// asksCode reports whether a profile asks people for a second factor,
// which needs 2FA connected: a code, or the confirmation of a sign-in on
// the user page.
func asksCode(p *config.Profile) bool {
	return p != nil && p.Mode == "proxy" && p.AsksSecondFactor()
}

// asksCode reports whether a profile of the configuration does.
func (d *daemon) asksCode() bool {
	for _, p := range d.cfg.Profiles {
		if asksCode(p) {
			return true
		}
	}
	return false
}

// needsCode reports whether one of the profiles asks for a 2FA code.
func (d *daemon) needsCode(profiles []string) bool {
	for _, name := range profiles {
		if asksCode(d.cfg.Profiles[name]) {
			return true
		}
	}
	return false
}

// repeatedCodes tells of an application that repeats a sign-in with a
// used code, as far back as the event buffer reaches; nil: none, or a
// profile that does not check codes before a password of the directory.
func (d *daemon) repeatedCodes(name string) *api.RepeatedCodes {
	if p := d.cfg.Profiles[name]; p == nil || !p.DirectoryCode() || !config.TakesCode(p.SecondFactor) {
		return nil
	}
	return repeatedCodes(name, func(fn func(events.Record) bool) { d.state.bus.Each(0, fn) })
}

// repeatedCodes counts the refusals of a used code that follow a
// successful sign-in of the same person from the same address within
// repeatWindow; each walks the records, oldest first.
func repeatedCodes(profile string, each func(func(events.Record) bool)) *api.RepeatedCodes {
	type client struct{ account, ip string }
	signedIn := map[client]time.Time{}
	people := map[string]bool{}
	var out api.RepeatedCodes
	each(func(r events.Record) bool {
		if r.Profile != profile || r.Account == "" || r.Event != events.BindOK && (r.Event != events.BindFail || r.Reason != string(upstream.ReasonTOTPReplayed)) {
			return true
		}
		at, err := time.Parse(time.RFC3339Nano, r.TS)
		if err != nil {
			return true
		}
		c := client{r.Account, r.ClientIP}
		if r.Event == events.BindOK {
			signedIn[c] = at
			return true
		}
		if ok, seen := signedIn[c]; seen && at.Sub(ok) <= repeatWindow {
			people[r.Account] = true
			out.Refusals++
			out.Last = at.UTC()
		}
		return true
	})
	if out.Refusals == 0 {
		return nil
	}
	out.People = len(people)
	return &out
}
