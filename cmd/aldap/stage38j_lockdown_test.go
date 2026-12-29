package main

import (
	"testing"

	"aldap/internal/config"
)

// TestLockdownAuto is TESTING.md 646 in the core: the notice tells that an
// attack closes the sign-in only where it does, so not while no application
// has limits.
func TestLockdownAuto(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		name     string
		auto     bool
		limits   bool
		profiles []*bool
		want     bool
	}{
		{"switched off", false, true, []*bool{nil}, false},
		{"on, with limits", true, true, []*bool{nil}, true},
		{"on, without limits", true, false, []*bool{nil}, false},
		{"on, without limits in every application", true, true, []*bool{&off, &off}, false},
		{"on, with limits in one application", true, false, []*bool{&off, &on}, true},
		{"on, without applications", true, true, nil, false},
	} {
		cfg := config.Default()
		cfg.Ratelimit.Lockdown.Auto, cfg.Ratelimit.Enabled = tc.auto, tc.limits
		cfg.Profiles = map[string]*config.Profile{}
		for i, enabled := range tc.profiles {
			p := &config.Profile{}
			p.Ratelimit.Enabled = enabled
			cfg.Profiles[string(rune('a'+i))] = p
		}
		if got := lockdownAuto(cfg); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
