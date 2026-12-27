package config

import (
	"slices"
	"testing"
)

// TestLogIssues is TESTING.md 590 and 595 for aldap check: with a store a
// term below a year and events that go to no other system are warnings, never
// errors; proxy without a store has neither (SPEC §47.6).
func TestLogIssues(t *testing.T) {
	const (
		kept   = "\n" + testStore
		term   = "\n[privacy]\nsignin_history_days = "
		syslog = "\n[events.syslog]\nenabled = true\nnetwork = \"tls\"\naddress = \"siem.example.org:6514\"\n"
		hook   = "\n[[events.webhook]]\nurl = \"https://siem.example.org/in\"\n"
	)
	for name, tc := range map[string]struct {
		body string
		want []string
	}{
		"proxy without a store":  {"", nil},
		"the default":            {kept, []string{KeyEventsSyslog}},
		"syslog":                 {kept + syslog, nil},
		"webhook":                {kept + hook, nil},
		"364 days":               {kept + syslog + term + "364\n", []string{KeySigninHistoryDays}},
		"365 days":               {kept + syslog + term + "365\n", nil},
		"nothing kept":           {kept + syslog + term + "0\n", []string{KeySigninHistoryDays}},
		"short and not received": {kept + term + "90\n", []string{KeyEventsSyslog, KeySigninHistoryDays}},
	} {
		t.Run(name, func(t *testing.T) {
			rep := validate(mustLoad(t, minimalTOML+tc.body))
			var got []string
			for _, w := range rep.Warnings {
				if w.OfLogs() {
					got = append(got, w.Path)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("warnings of %q, want %q", got, tc.want)
			}
			if slices.ContainsFunc(rep.Errors, Issue.OfLogs) {
				t.Errorf("errors: %v", rep.Errors)
			}
		})
	}
}
