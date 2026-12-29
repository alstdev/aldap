package config

import (
	"strings"
	"testing"
)

// TestStuffing_Keys: the thresholds of refused pairs have their defaults and
// their bounds.
func TestStuffing_Keys(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, text, path, want string
	}{
		{"no failures", "min_failures = 0", "ids.stuffing.min_failures", "at least 1"},
		{"negative failures", "min_failures = -1", "ids.stuffing.min_failures", "at least 1"},
		{"no share", "min_failure_percent = 0", "ids.stuffing.min_failure_percent", "1..100"},
		{"more than all", "min_failure_percent = 101", "ids.stuffing.min_failure_percent", "1..100"},
		{"the lowest", "min_failures = 1\nmin_failure_percent = 1", "", ""},
		{"the highest share", "min_failures = 1000\nmin_failure_percent = 100", "", ""},
		{"a detector that is off", "enabled = false\nmin_failures = 0\nmin_failure_percent = 0", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, "[ids.stuffing]\n"+tt.text+"\n"+minimalTOML))
			found := false
			for _, e := range rep.Errors {
				switch {
				case !strings.HasPrefix(e.Path, "ids."):
				case e.Path == tt.path && strings.Contains(e.Msg, tt.want):
					found = true
				default:
					t.Errorf("unexpected: %s", e)
				}
			}
			if tt.path != "" && !found {
				t.Errorf("%s is not refused", tt.path)
			}
		})
	}
	if s := Default().Intrusion.Stuffing; s.MinPairs != 20 || s.MinFailures != 5 || s.MinFailurePercent != 30 {
		t.Errorf("defaults: %+v", s)
	}
}
