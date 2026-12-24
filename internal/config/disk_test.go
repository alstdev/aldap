package config

import "testing"

// TestDiskFreeWarnPercent covers the limits of the key (SPEC §42.2).
func TestDiskFreeWarnPercent(t *testing.T) {
	t.Parallel()
	const key = "server.disk_free_warn_percent"
	for value, ok := range map[string]bool{"0": false, "1": true, "50": true, "51": false, "-1": false} {
		rep := validate(mustLoad(t, "[server]\ndisk_free_warn_percent = "+value+"\n"+minimalTOML))
		if hasIssue(rep.Errors, key, "1 to 50") == ok {
			t.Errorf("%s: %v", value, rep.Errors)
		}
	}
	if got := mustLoad(t, minimalTOML).Server.DiskFreeWarnPercent; got != 10 {
		t.Errorf("the default is %d, want 10", got)
	}
}
