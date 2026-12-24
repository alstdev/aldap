package config

import (
	"errors"
	"strings"
	"testing"
)

// TestLockScope_Defaults: the counters of SPEC §38.1 have their defaults.
func TestLockScope_Defaults(t *testing.T) {
	t.Parallel()
	r := Default().Ratelimit
	if r.Account.MaxFailures != 3 || r.AccountTotal.MaxFailures != 10 || r.AccountDirectory.MaxFailures != 4 {
		t.Fatalf("defaults: account %d, total %d, directory %d", r.Account.MaxFailures, r.AccountTotal.MaxFailures, r.AccountDirectory.MaxFailures)
	}
	for name, d := range map[string]Duration{"total window": r.AccountTotal.Window, "total lock": r.AccountTotal.LockDuration,
		"directory window": r.AccountDirectory.Window, "directory lock": r.AccountDirectory.LockDuration} {
		if d.D().Minutes() < 10 {
			t.Errorf("%s = %s", name, d)
		}
	}
	if r.AccountDirectory.LockDuration.D().Minutes() <= 30 {
		t.Errorf("account_directory.lock_duration %s is not longer than the lockout observation window of the directory (30m)", r.AccountDirectory.LockDuration)
	}
	if r.AccountDirectory.MaxFailures >= DirectoryLockoutWarn {
		t.Errorf("default account_directory.max_failures %d reaches the warning", r.AccountDirectory.MaxFailures)
	}
}

// TestLockScope_GlobalOnly: account_total and account_directory cannot be
// set per profile (SPEC §38.1): an unknown key is an error.
func TestLockScope_GlobalOnly(t *testing.T) {
	t.Parallel()
	for _, sec := range []string{"account_total", "account_directory"} {
		t.Run(sec, func(t *testing.T) {
			t.Parallel()
			_, err := loadString(t, "[profile.p]\nlisten = [\":1\"]\n[profile.p.ratelimit."+sec+"]\nmax_failures = 6\n")
			if !errors.Is(err, ErrUnknownKey) {
				t.Fatalf("want ErrUnknownKey, got %v", err)
			}
		})
	}
}

// TestLockScope_Explained: a file that sets the changed key and no new
// section gets the explanation once per key; any new key silences it; a
// file without the old keys never sees it (SPEC §38.4).
func TestLockScope_Explained(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, body string
		want       []string
	}{
		{"none", "", nil},
		{"global", "[ratelimit.account]\nmax_failures = 3\n", []string{"ratelimit.account.max_failures"}},
		{"profile", "[profile.p]\nlisten = [\":1\"]\n[profile.p.ratelimit.account]\nmax_failures = 2\n", []string{"profile.p.ratelimit.account.max_failures"}},
		{"window only", "[ratelimit.account]\nwindow = \"5m\"\n", nil},
		{"silenced by total", "[ratelimit.account]\nmax_failures = 3\n[ratelimit.account_total]\nmax_failures = 10\n", nil},
		{"silenced by directory", "[ratelimit.account]\nmax_failures = 3\n[ratelimit.account_directory]\nwindow = \"10m\"\n", nil},
		{"address", "[ratelimit.ip]\nmax_failures = 20\n", []string{"ratelimit.ip.max_failures"}},
		{"address of a profile", "[profile.p]\nlisten = [\":1\"]\n[profile.p.ratelimit.ip]\nmax_failures = 50\n", []string{"profile.p.ratelimit.ip.max_failures"}},
		{"both", "[ratelimit.ip]\nmax_failures = 20\n[ratelimit.account]\nmax_failures = 3\n", []string{"ratelimit.account.max_failures", "ratelimit.ip.max_failures"}},
		{"address silenced", "[ratelimit.ip]\nmax_failures = 20\n[ratelimit.account_total]\nmax_failures = 10\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			var got []string
			for _, w := range rep.Warnings {
				if strings.Contains(w.Msg, "one application only") || strings.Contains(w.Msg, "in that application only") {
					got = append(got, w.Path)
				}
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("explained at %v, want %v", got, tt.want)
			}
		})
	}
}

// TestLockScope_NoAccountLockoutWarning: the lockout warning left
// account.max_failures for account_directory.max_failures (SPEC §38.1).
func TestLockScope_NoAccountLockoutWarning(t *testing.T) {
	t.Parallel()
	rep := validate(mustLoad(t, "[ratelimit.account]\nmax_failures = 6\n[ratelimit.account_directory]\nmax_failures = 4\n"))
	for _, w := range rep.Warnings {
		if strings.Contains(w.Msg, "lockout") {
			t.Errorf("unexpected lockout warning: %v", w)
		}
	}
	rep = validate(mustLoad(t, "[ratelimit.account_directory]\nmax_failures = 4\n"))
	if len(rep.Errors) != 0 {
		t.Errorf("errors: %v", rep.Errors)
	}
}

// TestLockScope_DirectoryReset: a window or a lock of account_directory
// shorter than the counter of the directory is reported; the defaults
// outlast it (SPEC §38.1).
func TestLockScope_DirectoryReset(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		"": "",
		"[ratelimit.account_directory]\nwindow = \"30m\"\nlock_duration = \"30m\"\n": "",
		"[ratelimit.account_directory]\nwindow = \"29m\"\n":                          "ratelimit.account_directory.window",
		"[ratelimit.account_directory]\nlock_duration = \"15m\"\n":                   "ratelimit.account_directory.lock_duration",
	} {
		rep := validate(mustLoad(t, body))
		var got []string
		for _, w := range rep.Warnings {
			if strings.Contains(w.Msg, "keeps counting wrong passwords") {
				got = append(got, w.Path)
			}
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%q: reported at %v, want %q", body, got, want)
		}
	}
}

// TestLockScope_PageAddress: the address limit of the pages has a key of
// its own, for the whole server only (SPEC §42.6).
func TestLockScope_PageAddress(t *testing.T) {
	t.Parallel()
	const key = "ratelimit.ip.web_max_failures"
	if ip := Default().Ratelimit.IP; ip.WebMaxFailures != 20 || ip.MaxFailures != 100 {
		t.Errorf("defaults: %+v", ip)
	}
	issue := func(list []Issue) bool {
		for _, i := range list {
			if i.Path == key {
				return true
			}
		}
		return false
	}
	for body, want := range map[string]struct{ failed, warned bool }{
		"": {},
		"[ratelimit.ip]\nweb_max_failures = 100\n":                   {},
		"[ratelimit.ip]\nweb_max_failures = 0\n":                     {failed: true},
		"[ratelimit.ip]\nweb_max_failures = 101\n":                   {warned: true},
		"[ratelimit.ip]\nmax_failures = 10\n":                        {warned: true},
		"[ratelimit.ip]\nmax_failures = 10\nweb_max_failures = 10\n": {},
	} {
		rep := validate(mustLoad(t, body))
		if failed, warned := issue(rep.Errors), issue(rep.Warnings); failed != want.failed || warned != want.warned {
			t.Errorf("%q: error %v, warning %v, want %+v", body, failed, warned, want)
		}
	}
	if _, err := loadString(t, "[profile.p]\nlisten = [\":1\"]\n[profile.p.ratelimit.ip]\nweb_max_failures = 6\n"); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("a profile sets it: %v", err)
	}
}
