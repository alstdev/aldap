package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	portalClient = "\n[[web.client]]\nname = \"page\"\nrole = \"portal\"\ntoken = \"0123456789abcdef0123456789abcdef\"\nallow_cidrs = [\"192.0.2.0/24\"]\n"
	replicaCopy  = "[profile.app.cache]\nmode = \"replica\"\n"
)

// directoryCode is a configuration whose profile "app" checks a 2FA code
// before the password of the directory; keys are added to the profile.
func directoryCode(server, keys string) string {
	return server + withProfile("second_factor = \"totp\"\n"+keys) + replicaCopy + portalClient
}

// TestValidate_DirectoryCode covers TESTING 297: second_factor = totp with
// auth = upstream needs the store, a copy of the directory and the user
// page; nothing derived from the password may be kept.
func TestValidate_DirectoryCode(t *testing.T) {
	t.Parallel()
	vaultMode := testVaultMode + "[vault.policy]\nbreached_check = \"off\"\n"
	tests := []struct {
		name string
		body string
		path string // of the expected error; "" = none for these keys
		msg  string
	}{
		{"proxy", directoryCode(testStore, ""), "", ""},
		{"vault", directoryCode(vaultMode, ""), "", ""},
		{"no_store", directoryCode("", ""), "profile.app.second_factor", "needs [store]"},
		{"no_store_page", directoryCode("", ""), "web.client[0].role", "in proxy it needs [store]"},
		{"no_copy", testStore + withProfile("second_factor = \"totp\"\n") + portalClient, "profile.app.second_factor", "add cache.mode = \"replica\""},
		{"ttl_cache", testStore + withProfile("second_factor = \"totp\"\n") + "[profile.app.cache]\nmode = \"ttl\"\n" + portalClient, "profile.app.second_factor", "add cache.mode = \"replica\""},
		{"vault_no_copy", vaultMode + withProfile("second_factor = \"totp\"\n") + portalClient, "profile.app.second_factor", "add cache.mode = \"replica\""},
		{"reuse_window", directoryCode(testStore, "totp_reuse_window = \"1h\"\n"), "profile.app.totp_reuse_window", "must be 0s with auth = upstream"},
		{"vault_reuse_window", directoryCode(vaultMode, "totp_reuse_window = \"1h\"\n"), "profile.app.totp_reuse_window", "must be 0s with auth = upstream"},
		{"no_page", testStore + withProfile("second_factor = \"totp\"\n") + replicaCopy, "web.client", "people connect 2FA on the user page"},
		{"page_without_code", testStore + withProfile("") + replicaCopy + portalClient, "web.client[0].role", "in proxy it needs [store]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := Validator{}.Validate(mustLoad(t, tt.body))
			if tt.path != "" {
				if !hasIssue(rep.Errors, tt.path, tt.msg) {
					t.Errorf("want error %q at %s; got %v", tt.msg, tt.path, rep.Errors)
				}
				return
			}
			for _, e := range rep.Errors {
				if strings.HasPrefix(e.Path, "profile.app.") || strings.HasPrefix(e.Path, "web.client") {
					t.Errorf("unexpected error %s", e)
				}
			}
			if !hasIssue(rep.Warnings, "profile.app.second_factor", "a mail client") || !hasIssue(rep.Warnings, "privacy", "publish the notice") {
				t.Errorf("warnings = %v, want the one about repeated sign-ins and the one about the notice", rep.Warnings)
			}
		})
	}
	mock := mustLoad(t, directoryCode(testStore, ""))
	mock.Profiles["app"].Mode = "mock"
	if rep := (Validator{}).Validate(mock); !hasIssue(rep.Errors, "profile.app.second_factor", "needs mode = proxy") {
		t.Errorf("mock profile: %v", rep.Errors)
	}
}

// TestConfig_DirectoryCodes: only a profile whose passwords the directory
// checks counts, and only with a store.
func TestConfig_DirectoryCodes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		body string
		want bool
		// section: the personal data section works (SPEC §27.1).
		section bool
	}{
		{"code before the directory", directoryCode(testStore, ""), true, true},
		{"without a store", directoryCode("", ""), false, false},
		{"without second_factor", testStore + withProfile(""), false, false},
		{"own passwords", vaultLocal("second_factor = \"totp\"\n"), false, true},
		{"vault without second_factor", vaultLocal(""), false, true},
		{"standalone", standaloneTOML, false, true},
	} {
		c := mustLoad(t, tt.body)
		if got := c.DirectoryCodes(); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
		if got := c.PrivacySection(); got != tt.section {
			t.Errorf("%s: the personal data section %v, want %v", tt.name, got, tt.section)
		}
	}
}

// TestValidate_ProxyPrivacy: in proxy the keys of [privacy] are accepted
// with a profile that checks a code, and checked as elsewhere.
func TestValidate_ProxyPrivacy(t *testing.T) {
	t.Parallel()
	valid := directoryCode(testStore, "") + "[privacy]\ncontroller_name = \"Example Org\"\ngrace_days = 7\nmass_guard = 5\n"
	for _, e := range (Validator{}).Validate(mustLoad(t, valid)).Errors {
		if strings.HasPrefix(e.Path, "privacy") {
			t.Errorf("unexpected error %s", e)
		}
	}
	if rep := (Validator{}).Validate(mustLoad(t, directoryCode(testStore, "")+"[privacy]\ngrace_days = 6\n")); !hasIssue(rep.Errors, "privacy.grace_days", "must be between 7 and 90") {
		t.Errorf("a grace period under the least: %v", rep.Errors)
	}
}

// TestValidate_SelfEnroll covers the configuration part of TESTING 305:
// the window in which people connect 2FA themselves needs its networks,
// never every address, and a profile that checks a code; while it is open
// it is a warning, one more without a channel that tells of each app.
func TestValidate_SelfEnroll(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	window := func(until, cidrs string) string {
		return directoryCode(testStore, "") + "[web.portal]\nself_enroll_until = \"" + until + "\"\nself_enroll_cidrs = [" + cidrs + "]\n"
	}
	const (
		later   = "2027-01-15T00:00:00Z"
		network = `"192.0.2.0/24"`
	)
	channel := func(keys string) string {
		return "[[notify.channel]]\nname = \"ops\"\ntype = \"webhook\"\nurl = \"https://hooks.example.org/x\"\n" + keys
	}
	for _, tt := range []struct {
		name string
		body string
		path string // of the expected error; "" = none
		msg  string
		open bool // the warning about the open window
		mute bool // the warning about no channel
	}{
		{"open", window(later, network), "", "", true, true},
		{"open_with_channel", window(later, network) + channel(""), "", "", true, false},
		{"channel_without_event", window(later, network) + channel("events = [\"upstream_down\"]\n"), "", "", true, true},
		{"channel_above_its_level", window(later, network) + channel("min_level = \"high\"\n"), "", "", true, true},
		{"over", window("2026-12-01T00:00:00Z", network), "", "", false, false},
		{"no_networks", window(later, ""), "web.portal.self_enroll_cidrs", "required with self_enroll_until", true, true},
		{"every_ipv4", window(later, `"0.0.0.0/0"`), "web.portal.self_enroll_cidrs[0]", "matches every address", true, true},
		{"every_ipv6", window(later, network+`, "::/0"`), "web.portal.self_enroll_cidrs[1]", "matches every address", true, true},
		{"not_a_network", window(later, `"office"`), "web.portal.self_enroll_cidrs[0]", "is not an IP address or CIDR", true, true},
		{"not_a_time", window("tomorrow", network), KeySelfEnrollUntil, "RFC 3339", false, false},
		{"no_code", testStore + withProfile("") + "[web.portal]\nself_enroll_until = \"" + later + "\"\nself_enroll_cidrs = [" + network + "]\n",
			KeySelfEnrollUntil, "needs a profile with auth = upstream and second_factor = totp", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := Validator{Now: func() time.Time { return now }}.Validate(mustLoad(t, tt.body))
			if tt.path != "" && !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
			for _, e := range rep.Errors {
				if tt.path == "" && strings.HasPrefix(e.Path, "web.portal") {
					t.Errorf("unexpected error %s", e)
				}
			}
			if got := hasIssue(rep.Warnings, KeySelfEnrollUntil, "keep the window short"); got != tt.open {
				t.Errorf("warning about the window: %v, want %v (%v)", got, tt.open, rep.Warnings)
			}
			if got := hasIssue(rep.Warnings, "notify.channel", "totp_self_enrolled"); got != tt.mute {
				t.Errorf("warning about the channels: %v, want %v (%v)", got, tt.mute, rep.Warnings)
			}
		})
	}
}

// TestWebPortal_SelfEnroll: the window ends at its moment and is open to
// its networks only; without one it is closed to everybody.
func TestWebPortal_SelfEnroll(t *testing.T) {
	t.Parallel()
	end := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	w := WebPortal{SelfEnrollUntil: "2027-01-15T02:00:00+02:00", SelfEnrollCIDRs: []string{"192.0.2.0/25", "203.0.113.7"}}
	if !w.SelfEnrollEnd().Equal(end) || !w.SelfEnrollOpen(end.Add(-time.Second)) || w.SelfEnrollOpen(end) {
		t.Errorf("the end: %s", w.SelfEnrollEnd())
	}
	for addr, want := range map[string]bool{"192.0.2.9": true, "::ffff:192.0.2.9": true, "192.0.2.200": false, "203.0.113.7": true, "203.0.113.8": false, "2001:db8::1": false} {
		if got := w.SelfEnrollFrom(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
	if w.SelfEnrollFrom(netip.Addr{}) {
		t.Error("the window is open to an unknown address")
	}
	var none WebPortal
	if none.SelfEnrollOpen(end) || none.SelfEnrollOpen(time.Time{}) || none.SelfEnrollFrom(netip.MustParseAddr("192.0.2.9")) {
		t.Error("a window without its keys is open")
	}
}
