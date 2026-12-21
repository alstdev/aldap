package config

import (
	"strings"
	"testing"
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
	}{
		{"code before the directory", directoryCode(testStore, ""), true},
		{"without a store", directoryCode("", ""), false},
		{"without second_factor", testStore + withProfile(""), false},
		{"own passwords", vaultLocal("second_factor = \"totp\"\n"), false},
	} {
		if got := mustLoad(t, tt.body).DirectoryCodes(); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}
