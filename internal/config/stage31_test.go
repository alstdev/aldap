package config

import (
	"strings"
	"testing"
	"time"
)

// TestValidate_OwnPosixGroup covers TESTING.md 209 in aldap check: in
// server.mode = standalone a posixGroup with one group of the own directory
// takes its number, so gid_number is an error there; every other
// posixGroup, and every posixGroup outside standalone, needs gid_number.
func TestValidate_OwnPosixGroup(t *testing.T) {
	t.Parallel()
	group := func(keys string) string {
		return "[profile.app.groups.linux]\nobjectclass = \"posixGroup\"\n" + keys
	}
	const one = "[profile.app.groups.linux.members]\nad_groups = [\"cn=team,ou=groups,dc=example,dc=org\"]\n"
	const two = "[profile.app.groups.linux.members]\nad_groups = [\"cn=team,ou=groups,dc=example,dc=org\", \"cn=staff,ou=groups,dc=example,dc=org\"]\n"
	own := standaloneTOML + ownProfileTOML
	tests := []struct {
		name, body, path, msg string // msg "" = valid
	}{
		{"own_group", own + group("") + one, "", ""},
		{"own_group_with_gid", own + group("gid_number = 10001\n") + one, "profile.app.groups.linux.gid_number", "not allowed: the group takes the gidNumber"},
		{"own_group_posix_off", standaloneTOML + "[directory.posix]\nenabled = false\n" + ownProfileTOML + group("") + one, "profile.app.groups.linux.objectclass", "needs [directory.posix] enabled = true"},
		{"own_group_outside", own + group("") + "[profile.app.groups.linux.members]\nad_groups = [\"cn=team,ou=groups,dc=example,dc=net\"]\n", "profile.app.groups.linux.members.ad_groups", "must lie under directory.local.base_dn"},
		{"own_two_groups_no_gid", own + group("") + two, "profile.app.groups.linux.gid_number", "required for objectclass = posixGroup"},
		{"own_two_groups_gid", own + group("gid_number = 5000\n") + two, "", ""},
		{"own_no_groups_no_gid", own + group(""), "profile.app.groups.linux.gid_number", "required for objectclass = posixGroup"},
		{"proxy_one_group_no_gid", minimalTOML + group("") + "[profile.app.groups.linux.members]\nad_groups = [\"CN=team,DC=example,DC=org\"]\n", "profile.app.groups.linux.gid_number", "required for objectclass = posixGroup"},
		{"proxy_one_group_gid", minimalTOML + group("gid_number = 5000\n") + "[profile.app.groups.linux.members]\nad_groups = [\"CN=team,DC=example,DC=org\"]\n", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			if tt.msg == "" {
				if !rep.OK() {
					t.Fatalf("want valid, got %v", rep.Errors)
				}
				return
			}
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
}

// TestValidate_DisabledFilter covers TESTING.md 210 in aldap check:
// disabled_filter only for kind = generic, a valid filter; a generic
// upstream without it warns while a store keeps own passwords.
func TestValidate_DisabledFilter(t *testing.T) {
	t.Parallel()
	generic := func(body, keys string) string {
		return strings.Replace(body, "[upstream.ad-main]\n", "[upstream.ad-main]\nkind = \"generic\"\n"+keys, 1)
	}
	const warnPath = "upstream.ad-main.disabled_filter"
	tests := []struct {
		name, body string
		errMsg     string // "" = no error at warnPath
		warn       bool
	}{
		{"ad_with_filter", strings.Replace(minimalTOML, "[upstream.ad-main]\n", "[upstream.ad-main]\ndisabled_filter = \"(nsAccountLock=TRUE)\"\n", 1), "only for kind = generic", false},
		{"generic_bad_filter", generic(minimalTOML, "disabled_filter = \"(nsAccountLock=TRUE\"\n"), "filter", false},
		{"generic_proxy_no_filter", generic(minimalTOML, ""), "", false},
		{"generic_vault_no_filter", generic(vaultLocal(""), ""), "", true},
		{"generic_vault_filter", generic(vaultLocal(""), "disabled_filter = \"(|(nsAccountLock=TRUE)(pwdAccountLockedTime=*))\"\n"), "", false},
		{"ad_vault", vaultLocal(""), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			switch {
			case tt.errMsg != "" && !hasIssue(rep.Errors, warnPath, tt.errMsg):
				t.Errorf("want error containing %q at %s; got %v", tt.errMsg, warnPath, rep.Errors)
			case tt.errMsg == "" && hasIssue(rep.Errors, warnPath, ""):
				t.Errorf("unexpected error at %s: %v", warnPath, rep.Errors)
			}
			if got := hasIssue(rep.Warnings, warnPath, "empty: ALDAP does not know"); got != tt.warn {
				t.Errorf("warning at %s = %v, want %v (%v)", warnPath, got, tt.warn, rep.Warnings)
			}
		})
	}
}

// TestValidate_StoreBackup covers TESTING.md 212 in aldap check: the bounds
// of [store.backup], a directory of its own outside the store, a store to
// copy, and a warning in standalone while the copies are off.
func TestValidate_StoreBackup(t *testing.T) {
	t.Parallel()
	backup := func(keys string) string { return "[store.backup]\n" + keys }
	const dir = "dir = \"/var/backups/aldap\"\n"
	tests := []struct {
		name, body, path, msg string // msg "" = valid
		warn                  bool   // standalone warning without copies
	}{
		{"standalone_off", standaloneTOML, "", "", true},
		{"standalone_on", standaloneTOML + backup(dir), "", "", false},
		{"bounds_ok", standaloneTOML + backup(dir+"every = \"1h\"\nkeep = 365\n"), "", "", false},
		{"every_short", standaloneTOML + backup(dir+"every = \"59m\"\n"), "store.backup.every", "must be at least 1h", false},
		{"keep_zero", standaloneTOML + backup(dir+"keep = 0\n"), "store.backup.keep", "between 1 and 365", false},
		{"keep_big", standaloneTOML + backup(dir+"keep = 366\n"), "store.backup.keep", "between 1 and 365", false},
		{"relative", standaloneTOML + backup("dir = \"backups\"\n"), "store.backup.dir", "absolute path", false},
		{"same_as_store", standaloneTOML + backup("dir = \"/var/lib/aldap/store\"\n"), "store.backup.dir", "outside the store directory", false},
		{"inside_store", standaloneTOML + backup("dir = \"/var/lib/aldap/store/copies\"\n"), "store.backup.dir", "outside the store directory", false},
		{"holds_store", standaloneTOML + backup("dir = \"/var/lib/aldap\"\n"), "store.backup.dir", "outside the store directory", false},
		{"no_store", minimalTOML + backup(dir), "store.backup.dir", "needs a store", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			if got := hasIssue(rep.Warnings, "store.backup.dir", "no scheduled copies"); got != tt.warn {
				t.Errorf("warning = %v, want %v (%v)", got, tt.warn, rep.Warnings)
			}
			if tt.msg == "" {
				if !rep.OK() {
					t.Fatalf("want valid, got %v", rep.Errors)
				}
				return
			}
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
	c := mustLoad(t, standaloneTOML)
	if b := c.Store.Backup; b.Every.D() != 24*time.Hour || b.Keep != 14 || b.Enabled() {
		t.Fatalf("defaults = %+v", b)
	}
}

// TestValidate_OnServiceRefusal covers the configuration of TESTING.md
// 243: use_copy is valid only in server.mode = vault and, in a profile,
// with auth = local; wherever it is set it is a warning; the profile
// value overrides [directory] both ways.
func TestValidate_OnServiceRefusal(t *testing.T) {
	t.Parallel()
	const vault = "[server]\nmode = \"vault\"\n[vault.policy]\nbreached_check = \"off\"\n" + testStore
	local := func(keys string) string {
		return withProfile("auth = \"local\"\n"+keys) + "[profile.app.cache]\nmode = \"replica\"\n"
	}
	const global = "[directory]\non_service_refusal = \"use_copy\"\n"
	tests := []struct {
		name, body, path, msg string // msg "" = valid
		warn                  string // the key of the use_copy warning, "" = none
		useCopy               bool   // the effective value for profile.app
	}{
		{"default_stop", vault + local(""), "", "", "", false},
		{"global_use_copy", vault + global + local(""), "", "", "directory.on_service_refusal", true},
		{"profile_use_copy", vault + local("on_service_refusal = \"use_copy\"\n"), "", "", "profile.app.on_service_refusal", true},
		{"profile_stop_over_global", vault + global + local("on_service_refusal = \"stop\"\n"), "", "", "directory.on_service_refusal", false},
		{"global_upstream_profile", vault + global + minimalTOML, "", "", "directory.on_service_refusal", false},
		{"proxy_global", global + minimalTOML, "directory.on_service_refusal", "server.mode = vault", "", false},
		{"proxy_profile", withProfile("on_service_refusal = \"use_copy\"\n"), "profile.app.on_service_refusal", "server.mode = vault", "", false},
		{"proxy_profile_stop", withProfile("on_service_refusal = \"stop\"\n"), "", "", "", false},
		{"upstream_profile", vault + withProfile("on_service_refusal = \"use_copy\"\n"), "profile.app.on_service_refusal", "auth = local", "", false},
		{"bad_value", vault + "[directory]\non_service_refusal = \"allow\"\n" + local(""), "directory.on_service_refusal", "is not one of", "", false},
		{"bad_profile_value", vault + local("on_service_refusal = \"copy\"\n"), "profile.app.on_service_refusal", "is not one of", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := mustLoad(t, tt.body)
			rep := validate(c)
			for _, key := range []string{"directory.on_service_refusal", "profile.app.on_service_refusal"} {
				if got := hasIssue(rep.Warnings, key, "use_copy"); got != (key == tt.warn) {
					t.Errorf("warning at %s = %v (%v)", key, got, rep.Warnings)
				}
			}
			if got := c.UseCopyOnRefusal(c.Profiles["app"]); got != tt.useCopy {
				t.Errorf("UseCopyOnRefusal = %v, want %v", got, tt.useCopy)
			}
			if tt.msg == "" {
				if !rep.OK() {
					t.Fatalf("want valid, got %v", rep.Errors)
				}
				return
			}
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
	if c := mustLoad(t, minimalTOML); c.Directory.OnServiceRefusal != OnServiceRefusalStop {
		t.Fatalf("default = %q", c.Directory.OnServiceRefusal)
	}
}

// TestValidate_IncludeDisabled covers TESTING.md 225 for the
// configuration: include_disabled of a profile needs the vault mode, and
// wherever it is true, aldap check warns (SPEC §32.3).
func TestValidate_IncludeDisabled(t *testing.T) {
	t.Parallel()
	const vault = "[server]\nmode = \"vault\"\n[vault.policy]\nbreached_check = \"off\"\n" + testStore
	tests := []struct {
		name, body, err, warn string // err, warn: the key, "" = none
	}{
		{"default", vault + minimalTOML, "", ""},
		{"vault_profile", vault + withProfile("include_disabled = true\n"), "", "profile.app.include_disabled"},
		{"proxy_profile", withProfile("include_disabled = true\n"), "profile.app.include_disabled", ""},
		{"admin_selection", vault + minimalTOML + "[web.admin]\ninclude_disabled = true\n", "", "web.admin.include_disabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			for _, key := range []string{"profile.app.include_disabled", "web.admin.include_disabled"} {
				if got := hasIssue(rep.Warnings, key, "disabled in the directory"); got != (key == tt.warn) {
					t.Errorf("warning at %s = %v (%v)", key, got, rep.Warnings)
				}
				if got := hasIssue(rep.Errors, key, "server.mode = vault"); got != (key == tt.err) {
					t.Errorf("error at %s = %v (%v)", key, got, rep.Errors)
				}
			}
		})
	}
	if c := mustLoad(t, minimalTOML); c.Profiles["app"].IncludeDisabled || c.Web.Admin.IncludeDisabled {
		t.Fatal("include_disabled is true by default")
	}
	// The default filter of an Active Directory profile leaves out the
	// disabled accounts, unless the profile keeps them; a filter set in the
	// file stays as it is.
	const vaultAD = "[server]\nmode = \"vault\"\n" + testStore
	for _, tc := range []struct{ name, body, want string }{
		{"default", vaultAD + minimalTOML, DefaultADFilter},
		{"include_disabled", vaultAD + withProfile("include_disabled = true\n"), DefaultADPersonFilter},
		{"own_filter", vaultAD + withProfile("include_disabled = true\nfilter = \"(objectClass=user)\"\n"), "(objectClass=user)"},
	} {
		if got := mustLoad(t, tc.body).Profiles["app"].Filter; got != tc.want {
			t.Errorf("%s: filter %q, want %q", tc.name, got, tc.want)
		}
	}
}
