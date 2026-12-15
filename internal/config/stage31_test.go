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
