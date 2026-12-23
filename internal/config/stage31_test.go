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
			if got := hasIssue(rep.Warnings, warnPath, "empty: Insigno does not know"); got != tt.warn {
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

// TestValidate_UserFields covers TESTING.md 232 in aldap check: the
// attributes of [web.admin] user_fields are attribute names, never a
// password or its hash, each once; one that no copy keeps warns.
func TestValidate_UserFields(t *testing.T) {
	t.Parallel()
	const path = "web.admin.user_fields"
	withFields := func(body, list string) string { return body + "[web.admin]\nuser_fields = " + list + "\n" }
	replica := strings.Replace(minimalTOML, "[profile.app.attrs]", "[profile.app.cache]\nmode = \"replica\"\n[profile.app.attrs]", 1)
	tests := []struct {
		name, body, msg string // msg "" = valid
		warn            string
	}{
		{"default", minimalTOML, "", ""},
		{"kept", withFields(replica, `["mail", "sAMAccountName"]`), "", ""},
		{"not_kept", withFields(replica, `["mail", "telephoneNumber"]`), "", "telephoneNumber is not kept in any directory copy"},
		{"default_not_kept", replica, "", "displayName is not kept in any directory copy"},
		{"no_copies", withFields(minimalTOML, `["telephoneNumber"]`), "", ""},
		{"empty", withFields(minimalTOML, `[]`), "", ""},
		{"bad_name", withFields(minimalTOML, `["mail;binary"]`), "is not an attribute name", ""},
		{"star", withFields(minimalTOML, `["*"]`), "is not an attribute name", ""},
		{"password", withFields(minimalTOML, `["userPassword"]`), "never shown", ""},
		{"nt_hash", withFields(minimalTOML, `["unicodePwd"]`), "never shown", ""},
		{"twice", withFields(minimalTOML, `["mail", "Mail"]`), "listed twice", ""},
		{"too_many", withFields(minimalTOML, `["a1","a2","a3","a4","a5","a6","a7","a8","a9","a10","a11","a12","a13","a14","a15","a16","a17"]`), "at most 16", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			switch {
			case tt.msg == "" && !rep.OK():
				t.Fatalf("want valid, got %v", rep.Errors)
			case tt.msg != "" && !hasIssue(rep.Errors, path, tt.msg):
				t.Fatalf("want error containing %q; got %v", tt.msg, rep.Errors)
			}
			if tt.warn != "" && !hasIssue(rep.Warnings, path, tt.warn) {
				t.Errorf("want warning containing %q; got %v", tt.warn, rep.Warnings)
			}
			if tt.warn == "" && hasIssuePrefix(rep.Warnings, path) {
				t.Errorf("unexpected warning: %v", rep.Warnings)
			}
		})
	}
	if got := mustLoad(t, minimalTOML).Web.Admin.UserFields; strings.Join(got, ",") != "displayName,mail" {
		t.Errorf("default user_fields = %v", got)
	}
}

// TestProfile_TitleAndOrigin covers SPEC §32.9: the title of an
// application is plain text of at most 64 characters, and every key of a
// profile tells whether the file, the environment or the default gave it.
func TestProfile_TitleAndOrigin(t *testing.T) {
	t.Parallel()
	body := strings.Replace(minimalTOML, "[profile.app]\n", "[profile.app]\ntitle = \"Wiki\"\n", 1)
	cfg := mustLoad(t, body, "ALDAP_PROFILE_APP_TRANSPORT=ldap")
	if !validate(cfg).OK() {
		t.Fatalf("invalid: %v", validate(cfg).Errors)
	}
	p := cfg.Profiles["app"]
	if p.Title != "Wiki" {
		t.Errorf("title = %q", p.Title)
	}
	for key, want := range map[string]string{
		"title": OriginFile, "listen": OriginFile, "bases": OriginFile, "attrs.allow": OriginFile, "attrs": OriginFile,
		"transport": OriginEnvironment, "cache.mode": "", "filter": "", "nested_depth": "",
	} {
		if got := p.Origin(key); got != want {
			t.Errorf("origin of %s = %q, want %q", key, got, want)
		}
	}
	for name, title := range map[string]string{
		"long":    strings.Repeat("x", 65),
		"control": "Wiki\\u0007",
		"newline": "Wiki\\nTwo",
	} {
		rep := validate(mustLoad(t, strings.Replace(minimalTOML, "[profile.app]\n", "[profile.app]\ntitle = \""+title+"\"\n", 1)))
		if !hasIssuePrefix(rep.Errors, "profile.app.title") {
			t.Errorf("%s: title %q accepted", name, title)
		}
	}
}

// TestProfile_Settings covers the settings of an application (SPEC
// §32.9): every key the file set with its origin, defaults that are not
// empty, secrets and the trap accounts as ***, the keys of tables and
// arrays of tables by name and index.
func TestProfile_Settings(t *testing.T) {
	t.Parallel()
	body := `[upstream.corp]
servers = ["ldaps://dc1.example.org:636"]
bind_dn = "CN=svc,DC=example,DC=org"
bind_password_file = "/run/secrets/svc"
base_dn = "DC=example,DC=org"

[profile.app]
title = "Wiki"
listen = [":6637"]
upstream = "corp"
virtual_base = "dc=example,dc=org"
filter = "(memberOf=CN=wiki,DC=example,DC=org)"
honeytokens = ["trap.user"]
[[profile.app.sources]]
base = "OU=Staff,DC=example,DC=org"
filter = "(department=Sales)"
[profile.app.attrs]
allow = ["uid", "mail"]
[profile.app.attrs.map]
uid = "sAMAccountName"
[profile.app.client_bind]
dn = "cn=wiki-reader,ou=services,dc=example,dc=org"
password = "inline-secret-value"
[profile.app.cache]
mode = "replica"
`
	cfg := mustLoad(t, body)
	got := map[string]ProfileSetting{}
	for _, s := range cfg.Profiles["app"].Settings() {
		if strings.Contains(s.Value, "inline-secret-value") {
			t.Fatalf("%s shows a secret: %s", s.Key, s.Value)
		}
		// A decoy keeps its value, marked: the daemon shows it with the
		// permission of the server only (SPEC §33.3).
		if strings.Contains(s.Value, "trap.user") && (!s.Decoy || !s.Level3) {
			t.Fatalf("%s shows a decoy unmarked: %+v", s.Key, s)
		}
		got[s.Key] = s
	}
	want := map[string][2]string{
		"title":                {`"Wiki"`, OriginFile},
		"listen":               {`[":6637"]`, OriginFile},
		"transport":            {`"ldaps"`, ""},
		"honeytokens":          {`["trap.user"]`, OriginFile},
		"sources[0].base":      {`"OU=Staff,DC=example,DC=org"`, OriginFile},
		"sources[0].filter":    {`"(department=Sales)"`, OriginFile},
		"attrs.allow":          {`["uid","mail"]`, OriginFile},
		"attrs.map.uid":        {`"sAMAccountName"`, OriginFile},
		"client_bind.password": {`"***"`, OriginFile},
		"client_bind.dn":       {`"cn=wiki-reader,ou=services,dc=example,dc=org"`, OriginFile},
		"cache.mode":           {`"replica"`, OriginFile},
		"cache.ttl":            {got["cache.ttl"].Value, ""},
	}
	for k, w := range want {
		s, ok := got[k]
		if !ok || s.Value != w[0] || s.Origin != w[1] {
			t.Errorf("%s = %+v, want %v", k, s, w)
		}
	}
	for _, k := range []string{"exclude_filter", "client_bind.password_file", "mock.file"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s: an empty default is not listed", k)
		}
	}
	// Level 3: the secret, the decoys; an ordinary key is not.
	if s := got["client_bind.password"]; !s.Secret || !s.Level3 {
		t.Errorf("client_bind.password: %+v", s)
	}
	if s := got["listen"]; s.Secret || s.Level3 || s.Decoy {
		t.Errorf("listen: %+v", s)
	}
}

// TestProfile_ConsoleEditPasswords (SPEC §31.2, §31.9): the console sets
// the passwords of an application and the limit of the age of its
// separate passwords over a copy of the profile; each key changed is of
// origin console, the others keep their origin, and the profile of the
// file is not changed.
func TestProfile_ConsoleEditPasswords(t *testing.T) {
	t.Parallel()
	cfg := mustLoad(t, minimalTOML)
	file := cfg.Profiles["app"]
	before := *file
	pw, app := "per_profile", "own"
	limit := Duration(90 * 24 * time.Hour)
	if err := cfg.WithConsoleEdit("app", ProfileEdit{Password: &pw, AppPassword: &app, AppPasswordMaxAge: &limit}); err != nil {
		t.Fatal(err)
	}
	p := cfg.Profiles["app"]
	if p == file {
		t.Fatal("the profile of the file was edited in place")
	}
	if p.Password != pw || p.AppPassword != app || p.AppPasswordMaxAge != limit {
		t.Errorf("edited = %q %q %v", p.Password, p.AppPassword, p.AppPasswordMaxAge)
	}
	for _, key := range []string{"password", "app_password", "app_password_max_age"} {
		if got := p.Origin(key); got != OriginConsole {
			t.Errorf("origin of %s = %q", key, got)
		}
		if got := file.Origin(key); got == OriginConsole {
			t.Errorf("origin of %s in the file profile = %q", key, got)
		}
	}
	if got := p.Origin("listen"); got != OriginFile {
		t.Errorf("origin of listen = %q", got)
	}
	if file.Password != before.Password || file.AppPassword != before.AppPassword || file.AppPasswordMaxAge != before.AppPasswordMaxAge {
		t.Error("the profile of the file changed")
	}
	if err := cfg.WithConsoleEdit("missing", ProfileEdit{Password: &pw}); err == nil {
		t.Error("an edit of a missing profile accepted")
	}
}

// TestProfile_Level3Keys is TESTING.md 265 for the keys of an
// application: secrets, the files and the variables that hold them, other
// paths to files and the decoys are of level 3; the other keys are not.
func TestProfile_Level3Keys(t *testing.T) {
	t.Parallel()
	body := `[upstream.corp]
servers = ["ldaps://dc1.example.org:636"]
bind_dn = "CN=svc,DC=example,DC=org"
bind_password_file = "/run/secrets/svc"
base_dn = "DC=example,DC=org"

[profile.app]
listen = [":6637"]
upstream = "corp"
virtual_base = "dc=example,dc=org"
[profile.app.tls]
cert = "/etc/aldap/app.crt"
key = "/etc/aldap/app.key"
ca_dir = "/var/lib/aldap/ca"
[profile.app.attrs]
allow = ["uid"]
[profile.app.client_bind]
dn = "cn=wiki-reader,ou=services,dc=example,dc=org"
password_env = "APP_BIND_PASSWORD"
`
	cfg := mustLoad(t, body)
	got := map[string]ProfileSetting{}
	for _, s := range cfg.Profiles["app"].Settings() {
		got[s.Key] = s
	}
	for _, k := range []string{"tls.cert", "tls.key", "tls.ca_dir", "client_bind.password_env"} {
		if s, ok := got[k]; !ok || !s.Level3 || s.Secret {
			t.Errorf("%s: %+v, want level 3", k, s)
		}
	}
	for _, k := range []string{"listen", "client_bind.dn", "virtual_base", "attrs.allow"} {
		if s, ok := got[k]; !ok || s.Level3 {
			t.Errorf("%s: %+v, want level 1", k, s)
		}
	}
}
