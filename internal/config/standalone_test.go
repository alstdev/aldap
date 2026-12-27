package config

import (
	"strings"
	"testing"
)

// standaloneTOML is the smallest valid configuration of server.mode =
// standalone: the store and the root of the own directory.
// ownProfileTOML is the smallest profile of the own directory: no
// upstream, auth or cache keys.
const ownProfileTOML = "[profile.app]\nlisten = [\":636\"]\nvirtual_base = \"dc=apps,dc=example,dc=com\"\nbases = [\"ou=people,dc=example,dc=org\"]\n" + ownProfileAttrs

const ownProfileAttrs = "[profile.app.attrs]\nallow = [\"uid\", \"cn\", \"mail\", \"memberOf\"]\n"

// ownProfile is ownProfileTOML with more keys of [profile.app].
func ownProfile(keys string) string {
	return strings.Replace(ownProfileTOML, ownProfileAttrs, keys+ownProfileAttrs, 1)
}

const standaloneTOML = "[server]\nmode = \"standalone\"\n[vault.policy]\nbreached_check = \"off\"\n" + testStore + "[directory.local]\nbase_dn = \"dc=example,dc=org\"\n"

// TestValidate_StandaloneRules covers scenario 99 (TESTING.md) as far as
// Stage 26a goes: standalone needs [store] and base_dn, forbids upstreams,
// and the own directory exists in this mode only.
func TestValidate_StandaloneRules(t *testing.T) {
	t.Parallel()
	const upstream = "[upstream.ad-main]\nservers = [\"ldaps://dc1.example.org:636\"]\nbind_dn = \"CN=svc,DC=example,DC=org\"\nbind_password_env = \"ALDAP_TEST_PW\"\n"
	const profile = ownProfileTOML
	tests := []struct {
		name string
		body string
		path string
		msg  string
	}{
		{"no_store", "[server]\nmode = \"standalone\"\n[directory.local]\nbase_dn = \"dc=example,dc=org\"\n", "store.dir", "required for server.mode = standalone"},
		{"no_base_dn", "[server]\nmode = \"standalone\"\n" + testStore, "directory.local.base_dn", "required for server.mode = standalone"},
		{"bad_base_dn", "[server]\nmode = \"standalone\"\n" + testStore + "[directory.local]\nbase_dn = \"not a dn\"\n", "directory.local.base_dn", "invalid DN"},
		{"upstream", standaloneTOML + upstream, "upstream.ad-main", "not allowed with server.mode = standalone"},
		{"profile_auth_upstream", standaloneTOML + ownProfile("auth = \"upstream\"\n"), "profile.app.auth", "must be local with server.mode = standalone"},
		{"profile_cache_ttl", standaloneTOML + profile + "[profile.app.cache]\nmode = \"ttl\"\n", "profile.app.cache.mode", "must be replica with server.mode = standalone"},
		{"profile_upstream", standaloneTOML + ownProfile("upstream = \"ad-main\"\n"), "profile.app.upstream", "not allowed with server.mode = standalone"},
		{"profile_transition", standaloneTOML + ownProfile("transition_until = \"2027-03-01T00:00:00Z\"\n"), "profile.app.transition_until", "not allowed with server.mode = standalone"},
		{"profile_base_outside", standaloneTOML + strings.Replace(profile, "ou=people,dc=example,dc=org", "ou=people,dc=example,dc=net", 1), "profile.app.bases", "must lie under directory.local.base_dn"},
		{"profile_no_virtual_base", standaloneTOML + strings.Replace(profile, "virtual_base = \"dc=apps,dc=example,dc=com\"\n", "", 1), "profile.app.virtual_base", "required"},
		{"base_dn_in_proxy", "[directory.local]\nbase_dn = \"dc=example,dc=org\"\n" + minimalTOML, "directory.local.base_dn", "needs server.mode = standalone"},
		{"base_dn_in_vault", "[server]\nmode = \"vault\"\n" + testStore + "[directory.local]\nbase_dn = \"dc=example,dc=org\"\n" + minimalTOML, "directory.local.base_dn", "needs server.mode = standalone"},
		{"unknown_mode", "[server]\nmode = \"own\"\n", "server.mode", "standalone"},
		{"member_of_empty", standaloneTOML + "member_of = \"\"\n", "directory.local.member_of", "must be nested or direct"},
		{"member_of_unknown", standaloneTOML + "member_of = \"all\"\n", "directory.local.member_of", "is not one of nested, direct"},
		{"posix_uid_min_low", standaloneTOML + "[directory.posix]\nuid_min = 999\n", "directory.posix.uid_min", "must be between 1000"},
		{"posix_gid_min_high", standaloneTOML + "[directory.posix]\ngid_min = 2147483648\n", "directory.posix.gid_min", "must be between 1000"},
		{"posix_primary_group_empty", standaloneTOML + "[directory.posix]\nprimary_group = \"\"\n", "directory.posix.primary_group", "must be the name of a group"},
		{"posix_primary_group_dn", standaloneTOML + "[directory.posix]\nprimary_group = \"cn=users,ou=groups\"\n", "directory.posix.primary_group", "must be the name of a group"},
		{"posix_home_relative", standaloneTOML + "[directory.posix]\nhome = \"home/{uid}\"\n", "directory.posix.home", "absolute path"},
		{"posix_home_shared", standaloneTOML + "[directory.posix]\nhome = \"/srv/shared\"\n", "directory.posix.home", "must contain {uid}"},
		{"posix_home_placeholder", standaloneTOML + "[directory.posix]\nhome = \"/home/{ou}/{uid}\"\n", "directory.posix.home", "no other placeholder"},
		{"posix_home_dotdot", standaloneTOML + "[directory.posix]\nhome = \"/srv/../{uid}\"\n", "directory.posix.home", `".."`},
		{"posix_shell_space", standaloneTOML + "[directory.posix]\nshell = \"/bin/sh -x\"\n", "directory.posix.shell", "must not contain spaces"},
		{"posix_in_vault", "[server]\nmode = \"vault\"\n" + testStore + "[directory.posix]\nuid_min = 20000\n" + minimalTOML, "directory.posix", "needs server.mode = standalone"},
		{"privacy_grace_low", standaloneTOML + "[privacy]\ngrace_days = 6\n", "privacy.grace_days", "must be between 7 and 90"},
		{"privacy_grace_high", standaloneTOML + "[privacy]\ngrace_days = 91\n", "privacy.grace_days", "must be between 7 and 90"},
		{"privacy_guard_zero", standaloneTOML + "[privacy]\nmass_guard = 0\n", "privacy.mass_guard", "must be between 1 and 1000"},
		{"privacy_guard_high", standaloneTOML + "[privacy]\nmass_guard = 1001\n", "privacy.mass_guard", "must be between 1 and 1000"},
		{"privacy_in_proxy", minimalTOML + "[privacy]\nmass_guard = 5\n", "privacy", "needs server.mode = vault or standalone"},
		{"privacy_in_proxy_with_signin_history", testStore + minimalTOML + "[privacy]\nsignin_history_days = 30\nmass_guard = 5\n", "privacy", "needs server.mode = vault or standalone"},
		{"signin_history_without_store", minimalTOML + "[privacy]\nsignin_history_days = 0\n", "privacy.signin_history_days", "[store] is required"},
		{"change_values_without_store", minimalTOML + "[privacy]\nchange_values_days = 30\n", "privacy.change_values_days", "[store] is required"},
		{"change_values_high", standaloneTOML + "[privacy]\nanonymise_after_days = 3650\nchange_values_days = 3651\n", "privacy.change_values_days", "must be between 0 and 3650"},
		{"change_values_past_the_data", standaloneTOML + "[privacy]\nanonymise_after_days = 365\nchange_values_days = 366\n", "privacy.change_values_days", "must be at most anonymise_after_days (365)"},
		{"privacy_change_notice_low", standaloneTOML + "[privacy]\nchange_notice_days = 0\n", "privacy.change_notice_days", "must be between 1 and 90"},
		{"privacy_change_notice_high", standaloneTOML + "[privacy]\nchange_notice_days = 91\n", "privacy.change_notice_days", "must be between 1 and 90"},
		{"privacy_copy_high", standaloneTOML + "[privacy]\ncopy_available_days = 31\n", "privacy.copy_available_days", "must be between 1 and 30"},
		{"privacy_anonymise_below_grace", standaloneTOML + "[privacy]\ngrace_days = 90\nanonymise_after_days = 89\n", "privacy.anonymise_after_days", "must be between 90 and 3650"},
		{"privacy_contact_long", standaloneTOML + "[privacy]\ncontact = \"" + strings.Repeat("a", 257) + "\"\n", "privacy.contact", "at most 256 characters"},
		{"privacy_controller_control", standaloneTOML + "[privacy]\ncontroller_name = \"Example\\tOrg\"\n", "privacy.controller_name", "control characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
}

// TestValidate_StandaloneValid checks the smallest standalone
// configuration, its defaults and the environment override.
func TestValidate_StandaloneValid(t *testing.T) {
	t.Parallel()
	c := mustLoad(t, standaloneTOML)
	if rep := validate(c); !rep.OK() {
		t.Fatalf("standalone configuration has errors:\n%v", rep)
	}
	if !c.Directory.Local.UniqueMail || c.Directory.Local.MemberOf != "nested" {
		t.Errorf("unique_mail must default to true and member_of to nested (SPEC §29.4): %+v", c.Directory.Local)
	}
	if p := c.Directory.Posix; !p.Enabled || p.UIDMin != 10000 || p.GIDMin != 10000 || p.PrimaryGroup != "users" || p.Home != "/home/{uid}" || p.Shell != "/bin/bash" {
		t.Errorf("[directory.posix] defaults (SPEC §29.4): %+v", p)
	}
	if err := (&DirectoryPosix{UIDMin: 1}).Validate(); err == nil || !strings.Contains(err.Error(), "directory.posix.uid_min") {
		t.Errorf("section check: %v", err)
	}
	if rep := validate(mustLoad(t, standaloneTOML+"[directory.posix]\nenabled = false\nuid_min = 2000\nhome = \"/srv/home/{uid}\"\nshell = \"/usr/bin/zsh\"\n")); !rep.OK() {
		t.Errorf("valid [directory.posix]: %v", rep)
	}
	// Proxy with [store] keeps the sign-in history for its own term.
	if rep := validate(mustLoad(t, testStore+minimalTOML+"[privacy]\nsignin_history_days = 0\n")); !rep.OK() {
		t.Errorf("the term of the sign-in history in proxy with [store]: %v", rep)
	}
	// So does the log of values, up to the term of the data of an account.
	for _, text := range []string{testStore + minimalTOML + "[privacy]\nchange_values_days = 0\nsignin_history_days = 30\n",
		standaloneTOML + "[privacy]\nanonymise_after_days = 365\nchange_values_days = 365\n"} {
		if rep := validate(mustLoad(t, text)); !rep.OK() {
			t.Errorf("the term of the log of values: %v", rep)
		}
	}
	if c.Privacy != DefaultPrivacy() || c.Privacy.ChangeValuesDays != 90 || c.Privacy.AnonymiseAfterDays != 1095 || c.Privacy.ChangeNoticeDays != 7 || c.Privacy.SigninHistoryDays != 365 {
		t.Errorf("[privacy] defaults (SPEC §29.4): %+v", c.Privacy)
	}
	if err := (&Privacy{GraceDays: 30}).Validate(); err == nil || !strings.Contains(err.Error(), "privacy.mass_guard") {
		t.Errorf("section check: %v", err)
	}
	if rep := validate(mustLoad(t, vaultLocal("")+"[privacy]\ncontroller_name = \"Example Org\"\ncontact = \"privacy@example.org\"\nchange_notice_days = 90\n")); !rep.OK() {
		t.Errorf("[privacy] in vault: %v", rep)
	}
	if rep := validate(mustLoad(t, standaloneTOML+"[privacy]\ngrace_days = 7\nmass_guard = 1000\n")); !rep.OK() {
		t.Errorf("valid [privacy]: %v", rep)
	}
	c = mustLoad(t, standaloneTOML+ownProfileTOML)
	if rep := validate(c); !rep.OK() {
		t.Fatalf("profile of the own directory has errors:\n%v", rep)
	}
	if p := c.Profiles["app"]; p.Auth != "local" || p.Cache.Mode != "replica" || p.Filter != DefaultOwnFilter || p.Upstream != "" || p.RDNAttr != "uid" {
		t.Errorf("profile defaults in standalone = auth %q, cache.mode %q, filter %q, rdn_attr %q", p.Auth, p.Cache.Mode, p.Filter, p.RDNAttr)
	}
	if p := mustLoad(t, standaloneTOML+ownProfile("rdn_attr = \"cn\"\n")).Profiles["app"]; p.RDNAttr != "cn" {
		t.Errorf("explicit rdn_attr = %q, want cn", p.RDNAttr)
	}
	if p := mustLoad(t, standaloneTOML+ownProfileTOML, "ALDAP_PROFILE_APP_RDN_ATTR=mail").Profiles["app"]; p.RDNAttr != "mail" {
		t.Errorf("rdn_attr from the environment = %q, want mail", p.RDNAttr)
	}
	for _, env := range []string{"ALDAP_PROFILE_APP_AUTH=upstream"} {
		if rep := validate(mustLoad(t, standaloneTOML+ownProfileTOML, env)); rep.OK() {
			t.Errorf("%s: an explicit value from the environment must be refused", env)
		}
	}
	for _, body := range []string{ownProfile("auth = \"local\"\n"), ownProfileTOML + "[profile.app.cache]\nmode = \"replica\"\n"} {
		if rep := validate(mustLoad(t, standaloneTOML+body)); !rep.OK() {
			t.Errorf("%q: the one valid value set explicitly: %v", body, rep)
		}
	}
	c = mustLoad(t, standaloneTOML, "ALDAP_DIRECTORY_LOCAL_BASE_DN=ou=people,dc=example,dc=net", "ALDAP_DIRECTORY_LOCAL_UNIQUE_MAIL=false",
		"ALDAP_DIRECTORY_LOCAL_MEMBER_OF=direct")
	if c.Directory.Local.BaseDN != "ou=people,dc=example,dc=net" || c.Directory.Local.UniqueMail || c.Directory.Local.MemberOf != "direct" {
		t.Errorf("environment override = %+v", c.Directory.Local)
	}
}

// TestValidate_StandaloneUnknownKey keeps rule 7: an unknown key of
// [directory.local] is an error, among them the keys of later stages.
func TestValidate_StandaloneUnknownKey(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"[directory.posix]\nnonsense = 1", "[privacy]\nlogin_history_days = 180", "[privacy]\naccess_log_days = 1095",
		"[privacy]\nrequest_consider_days = 10", "[privacy]\nrequest_due_days = 30"} {
		section := strings.Trim(strings.SplitN(key, "\n", 2)[0], "[]")
		if _, err := loadString(t, standaloneTOML+key+"\n"); err == nil || !strings.Contains(err.Error(), section) {
			t.Errorf("%s: want an unknown key error, got %v", key, err)
		}
	}
	for _, key := range []string{"self_service_keys = true", "nonsense = 1"} {
		_, err := loadString(t, standaloneTOML+key+"\n")
		if err == nil || !strings.Contains(err.Error(), "directory.local") {
			t.Errorf("%s: want an unknown key error, got %v", key, err)
		}
	}
}

// TestDirectoryLocal_Validate checks the section method.
func TestDirectoryLocal_Validate(t *testing.T) {
	t.Parallel()
	if err := (&DirectoryLocal{MemberOf: "nested"}).Validate(); err != nil {
		t.Errorf("section without base_dn: %v", err)
	}
	if err := (&DirectoryLocal{BaseDN: "dc=example,dc=org", MemberOf: "direct"}).Validate(); err != nil {
		t.Errorf("valid base_dn: %v", err)
	}
	if err := (&DirectoryLocal{BaseDN: "dc=example,,", MemberOf: "nested"}).Validate(); err == nil || !strings.Contains(err.Error(), "directory.local.base_dn") {
		t.Errorf("invalid base_dn: %v", err)
	}
	for _, v := range []string{"Nested", "all"} {
		if err := (&DirectoryLocal{MemberOf: v}).Validate(); err == nil || !strings.Contains(err.Error(), "directory.local.member_of") {
			t.Errorf("member_of %q: %v", v, err)
		}
	}
}

// TestValidate_StandaloneWeb: the user page and the administrator groups
// work in standalone; the groups are groups of the own directory.
func TestValidate_StandaloneWeb(t *testing.T) {
	t.Parallel()
	if rep := validate(mustLoad(t, standaloneTOML+webListen+webClient("portal"))); !rep.OK() {
		t.Errorf("portal in standalone: %v", rep)
	}
	inside := webListen + "[web.admin]\nadmin_group = \"cn=admins,ou=groups,dc=example,dc=org\"\n"
	if rep := validate(mustLoad(t, standaloneTOML+inside)); !rep.OK() {
		t.Errorf("admin_group of the own directory: %v", rep)
	}
	for _, tt := range []struct{ body, path, msg string }{
		{webListen + "[web.admin]\nadmin_group = \"cn=admins,dc=example,dc=net\"\n", "web.admin.admin_group", "must lie under directory.local.base_dn"},
		{inside + "upstream = \"ad-main\"\n", "web.admin.upstream", "not allowed with server.mode = standalone"},
	} {
		if rep := validate(mustLoad(t, standaloneTOML+tt.body)); !hasIssue(rep.Errors, tt.path, tt.msg) {
			t.Errorf("want %q at %s; got %v", tt.msg, tt.path, rep.Errors)
		}
	}
}

// TestDirectoryPosix_SelfServiceKeys: the user changes the own SSH keys
// only when the configuration says so (SPEC §25.6).
func TestDirectoryPosix_SelfServiceKeys(t *testing.T) {
	t.Parallel()
	if c := mustLoad(t, standaloneTOML); c.Directory.Posix.SelfServiceKeys {
		t.Error("self_service_keys is on by default")
	}
	c := mustLoad(t, standaloneTOML+"[directory.posix]\nself_service_keys = true\n")
	if !c.Directory.Posix.SelfServiceKeys {
		t.Error("self_service_keys = true is not read")
	}
	if rep := validate(c); !rep.OK() {
		t.Errorf("self_service_keys = true: %v", rep)
	}
}
