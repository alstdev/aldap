package config

import (
	"strings"
	"testing"
)

// standaloneTOML is the smallest valid configuration of server.mode =
// standalone: the store and the root of the own directory.
const standaloneTOML = "[server]\nmode = \"standalone\"\n" + testStore + "[directory.local]\nbase_dn = \"dc=example,dc=org\"\n"

// TestValidate_StandaloneRules covers scenario 99 (TESTING.md) as far as
// Stage 26a goes: standalone needs [store] and base_dn, forbids upstreams,
// and the own directory exists in this mode only.
func TestValidate_StandaloneRules(t *testing.T) {
	t.Parallel()
	const upstream = "[upstream.ad-main]\nservers = [\"ldaps://dc1.example.org:636\"]\nbind_dn = \"CN=svc,DC=example,DC=org\"\nbind_password_env = \"ALDAP_TEST_PW\"\n"
	const profile = "[profile.app]\nlisten = [\":636\"]\n"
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
		{"profile", standaloneTOML + profile, "profile.app", "not part of this version"},
		{"base_dn_in_proxy", "[directory.local]\nbase_dn = \"dc=example,dc=org\"\n" + minimalTOML, "directory.local.base_dn", "needs server.mode = standalone"},
		{"base_dn_in_vault", "[server]\nmode = \"vault\"\n" + testStore + "[directory.local]\nbase_dn = \"dc=example,dc=org\"\n" + minimalTOML, "directory.local.base_dn", "needs server.mode = standalone"},
		{"unknown_mode", "[server]\nmode = \"own\"\n", "server.mode", "standalone"},
		{"member_of_empty", standaloneTOML + "member_of = \"\"\n", "directory.local.member_of", "must be nested or direct"},
		{"member_of_unknown", standaloneTOML + "member_of = \"all\"\n", "directory.local.member_of", "is not one of nested, direct"},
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
	for _, key := range []string{"ldap_password_change = true", "self_service_keys = true", "nonsense = 1"} {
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
