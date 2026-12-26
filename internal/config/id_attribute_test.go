package config

import (
	"strings"
	"testing"
)

// genericTOML is minimalTOML with a kind = "generic" upstream whose
// upstream table gets extra keys.
func genericTOML(extra string) string {
	s := strings.Replace(minimalTOML, "bind_password_env = \"ALDAP_TEST_PW\"\n", "bind_password_env = \"ALDAP_TEST_PW\"\nkind = \"generic\"\n"+extra, 1)
	return strings.Replace(s, "bases = [\"OU=People,DC=example,DC=org\"]\n", "bases = [\"OU=People,DC=example,DC=org\"]\nfilter = \"(objectClass=inetOrgPerson)\"\n", 1)
}

// TestValidate_IDAttribute is the configuration part of TESTING.md 156:
// id_attribute for Active Directory is an error; a generic directory with a
// store and without it is warned about in vault and proxy mode, and so is
// one with it where no store keeps records.
func TestValidate_IDAttribute(t *testing.T) {
	t.Parallel()
	const path = "upstream.ad-main.id_attribute"
	const vault = "[server]\nmode = \"vault\"\n[vault.policy]\nbreached_check = \"off\"\n" + testStore
	tests := []struct {
		name        string
		body        string
		err, warn   string
		noIssueHere bool
	}{
		{name: "ad", body: strings.Replace(minimalTOML, "bind_password_env = \"ALDAP_TEST_PW\"\n", "bind_password_env = \"ALDAP_TEST_PW\"\nid_attribute = \"entryUUID\"\n", 1), err: "only for kind = generic"},
		{name: "bad_name", body: vault + genericTOML("id_attribute = \"entry UUID\"\n"), err: "must be an attribute name"},
		{name: "vault_without", body: vault + genericTOML(""), warn: "keyed by its DN"},
		{name: "proxy_without_store", body: genericTOML("id_attribute = \"entryUUID\"\n"), warn: "only with [store] in server.mode = proxy or vault"},
		{name: "proxy_store_without", body: testStore + genericTOML(""), warn: "an account whose DN changes loses them"},
		{name: "proxy_store_with", body: testStore + genericTOML("id_attribute = \"entryUUID\"\n"), noIssueHere: true},
		{name: "vault_with", body: vault + genericTOML("id_attribute = \"entryUUID\"\n"), noIssueHere: true},
		{name: "proxy_without", body: genericTOML(""), noIssueHere: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			switch {
			case tt.err != "" && !hasIssue(rep.Errors, path, tt.err):
				t.Errorf("want error %q at %s; got %v", tt.err, path, rep.Errors)
			case tt.warn != "" && !hasIssue(rep.Warnings, path, tt.warn):
				t.Errorf("want warning %q at %s; got %v", tt.warn, path, rep.Warnings)
			case tt.noIssueHere && (hasIssuePrefix(rep.Errors, path) || hasIssuePrefix(rep.Warnings, path)):
				t.Errorf("issue at %s: %v %v", path, rep.Errors, rep.Warnings)
			}
			if tt.err == "" && len(rep.Errors) > 0 {
				t.Errorf("errors: %v", rep.Errors)
			}
		})
	}
}

// TestStage38f_TwoDirectories: two directories that key the records by the
// DN and may have the same DN are refused in vault mode and warned about in
// proxy mode with a store.
func TestStage38f_TwoDirectories(t *testing.T) {
	t.Parallel()
	const path = "upstream.b-second.id_attribute"
	const msg = "empty, as in upstream.ad-main"
	second := func(servers, base, extra string) string {
		s := "\n[upstream.b-second]\nkind = \"generic\"\nservers = [\"" + servers + "\"]\nbind_dn = \"CN=svc,DC=example,DC=org\"\nbind_password_env = \"ALDAP_TEST_PW\"\n" + extra
		if base != "" {
			s += "base_dn = \"" + base + "\"\n"
		}
		return s
	}
	const profile = "[profile.b]\nlisten = [\":1637\"]\nupstream = \"b-second\"\nvirtual_base = \"dc=b,dc=example,dc=com\"\nfilter = \"(objectClass=inetOrgPerson)\"\n[profile.b.attrs]\nallow = [\"uid\"]\n"
	own := "ldaps://dc9.example.net"
	tests := []struct {
		name   string
		first  string // keys of the first directory
		second string
		common bool
	}{
		{"same_base", "base_dn = \"DC=example,DC=org\"\n", second(own, "dc=Example,dc=org", ""), true},
		{"nested", "base_dn = \"DC=example,DC=org\"\n", second(own, "ou=plant,dc=example,dc=org", ""), true},
		{"around", "base_dn = \"DC=example,DC=org\"\n", second(own, "dc=org", ""), true},
		{"other_base", "base_dn = \"DC=example,DC=org\"\n", second(own, "dc=example,dc=net", ""), false},
		{"bases_of_profiles", "", second(own, "", "") + strings.Replace(profile, "upstream =", "bases = [\"ou=it,ou=people,dc=example,dc=org\"]\nupstream =", 1), true},
		{"sources_of_profiles", "", second(own, "", "") + profile + "[[profile.b.sources]]\nbase = \"dc=example,dc=org\"\n", true},
		{"other_bases_of_profiles", "", second(own, "", "") + strings.Replace(profile, "upstream =", "bases = [\"dc=example,dc=net\"]\nupstream =", 1), false},
		{"id_of_the_first", "base_dn = \"DC=example,DC=org\"\nid_attribute = \"entryUUID\"\n", second(own, "dc=example,dc=org", ""), false},
		{"id_of_the_second", "base_dn = \"DC=example,DC=org\"\n", second(own, "dc=example,dc=org", "id_attribute = \"entryUUID\"\n"), false},
		{"one_server", "base_dn = \"DC=example,DC=org\"\n", second("ldap://DC1.example.org", "dc=example,dc=org", "starttls = true\n"), false},
	}
	for _, tt := range tests {
		for mode, head := range map[string]string{"vault": "[server]\nmode = \"vault\"\n[vault.policy]\nbreached_check = \"off\"\n" + testStore, "proxy": testStore, "no_store": ""} {
			t.Run(tt.name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				rep := validate(mustLoad(t, head+genericTOML(tt.first)+tt.second))
				errs, warns := hasIssue(rep.Errors, path, msg), hasIssue(rep.Warnings, path, msg)
				if errs != (tt.common && mode == "vault") || warns != (tt.common && mode == "proxy") {
					t.Errorf("error %v, warning %v: %v %v", errs, warns, rep.Errors, rep.Warnings)
				}
				for _, e := range rep.Errors {
					if e.Path != path {
						t.Errorf("another error: %v", e)
					}
				}
			})
		}
	}
}

// TestStage38f_SharesServer: one server under both of its ports, in any
// case, is the same directory; another port or name is another one.
func TestStage38f_SharesServer(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		a, b []string
		want bool
	}{
		{[]string{"ldaps://dc1.example.org"}, []string{"ldap://DC1.example.org:389"}, true},
		{[]string{"ldaps://dc1.example.org:636", "ldaps://dc2.example.org"}, []string{"ldaps://dc3.example.org", "ldap://dc2.example.org"}, true},
		{[]string{"ldap://192.0.2.1:1389"}, []string{"ldap://192.0.2.1:1389"}, true},
		{[]string{"ldap://192.0.2.1:1389"}, []string{"ldap://192.0.2.1:2389"}, false},
		{[]string{"ldap://192.0.2.1:1389"}, []string{"ldap://192.0.2.1"}, false},
		{[]string{"ldaps://dc1.example.org"}, []string{"ldaps://dc1.example.net"}, false},
		{nil, nil, false}, {[]string{"%"}, []string{"%"}, false},
	} {
		if got := (&Upstream{Servers: tt.a}).SharesServer(&Upstream{Servers: tt.b}); got != tt.want {
			t.Errorf("%v and %v: %v", tt.a, tt.b, got)
		}
	}
}
