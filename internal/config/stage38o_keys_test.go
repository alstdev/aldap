package config

import (
	"errors"
	"strings"
	"testing"
)

// genericTOML is minimalTOML with a kind = "generic" upstream whose
// upstream table gets extra keys.
func genericTOML(extra string) string {
	s := strings.Replace(minimalTOML, "bind_password_env = \"ALDAP_TEST_PW\"\n", "bind_password_env = \"ALDAP_TEST_PW\"\nkind = \"generic\"\n"+extra, 1)
	return strings.Replace(s, "bases = [\"OU=People,DC=example,DC=org\"]\n", "bases = [\"OU=People,DC=example,DC=org\"]\nfilter = \"(objectClass=inetOrgPerson)\"\n", 1)
}

// TestStage38o_IDAttributeRemoved is TESTING.md 673: id_attribute in the file
// and in the environment is refused with what knows a person instead, and the
// admin panel cannot set it.
func TestStage38o_IDAttributeRemoved(t *testing.T) {
	t.Parallel()
	check := func(what string, err error, names ...string) {
		t.Helper()
		if !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("%s: %v", what, err)
		}
		for _, name := range append(names, "removed; take the key out", "entryUUID") {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("%s: %v does not tell %q", what, err, name)
			}
		}
	}
	_, err := loadString(t, genericTOML("id_attribute = \"entryUUID\"\n"))
	check("file", err, "upstream.ad-main.id_attribute")
	_, err = loadString(t, genericTOML(""), "ALDAP_UPSTREAM_AD_MAIN_ID_ATTRIBUTE=entryUUID")
	check("environment", err, "ALDAP_UPSTREAM_AD_MAIN_ID_ATTRIBUTE")
	if _, err := mustLoad(t, genericTOML("")).ConsoleKey("upstream.ad-main.id_attribute"); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("admin panel: %v", err)
	}
	// Another unknown key gets no such words.
	if _, err := loadString(t, genericTOML("id_attributes = \"x\"\n")); !errors.Is(err, ErrUnknownKey) || strings.Contains(err.Error(), "removed") {
		t.Errorf("another key: %v", err)
	}
}

// TestStage38o_OneDirectoryTwice is the offline part of TESTING.md 674: two
// sections with one base_dn and no server in common are warned about wherever
// the store keeps records of people.
func TestStage38o_OneDirectoryTwice(t *testing.T) {
	t.Parallel()
	const path, msg = "upstream.b-second.servers", "the base_dn is the one of upstream.ad-main"
	second := func(kind, server, base string) string {
		return "\n[upstream.b-second]\nkind = \"" + kind + "\"\nservers = [\"" + server + "\"]\nbind_dn = \"CN=svc,DC=example,DC=org\"\nbind_password_env = \"ALDAP_TEST_PW\"\nbase_dn = \"" + base + "\"\n"
	}
	first := func(kind string) string {
		s := "base_dn = \"DC=example,DC=org\"\n"
		if kind == "generic" {
			return genericTOML(s)
		}
		return strings.Replace(minimalTOML, "bind_password_env = \"ALDAP_TEST_PW\"\n", "bind_password_env = \"ALDAP_TEST_PW\"\n"+s, 1)
	}
	const own, same = "ldaps://dc9.example.net", "ldaps://DC1.example.org"
	tests := []struct {
		name, kind, second string
		twice              bool
	}{
		{"ad", "ad", second("ad", own, "dc=Example, dc=org"), true},
		{"generic", "generic", second("generic", own, "dc=example,dc=org"), true},
		{"one_server", "ad", second("ad", same, "dc=example,dc=org"), false},
		{"another_base", "ad", second("ad", own, "dc=example,dc=net"), false},
		{"inside", "ad", second("ad", own, "ou=plant,dc=example,dc=org"), false},
		{"another_kind", "ad", second("generic", own, "dc=example,dc=org"), false},
	}
	for _, tt := range tests {
		for mode, head := range map[string]string{"vault": "[server]\nmode = \"vault\"\n[vault.policy]\nbreached_check = \"off\"\n" + testStore, "proxy": testStore, "no_store": ""} {
			t.Run(tt.name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				rep := validate(mustLoad(t, head+first(tt.kind)+tt.second))
				if got := hasIssue(rep.Warnings, path, msg); got != (tt.twice && mode != "no_store") {
					t.Errorf("warned %v: %v", got, rep.Warnings)
				}
				if len(rep.Errors) > 0 {
					t.Errorf("errors: %v", rep.Errors)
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
