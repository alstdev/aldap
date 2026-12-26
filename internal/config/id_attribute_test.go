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
