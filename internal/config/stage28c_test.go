package config

import (
	"strings"
	"testing"
)

// TestValidate_PasswordChangeAndNTHash checks directory.local.ldap_password_change
// (SPEC §26.4) and [vault.nt_hash] (SPEC §26.5).
func TestValidate_PasswordChangeAndNTHash(t *testing.T) {
	t.Parallel()
	const nt = "[vault.nt_hash]\nenabled = true\ngroup = \"cn=radius,ou=groups,dc=example,dc=org\"\n"
	const vault = "[server]\nmode = \"vault\"\n[vault.policy]\nbreached_check = \"off\"\n" + testStore
	refused := []struct {
		name, body, path, msg string
	}{
		{"change_in_proxy", "[directory.local]\nldap_password_change = true\n" + minimalTOML, "directory.local.ldap_password_change", "needs server.mode = standalone"},
		{"change_in_vault", "[server]\nmode = \"vault\"\n" + testStore + "[directory.local]\nldap_password_change = true\n" + minimalTOML, "directory.local.ldap_password_change", "needs server.mode = standalone"},
		{"nt_in_proxy", nt + minimalTOML, "vault.nt_hash", "needs server.mode = vault or standalone"},
		{"nt_without_group", standaloneTOML + "[vault.nt_hash]\nenabled = true\n", "vault.nt_hash.group", "required with enabled"},
		{"nt_bad_group", standaloneTOML + "[vault.nt_hash]\nenabled = true\ngroup = \"not a dn\"\n", "vault.nt_hash.group", ""},
		{"nt_outside_own", standaloneTOML + "[vault.nt_hash]\nenabled = true\ngroup = \"cn=radius,dc=example,dc=net\"\n", "vault.nt_hash.group", "under directory.local.base_dn"},
		{"nt_outside_upstream", vault + nt + strings.Replace(minimalTOML, "bind_dn =", "base_dn = \"DC=example,DC=net\"\nbind_dn =", 1), "vault.nt_hash.group", "exactly one upstream"},
		{"nt_two_upstreams", vault + nt + minimalTOML + "[upstream.ad-other]\nservers = [\"ldaps://dc2.example.org:636\"]\nbind_dn = \"CN=svc,DC=example,DC=org\"\nbind_password_env = \"ALDAP_TEST_PW\"\n", "vault.nt_hash.group", "exactly one upstream"},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
	c := mustLoad(t, standaloneTOML)
	if c.Directory.Local.LDAPPasswordChange || c.Vault.NTHash.Enabled {
		t.Fatal("password change over LDAP and NT hashes must be off by default")
	}
	rep := validate(mustLoad(t, standaloneTOML+nt))
	if len(rep.Errors) != 0 || !hasIssue(rep.Warnings, "vault.nt_hash.enabled", "nothing reads them") {
		t.Fatalf("enabled NT hashes: errors %v, warnings %v", rep.Errors, rep.Warnings)
	}
	c = mustLoad(t, vault+nt+minimalTOML)
	if rep := validate(c); len(rep.Errors) != 0 || c.Vault.NTHash.UpstreamName(c) != "ad-main" {
		t.Fatalf("NT hashes in vault mode: %v, upstream %q", rep.Errors, c.Vault.NTHash.UpstreamName(c))
	}
	c = mustLoad(t, standaloneTOML+"ldap_password_change = true\n")
	if rep := validate(c); len(rep.Errors) != 0 || !c.Directory.Local.LDAPPasswordChange {
		t.Fatalf("password change over LDAP in standalone: %v", rep.Errors)
	}
}
