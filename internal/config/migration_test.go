package config

import (
	"strings"
	"testing"
	"time"
)

// migrationTOML is the smallest valid [migration] of a generic source.
const migrationTOML = "[migration]\nurl = \"ldaps://ldap.example.org:636\"\nbind_dn = \"cn=reader,dc=example,dc=org\"\nbind_password_env = \"ALDAP_TEST_PW\"\nbase_dn = \"dc=example,dc=org\"\n"

// TestValidate_Migration checks the refusals of [migration] (SPEC §26.2,
// §26.3).
func TestValidate_Migration(t *testing.T) {
	t.Parallel()
	with := func(old, repl string) string { return standaloneTOML + strings.Replace(migrationTOML, old, repl, 1) }
	tests := []struct {
		name string
		body string
		path string
		msg  string
	}{
		{"no_url", standaloneTOML + "[migration]\nbase_dn = \"dc=example,dc=org\"\n", "migration.url", "required when any other key"},
		{"capture_without_url", standaloneTOML + "[migration]\ncapture_until = \"2027-03-31T18:00:00Z\"\n", "migration.url", "required when any other key"},
		{"url_http", with("ldaps://ldap.example.org:636", "https://ldap.example.org"), "migration.url", "must be ldaps://"},
		{"url_path", with("ldaps://ldap.example.org:636", "ldaps://ldap.example.org:636/dc=example"), "migration.url", "must be ldaps://"},
		{"url_user", with("ldaps://ldap.example.org:636", "ldaps://reader@ldap.example.org:636"), "migration.url", "must be ldaps://"},
		{"url_query", with("ldaps://ldap.example.org:636", "ldaps://ldap.example.org:636?x"), "migration.url", "must be ldaps://"},
		{"kind", with("[migration]\n", "[migration]\nkind = \"openldap\"\n"), "migration.kind", "is not one of"},
		{"bind_dn_bad", with("cn=reader,dc=example,dc=org", "not a dn"), "migration.bind_dn", ""},
		{"password_without_dn", with("bind_dn = \"cn=reader,dc=example,dc=org\"\n", ""), "migration.bind_dn", "required when bind_password is set"},
		{"no_base_dn", with("base_dn = \"dc=example,dc=org\"\n", ""), "migration.base_dn", "required with url"},
		{"user_filter", with("[migration]\n", "[migration]\nuser_filter = \"(uid=\"\n"), "migration.user_filter", ""},
		{"group_filter", with("[migration]\n", "[migration]\ngroup_filter = \"cn=x\"\n"), "migration.group_filter", ""},
		{"no_target", with("[migration]\n", "[migration]\nkeep_tree = false\n"), "migration.target_ou", "required with keep_tree = false"},
		{"target_with_tree", with("[migration]\n", "[migration]\ntarget_ou = \"ou=people,dc=example,dc=org\"\n"), "migration.target_ou", "only with keep_tree = false"},
		{"target_outside", with("[migration]\n", "[migration]\nkeep_tree = false\ntarget_ou = \"ou=people,dc=example,dc=net\"\n"), "migration.target_ou", "under directory.local.base_dn"},
		{"map_target_member", standaloneTOML + migrationTOML + "[migration.map]\nmembers = \"member\"\n", "migration.map.members", "moves member itself"},
		{"map_source_password", standaloneTOML + migrationTOML + "[migration.map]\nuserPassword = \"notes\"\n", "migration.map.userPassword", "moves userpassword itself"},
		{"map_bad_field", standaloneTOML + migrationTOML + "[migration.map]\ndepartmentNumber = \"two words\"\n", "migration.map.departmentNumber", "must be the name of a field"},
		{"capture_until", with("[migration]\n", "[migration]\ncapture_until = \"31.03.2027\"\n"), "migration.capture_until", "RFC 3339"},
		{"in_vault", "[server]\nmode = \"vault\"\n" + testStore + migrationTOML + minimalTOML, "migration", "needs server.mode = standalone"},
		{"in_proxy", migrationTOML + minimalTOML, "migration", "needs server.mode = standalone"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body, "ALDAP_TEST_PW=pw"))
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
}

// TestValidate_MigrationValid checks the defaults of [migration], a valid
// section and what it gives the importer.
func TestValidate_MigrationValid(t *testing.T) {
	t.Parallel()
	c := mustLoad(t, standaloneTOML)
	if rep := validate(c); !rep.OK() {
		t.Fatalf("standalone configuration has errors:\n%v", rep)
	}
	if m := c.Migration; m.URL != "" || m.Kind != "generic" || !m.KeepTree {
		t.Errorf("[migration] defaults = %+v", m)
	}
	if _, ok := c.Migration.CaptureEnd(); ok {
		t.Error("no capture without url")
	}
	body := standaloneTOML + strings.Replace(migrationTOML, "[migration]\n", "[migration]\nkind = \"ad\"\nkeep_tree = false\ntarget_ou = \"ou=moved,dc=example,dc=org\"\ncapture_until = \"2027-03-31T18:00:00Z\"\n", 1) +
		"[migration.map]\ndepartmentNumber = \"department\"\n"
	c = mustLoad(t, body, "ALDAP_TEST_PW=pw")
	if rep := validate(c); !rep.OK() {
		t.Fatalf("valid [migration] has errors:\n%v", rep)
	}
	m := c.Migration
	if m.Map["departmentNumber"] != "department" {
		t.Errorf("map = %v", m.Map)
	}
	if u, g := m.Filters(); u != DefaultMigrationADUsers || g != DefaultMigrationADGroups {
		t.Errorf("ad filters = %q, %q", u, g)
	}
	if end, ok := m.CaptureEnd(); !ok || !end.Equal(time.Date(2027, 3, 31, 18, 0, 0, 0, time.UTC)) {
		t.Errorf("capture end = %v, %v", end, ok)
	}
	if err := m.Validate(); err != nil {
		t.Errorf("section check: %v", err)
	}
	up := m.Upstream()
	if len(up.Servers) != 1 || up.Servers[0] != m.URL || up.StartTLS || up.AuditServiceAccount || up.BindDN != m.BindDN || up.BaseDN != m.BaseDN || up.Kind != "ad" {
		t.Errorf("upstream of [migration] = %+v", up)
	}
	plain := Migration{URL: "ldap://ldap.example.org:389", Kind: "generic", UserFilter: "(uid=*)"}
	if up := plain.Upstream(); !up.StartTLS || !up.StartTLSRequired {
		t.Errorf("ldap:// must require StartTLS: %+v", up)
	}
	if u, g := plain.Filters(); u != "(uid=*)" || g != DefaultMigrationGenericGroups {
		t.Errorf("generic filters = %q, %q", u, g)
	}
	if err := (&Migration{URL: "ldaps://ldap.example.org", Kind: "generic", KeepTree: true}).Validate(); err == nil || !strings.Contains(err.Error(), "migration.base_dn") {
		t.Errorf("section check without base_dn: %v", err)
	}
}

// TestValidate_MigrationUnknownKey keeps rule 7 for [migration].
func TestValidate_MigrationUnknownKey(t *testing.T) {
	t.Parallel()
	if _, err := loadString(t, standaloneTOML+migrationTOML+"password_attr = \"userPassword\"\n"); err == nil || !strings.Contains(err.Error(), "migration") {
		t.Errorf("unknown key of [migration]: %v", err)
	}
}
