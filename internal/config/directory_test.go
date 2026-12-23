package config

import (
	"strings"
	"testing"
)

const testStore = "[store]\ndir = \"/var/lib/aldap/store\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\nhalf2_file = \"/run/secrets/h2\"\n"

// TestValidate_DirectoryRules covers [directory] and the administrator
// groups of [web.admin] (SPEC §17.1, §17.3, §19.2).
func TestValidate_DirectoryRules(t *testing.T) {
	t.Parallel()
	const second = "[upstream.ad-other]\nservers = [\"ldaps://dc2.example.org:636\"]\nbind_dn = \"CN=svc,DC=example,DC=org\"\nbind_password_env = \"ALDAP_TEST_PW\"\n"
	tests := []struct {
		name string
		body string
		path string
		msg  string
	}{
		{"guard_percent_high", "[directory]\nguard_percent = 101\n" + minimalTOML, "directory.guard_percent", "between 0 and 100"},
		{"guard_percent_negative", "[directory]\nguard_percent = -1\n" + minimalTOML, "directory.guard_percent", "between 0 and 100"},
		{"guard_min_negative", "[directory]\nguard_min_users = -1\n" + minimalTOML, "directory.guard_min_users", "negative"},
		{"admin_without_store", "[web.admin]\nadmin_group = \"CN=Insigno Admins,OU=Groups,DC=example,DC=org\"\n" + minimalTOML, "web.admin.admin_group", "[store] is required"},
		{"viewer_without_store", "[web.admin]\nviewer_group = \"CN=Insigno Viewers,OU=Groups,DC=example,DC=org\"\n" + minimalTOML, "web.admin.viewer_group", "[store] is required"},
		{"admin_bad_dn", testStore + "[web.admin]\nadmin_group = \"not a dn\"\n" + minimalTOML, "web.admin.admin_group", "invalid DN"},
		{"same_group_twice", testStore + "[web.admin]\nadmin_group = \"CN=G,DC=example,DC=org\"\noperator_group = \"cn=g,dc=example,dc=org\"\n" + minimalTOML, "web.admin.operator_group", "one group gives one role"},
		{"two_upstreams", testStore + "[web.admin]\nadmin_group = \"CN=G,DC=example,DC=org\"\n" + minimalTOML + second, "web.admin.upstream", "more than one upstream"},
		{"unknown_upstream", testStore + "[web.admin]\nupstream = \"nope\"\nadmin_group = \"CN=G,DC=example,DC=org\"\n" + minimalTOML, "web.admin.upstream", "unknown upstream"},
		{"upstream_without_groups", "[web.admin]\nupstream = \"ad-main\"\n" + minimalTOML, "web.admin.upstream", "only together"},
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

// TestValidate_DirectoryValid checks the documented forms and defaults.
func TestValidate_DirectoryValid(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, body string }{
		{"defaults", minimalTOML},
		{"guard_off", "[directory]\nguard_percent = 100\nguard_min_users = 0\nrespect_lockout = true\n" + minimalTOML},
		{"admins_one_upstream", testStore + "[web.admin]\nadmin_group = \"CN=Insigno Admins,OU=Groups,DC=example,DC=org\"\noperator_group = \"CN=Insigno Operators,OU=Groups,DC=example,DC=org\"\n" + minimalTOML},
		{"admins_named_upstream", testStore + "[web.admin]\nupstream = \"ad-main\"\nviewer_group = \"CN=Insigno Viewers,OU=Groups,DC=example,DC=org\"\n" + minimalTOML},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := mustLoad(t, tt.body)
			rep := validate(c)
			for _, e := range rep.Errors {
				if strings.HasPrefix(e.Path, "directory") || strings.HasPrefix(e.Path, "web") {
					t.Errorf("unexpected error %s", e)
				}
			}
			if tt.name == "defaults" && (c.Directory.GuardPercent != 20 || c.Directory.GuardMinUsers != 20 || c.Directory.RespectLockout) {
				t.Errorf("defaults = %+v, want 20/20/false (SPEC §15.1)", c.Directory)
			}
		})
	}
}

// TestWebAdmin_Groups checks the role order and the upstream default.
func TestWebAdmin_Groups(t *testing.T) {
	t.Parallel()
	a := WebAdmin{ViewerGroup: "CN=V", AdminGroup: "CN=A"}
	g := a.Groups()
	if len(g) != 2 || g[0].Role != RoleAdmin || g[1].Role != RoleViewer {
		t.Fatalf("Groups = %+v, want admin then viewer", g)
	}
	one := &Config{Upstreams: map[string]*Upstream{"u1": {}}}
	if got := a.UpstreamName(one); got != "u1" {
		t.Errorf("UpstreamName(one upstream) = %q, want u1", got)
	}
	two := &Config{Upstreams: map[string]*Upstream{"u1": {}, "u2": {}}}
	if got := a.UpstreamName(two); got != "" {
		t.Errorf("UpstreamName(two upstreams) = %q, want empty", got)
	}
	if err := (&WebAdmin{AdminGroup: "bad"}).Validate(); err == nil {
		t.Error("WebAdmin.Validate accepted an invalid DN")
	}
	web := Default().Web
	web.Admin.AdminGroup = "CN=A,DC=example,DC=org"
	if err := web.Validate(); err != nil {
		t.Errorf("Web.Validate: %v", err)
	}
	if err := (&Directory{GuardPercent: 50}).Validate(); err != nil {
		t.Errorf("Directory.Validate: %v", err)
	}
}
