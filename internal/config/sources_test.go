package config

import (
	"strings"
	"testing"
)

// sourcesTOML is minimalTOML with base_dn and the profile table left open
// for sources.
const sourcesTOML = `
[upstream.ad-main]
servers = ["ldaps://dc1.example.org:636"]
bind_dn = "CN=svc,DC=example,DC=org"
bind_password_env = "ALDAP_TEST_PW"
base_dn = "DC=example,DC=org"

[profile.app]
listen = [":636"]
upstream = "ad-main"
virtual_base = "ou=app,dc=aldap"
%BASES%
[profile.app.attrs]
allow = ["sAMAccountName", "mail"]
%SOURCES%
`

func sourcesConfig(bases, sources string) string {
	return strings.NewReplacer("%BASES%", bases, "%SOURCES%", sources).Replace(sourcesTOML)
}

// TestSources_Accepted: the example of the specification, bases combined
// with sources, nested subtrees without filters.
func TestSources_Accepted(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, bases, sources string }{
		{"spec example", "", `
[[profile.app.sources]]
base = "OU=Office,DC=example,DC=org"
[[profile.app.sources]]
base   = "CN=Users,DC=example,DC=org"
filter = "(|(memberOf=CN=Helpdesk,CN=Users,DC=example,DC=org)(memberOf=CN=Enterprise Admins,CN=Users,DC=example,DC=org))"
`},
		{"bases and sources", `bases = ["OU=Office,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(memberOf:1.2.840.113556.1.4.1941:=CN=Helpdesk,CN=Users,DC=example,DC=org)"
`},
		{"nested without filters", `bases = ["DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "OU=Office,DC=example,DC=org"
`},
		{"hex value without a filtered source", `bases = ["OU=#04064f6666696365,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
`},
		{"shadow bases beside a filtered source", `bases = ["OU=Office,DC=example,DC=org"]`, `
[profile.app.shadow]
bases = ["OU=Office,DC=example,DC=org", "OU=Branch,DC=example,DC=org"]
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cfg := mustLoad(t, sourcesConfig(c.bases, c.sources))
			if rep := validate(cfg); !rep.OK() {
				t.Fatalf("errors: %v", rep.Errors)
			}
		})
	}
	cfg := mustLoad(t, sourcesConfig(`bases = ["OU=Office,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=A*)"
`))
	if got := cfg.Profiles["app"].Sources; len(got) != 1 || got[0].Base != "CN=Users,DC=example,DC=org" || got[0].Filter != "(sn=A*)" {
		t.Errorf("sources = %+v", got)
	}
}

// TestSources_Rejected: every error of ТЗ 2.3 with the key it is reported on.
func TestSources_Rejected(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("(!", 25) + "(sn=a)" + strings.Repeat(")", 25)
	cases := []struct {
		name, bases, sources, path, msg string
	}{
		{"empty base", "", `
[[profile.app.sources]]
filter = "(sn=a)"
`, "profile.app.sources[0].base", "required"},
		{"bad base DN", "", `
[[profile.app.sources]]
base = "not a dn"
`, "profile.app.sources[0].base", ""},
		{"same subtree twice in sources", "", `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
[[profile.app.sources]]
base = "cn=users, dc=example,DC=ORG"
filter = "(sn=a)"
`, "profile.app.sources[1].base", "names the same subtree"},
		{"same subtree in bases and sources", `bases = ["OU=Office,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "ou=office,dc=example,dc=org"
`, "profile.app.sources[0].base", "names the same subtree"},
		{"same subtree twice in bases", `bases = ["OU=Office,DC=example,DC=org", "OU=Office, DC=example, DC=org"]`, "",
			"profile.app.bases[1]", "names the same subtree"},
		{"filtered source under a base", `bases = ["DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.sources[0].base", "overlaps"},
		{"base under a filtered source", `bases = ["OU=Office,CN=Users,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.sources[0].base", "overlaps"},
		{"two sources nested, one filtered", "", `
[[profile.app.sources]]
base = "DC=example,DC=org"
[[profile.app.sources]]
base = "OU=Office,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.sources[1].base", "overlaps"},
		{"filter does not parse", "", `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a"
`, "profile.app.sources[0].filter", ""},
		{"filter too deep", "", `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "` + deep + `"
`, "profile.app.sources[0].filter", "nesting"},
		{"filter too long", "", `
[profile.app.limits]
max_filter_len = 16
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sAMAccountName=abcdefghijklmnop)"
`, "profile.app.sources[0].filter", "bytes"},
		{"base outside base_dn", "", `
[[profile.app.sources]]
base = "OU=Office,DC=other,DC=org"
`, "profile.app.sources[0].base", "not under upstream.ad-main.base_dn"},
		{"virtual_base under a source", "", `
[[profile.app.sources]]
base = "dc=aldap"
`, "profile.app.virtual_base", "sources[0].base"},
		{"no bases nor sources", "", "", "profile.app.bases", "at least one base or source"},
		// The same subtrees spelled with the OIDs or long names of the
		// types, or another case or width: the directory reads them as one.
		{"base over a filtered source, OID types", `bases = ["0.9.2342.19200300.100.1.25=example,0.9.2342.19200300.100.1.25=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.sources[0].base", "overlaps"},
		{"filtered source spelled with long names", `bases = ["CN=Users,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "commonName=Users,domainComponent=example,DC=org"
filter = "(sn=a)"
`, "profile.app.sources[0].base", "names the same subtree"},
		{"filtered source spelled fullwidth", `bases = ["OU=Office,CN=Users,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=\uff35SERS,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.sources[0].base", "overlaps"},
		{"shadow base with OID types", `bases = ["OU=Office,DC=example,DC=org"]`, `
[profile.app.shadow]
bases = ["2.5.4.3=Users,DC=example,DC=org"]
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.shadow.bases[0]", "overlaps"},
		{"hex value in a base", `bases = ["OU=#04064f6666696365,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.bases[0]", "#hex"},
		{"hex value in a filtered source", "", `
[[profile.app.sources]]
base = "CN=#04055573657273,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.sources[0].base", "#hex"},
		{"hex value in a shadow base", `bases = ["OU=Office,DC=example,DC=org"]`, `
[profile.app.shadow]
bases = ["OU=#0406427261636e68,DC=example,DC=org"]
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.shadow.bases[0]", "#hex"},
		{"hex value in a group base", `bases = ["OU=Office,DC=example,DC=org"]`, `
[profile.app.groups.wide.members]
bases = ["DC=#04076578616d706c65,DC=org"]
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.groups.wide.members.bases[0]", "#hex"},
		{"shadow base over a filtered source", `bases = ["OU=Office,DC=example,DC=org"]`, `
[profile.app.shadow]
bases = ["DC=example,DC=org"]
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`, "profile.app.shadow.bases[0]", "overlaps profile.app.sources[0].base"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := loadString(t, sourcesConfig(c.bases, c.sources))
			if err != nil {
				// Loading validates too: the error must name the key.
				if !strings.Contains(err.Error(), c.path) || !strings.Contains(err.Error(), c.msg) {
					t.Fatalf("load error %v, want %s: %s", err, c.path, c.msg)
				}
				return
			}
			rep := validate(cfg)
			if !hasIssue(rep.Errors, c.path, c.msg) {
				t.Fatalf("errors %v, want %s: %s", rep.Errors, c.path, c.msg)
			}
		})
	}
}

// TestSources_BaseOutsideBaseDN: a bases entry outside the upstream base_dn
// is reported as a warning (SPEC §3.1), a source as an error.
func TestSources_BaseOutsideBaseDN(t *testing.T) {
	t.Parallel()
	cfg := mustLoad(t, sourcesConfig(`bases = ["OU=Office,DC=other,DC=org"]`, ""))
	rep := validate(cfg)
	if !rep.OK() || !hasIssue(rep.Warnings, "profile.app.bases[0]", "not under upstream.ad-main.base_dn") {
		t.Errorf("errors %v warnings %v", rep.Errors, rep.Warnings)
	}
}

// TestSources_UnknownKey: a misspelled key of a source is an error, not a
// silently ignored filter.
func TestSources_UnknownKey(t *testing.T) {
	t.Parallel()
	_, err := loadString(t, sourcesConfig("", `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filtr = "(sn=a)"
`))
	if err == nil || !strings.Contains(err.Error(), "filtr") {
		t.Fatalf("err = %v, want unknown key filtr", err)
	}
}

// TestSources_RequireMembershipWarning: a source filter hides accounts
// that can still bind by UPN where membership is not required.
func TestSources_RequireMembershipWarning(t *testing.T) {
	t.Parallel()
	cfg := mustLoad(t, sourcesConfig("", `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`))
	if rep := validate(cfg); hasIssue(rep.Warnings, "profile.app.user_bind.require_membership", "sources") {
		t.Errorf("by default: warnings %v", rep.Warnings)
	}
	cfg.Profiles["app"].UserBind.RequireMembership = false
	if rep := validate(cfg); !hasIssue(rep.Warnings, "profile.app.user_bind.require_membership", "sources") {
		t.Errorf("warnings %v", rep.Warnings)
	}
}

// TestProfileSource_Validate: the section validator of one source.
func TestProfileSource_Validate(t *testing.T) {
	t.Parallel()
	ok := ProfileSource{Base: "CN=Users,DC=example,DC=org", Filter: "(sn=a)"}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid source: %v", err)
	}
	for _, bad := range []ProfileSource{{Filter: "(sn=a)"}, {Base: "x"}, {Base: "CN=Users,DC=example,DC=org", Filter: "("}} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// TestSources_NotFromEnvironment: no environment variable sets or changes
// sources. A variable that looks like one is an unknown key, or names
// another (new, incomplete) profile that fails validation.
func TestSources_NotFromEnvironment(t *testing.T) {
	t.Parallel()
	body := sourcesConfig(`bases = ["OU=Office,DC=example,DC=org"]`, `
[[profile.app.sources]]
base = "CN=Users,DC=example,DC=org"
filter = "(sn=a)"
`)
	for _, env := range []string{
		"ALDAP_PROFILE_APP_SOURCES=CN=Users,DC=example,DC=org",
		"ALDAP_PROFILE_APP_SOURCES_BASE=CN=Users,DC=example,DC=org",
		"ALDAP_PROFILE_APP_SOURCES_FILTER=(sn=*)",
		"ALDAP_PROFILE_APP_SOURCES_0_FILTER=(sn=*)",
	} {
		cfg, err := loadString(t, body, env)
		if err != nil {
			continue
		}
		for name, p := range cfg.Profiles {
			want := 0
			if name == "app" {
				want = 1
			}
			if len(p.Sources) != want || (want == 1 && p.Sources[0].Filter != "(sn=a)") {
				t.Errorf("%s: profile %s sources = %+v", env, name, p.Sources)
			}
		}
		if validate(cfg).OK() {
			t.Errorf("%s: accepted", env)
		}
	}
}

// TestValidate_DefaultDomainNoEffect: default_domain is accepted (existing
// configurations load) and reported as having no effect (audit F2).
func TestValidate_DefaultDomainNoEffect(t *testing.T) {
	t.Parallel()
	cfg := mustLoad(t, sourcesConfig(`bases = ["OU=Office,DC=example,DC=org"]`, `
[profile.app.user_bind]
default_domain = "example.org"
`))
	rep := validate(cfg)
	if !rep.OK() || !hasIssue(rep.Warnings, "profile.app.user_bind.default_domain", "no effect") {
		t.Errorf("errors %v warnings %v", rep.Errors, rep.Warnings)
	}
	cfg = mustLoad(t, sourcesConfig(`bases = ["OU=Office,DC=example,DC=org"]`, ""))
	if hasIssue(validate(cfg).Warnings, "profile.app.user_bind.default_domain", "") {
		t.Error("warning without default_domain")
	}
}
