package config

import (
	"fmt"
	"strings"
	"testing"
)

// TestValidate_WideNetworks: every list of networks refuses /0 and warns
// about a network wider than any private one and about an address with a
// prefix length that is not the first of its network; ordinary entries
// pass without a word.
func TestValidate_WideNetworks(t *testing.T) {
	t.Parallel()
	const prof = "[profile.p]\nlisten=[\":1\"]\n"
	for _, tc := range []struct{ path, body string }{
		{"ratelimit.allow_cidrs", "[ratelimit]\nallow_cidrs = %s\n"},
		{"ratelimit.lockdown.allow_cidrs", "[ratelimit.lockdown]\nauto = true\nallow_cidrs = %s\n"},
		{"ids.client_ip_masked.ignore_cidrs", "[ids.client_ip_masked]\nignore_cidrs = %s\n"},
		{"profile.p.proxy_protocol.trusted_cidrs", prof + "[profile.p.proxy_protocol]\nenabled = true\ntrusted_cidrs = %s\n"},
		{"profile.p.ratelimit.allow_cidrs", prof + "[profile.p.ratelimit]\nallow_cidrs = %s\n"},
		{"profile.p.ratelimit.lockdown.allow_cidrs", prof + "[profile.p.ratelimit.lockdown]\nallow_cidrs = %s\n"},
		{"api.token[0].allow_cidrs", "[[api.token]]\nname=\"t\"\ntoken_env=\"T\"\nscopes=[\"approvals:decide\"]\nallow_cidrs = %s\n"},
		{"web.client[0].allow_cidrs", "[[web.client]]\nname=\"c\"\ntoken_file=\"/x\"\nrole=\"portal\"\nallow_cidrs = %s\n"},
		{"web.portal.self_enroll_cidrs", "[web.portal]\nself_enroll_until = \"2099-01-01T00:00:00Z\"\nself_enroll_cidrs = %s\n"},
	} {
		about := func(list string) (errs, warnings string) {
			cfg, err := loadString(t, fmt.Sprintf(tc.body, list))
			if err != nil {
				t.Fatalf("%s: %v", tc.path, err)
			}
			rep := validate(cfg)
			join := func(all []Issue) string {
				var out []string
				for _, i := range all {
					if strings.HasPrefix(i.Path, tc.path+"[") {
						out = append(out, i.String())
					}
				}
				return strings.Join(out, "; ")
			}
			return join(rep.Errors), join(rep.Warnings)
		}
		for _, all := range []string{`["0.0.0.0/0"]`, `["::/0"]`} {
			if errs, _ := about(all); !strings.Contains(errs, "matches every address") {
				t.Errorf("%s = %s: errors %q", tc.path, all, errs)
			}
		}
		for list, want := range map[string]string{
			`["0.0.0.0/1", "128.0.0.0/1"]`: "wider than any private network",
			`["10.0.0.0/7"]`:               "wider than any private network",
			`["2000::/3"]`:                 "wider than any private network",
			`["10.0.0.5/8"]`:               "means the whole network 10.0.0.0/8",
			`["2001:db8::1/64"]`:           "means the whole network 2001:db8::/64",
		} {
			if errs, warnings := about(list); errs != "" || !strings.Contains(warnings, want) {
				t.Errorf("%s = %s: errors %q, warnings %q", tc.path, list, errs, warnings)
			}
		}
		if errs, warnings := about(`["10.0.0.0/8", "fc00::/7", "192.0.2.7/32", "192.0.2.7", "2001:db8::1"]`); errs != "" || warnings != "" {
			t.Errorf("%s: ordinary entries: errors %q, warnings %q", tc.path, errs, warnings)
		}
	}
}
