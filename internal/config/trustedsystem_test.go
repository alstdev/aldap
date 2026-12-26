package config

import (
	"strings"
	"testing"
)

// systemToken is the token of a trusted system with extra keys.
func systemToken(name, scopes, extra string) string {
	return "[[api.token]]\nname = \"" + name + "\"\ntoken = \"" + strings.Repeat("t", 40) + name + "\"\nscopes = [" + scopes + "]\n" + extra
}

// TestValidate_TrustedSystem covers SPEC §36.1, §36.3 and §36.7 (TESTING
// 313, 314, 364): the scopes, identify_by and fields of the token of a
// trusted system, and approve_by of a profile.
func TestValidate_TrustedSystem(t *testing.T) {
	t.Parallel()
	const (
		apiOn  = "[api]\nenabled = true\nlisten = \"127.0.0.1:8636\"\n"
		from   = "allow_cidrs = [\"192.0.2.10/32\"]\n"
		both   = `"approvals:read", "approvals:decide"`
		byBoth = "approve_by = [\"portal\", \"api:messenger\"]\n"
	)
	good := func(extra string) string {
		return approvalProfile("approve", byBoth) + apiOn + systemToken("messenger", both, from+extra)
	}
	generic := func(body, keys string) string {
		return strings.Replace(body, "[upstream.ad-main]\n", "[upstream.ad-main]\nkind = \"generic\"\n"+keys, 1)
	}
	vaulted := func(body string) string {
		return strings.Replace(body, testStore, testVaultMode+"[vault.policy]\nbreached_check = \"off\"\n", 1)
	}
	tests := []struct {
		name string
		body string
		path string // of the expected error; "" = none for these keys
		msg  string
		warn bool
	}{
		{"good", good(""), "", "", false},
		{"system_only", strings.Replace(good(""), `"portal", `, "", 1), "", "", false},
		{"pairing", strings.Replace(good("identify_by = \"pairing\"\nfields = [\"login\", \"name\", \"mail\"]\n"), `"mail"]`, `"mail", "cn"]`, 1), "", "", false},
		{"identify_unknown", good("identify_by = \"dn\"\n"), "api.token[0].identify_by", "is not one of", false},
		{"field_unknown", good("fields = [\"memberOf\"]\n"), "api.token[0].fields[0]", "is not one of", false},
		{"field_twice", good("fields = [\"mail\", \"mail\"]\n"), "api.token[0].fields[1]", "named twice", false},
		{"login_warns", good("identify_by = \"login\"\n"), "api.token[0].identify_by", "may be given to somebody else", true},
		{"mail_warns", good("identify_by = \"mail\"\n"), "api.token[0].identify_by", "may be given to somebody else", true},
		{"decide_anywhere", strings.Replace(good(""), from, "", 1), "api.token[0].allow_cidrs", "required with the scopes", false},
		{"read_anywhere", approvalProfile("approve", "") + apiOn + systemToken("messenger", `"approvals:read"`, ""), "api.token[0].allow_cidrs", "required with the scopes", false},
		{"decide_with_admin", strings.Replace(good(""), both, both+`, "admin"`, 1), "api.token[0].scopes", "a token of its own", false},
		{"decide_blind", strings.Replace(good(""), both, `"approvals:decide"`, 1), "api.token[0].scopes", "without approvals:read", true},
		{"decide_unused", approvalProfile("approve", "") + apiOn + systemToken("messenger", both, from), "api.token[0].scopes", "no profile takes answers", true},
		{"identify_of_another_token", approvalProfile("approve", "") + apiOn + systemToken("panel", `"status:read"`, "identify_by = \"login\"\n"), "api.token[0].identify_by", "needs the scope", false},
		{"fields_of_another_token", approvalProfile("approve", "") + apiOn + systemToken("panel", `"admin"`, "fields = [\"mail\"]\n"), "api.token[0].fields", "needs the scope", false},
		{"by_nothing", approvalProfile("approve", "approve_by = []\n"), "profile.app.approve_by", "at least one", false},
		{"by_unknown", approvalProfile("approve", "approve_by = [\"mail\"]\n"), "profile.app.approve_by[0]", "must be portal or api:", false},
		{"by_twice", approvalProfile("approve", "approve_by = [\"portal\", \"portal\"]\n"), "profile.app.approve_by[1]", "named twice", false},
		{"by_no_such_token", strings.Replace(good(""), "api:messenger", "api:other", 1), "profile.app.approve_by[1]", "has the scope approvals:decide", false},
		{"by_reading_token", strings.Replace(good(""), both, `"approvals:read"`, 1), "profile.app.approve_by[1]", "has the scope approvals:decide", false},
		{"by_admin_token", strings.Replace(good(""), both, `"admin"`, 1), "profile.app.approve_by[1]", "has the scope approvals:decide", false},
		{"by_without_api", strings.Replace(good(""), "enabled = true", "enabled = false", 1), "profile.app.approve_by[1]", "needs api.enabled", false},
		{"by_without_approval", strings.Replace(good(""), `second_factor = "approve"`, `second_factor = "totp"`, 1), "profile.app.approve_by", "needs second_factor = approve", false},
		{"field_not_kept", good("fields = [\"name\"]\n"), "api.token[0].fields", "name is not kept", true},
		{"mail_not_kept", strings.Replace(good("identify_by = \"mail\"\n"), `, "mail"]`, `]`, 1), "api.token[0].identify_by", "answers for nobody", true},
		{"no_identifier", generic(good(""), ""), "api.token[0].identify_by", "set upstream.ad-main.id_attribute", true},
		{"no_identifier_no_store", strings.Replace(generic(good("identify_by = \"pairing\"\n"), "id_attribute = \"entryUUID\"\n"), testStore, "", 1), "api.token[0].identify_by", "login is what is left", true},
		{"identifier_in_proxy", generic(good("identify_by = \"pairing\"\n"), "id_attribute = \"entryUUID\"\n"), "", "", false},
		{"no_identifier_in_vault", vaulted(generic(good(""), "")), "api.token[0].identify_by", "set upstream.ad-main.id_attribute", true},
		{"identifier_in_vault", vaulted(generic(good(""), "id_attribute = \"entryUUID\"\n")), "", "", false},
		{"nobody_tells", approvalProfile("approve", ""), "profile.app.approve_by", "only while the user page is open", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := Validator{}.Validate(mustLoad(t, tt.body))
			list, want := rep.Errors, tt.path != ""
			if tt.warn {
				list = rep.Warnings
			}
			if want {
				if !hasIssue(list, tt.path, tt.msg) {
					t.Errorf("want %q at %s; got %v", tt.msg, tt.path, list)
				}
				return
			}
			for _, e := range append(rep.Errors, rep.Warnings...) {
				if e.Path != "api.token[0].token" && (strings.HasPrefix(e.Path, "api.token") || strings.HasPrefix(e.Path, "profile.app.approve")) {
					t.Errorf("unexpected %s", e)
				}
			}
		})
	}
}

// TestConfig_ApprovalTokens: only a token that sees requests or passes
// answers on is a trusted system; one of an administrator is not.
func TestConfig_ApprovalTokens(t *testing.T) {
	t.Parallel()
	c := &Config{API: API{Tokens: []APIToken{
		{Name: "panel", Scopes: []string{"admin", ScopeApprovalsRead}},
		{Name: "mail", Scopes: []string{ScopeApprovalsRead}},
		{Name: "messenger", Scopes: []string{ScopeApprovalsRead, ScopeApprovalsDecide}, IdentifyBy: IdentifyPairing},
		{Name: "monitor", Scopes: []string{"status:read"}},
	}}}
	tokens := c.ApprovalTokens()
	names := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		names = append(names, tok.Name+":"+tok.Identify())
	}
	if got := strings.Join(names, " "); got != "mail:id messenger:pairing" {
		t.Errorf("trusted systems %q", got)
	}
	if c.ApprovalToken("panel") != nil || c.ApprovalToken("") != nil || !c.ApprovalToken("messenger").Decides() || c.ApprovalToken("mail").Decides() {
		t.Error("the token of a name")
	}
}
