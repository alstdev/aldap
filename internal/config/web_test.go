package config

import (
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

// A token of 32 bytes, a hash and a 2FA secret that pass the checks.
const (
	webToken  = "S3CR3T-web-0123456789abcdef012345"
	webHash   = "$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHRzb21lc2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
	webSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
)

func webClient(role string) string {
	return "[[web.client]]\nname = \"" + role + "\"\nrole = \"" + role + "\"\ntoken = \"" + webToken + "\"\n"
}

const webListen = "[web]\nlisten = \"127.0.0.1:8644\"\n[web.tls]\nbuiltin = true\n"

const webEmergency = "[web.admin]\nemergency_user = \"rescue\"\nemergency_password_hash = \"" + webHash + "\"\nemergency_totp_secret = \"" + webSecret + "\"\n"

// TestValidate_WebRules covers [web], [[web.client]] and the emergency
// administrator of [web.admin] (SPEC §19.2, §20.2).
func TestValidate_WebRules(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		path string
		msg  string
	}{
		{"client_without_listen", webClient("admin"), "web.listen", "required with [[web.client]]"},
		{"listen_without_tls", "[web]\nlisten = \"127.0.0.1:8644\"\n" + webClient("admin"), "web.tls", "TLS is mandatory"},
		{"listen_bad", "[web]\nlisten = \"nowhere\"\n[web.tls]\nbuiltin = true\n", "web.listen", "not host:port"},
		{"tls_cert_without_key", "[web]\nlisten = \"127.0.0.1:8644\"\n[web.tls]\ncert = \"/etc/aldap/web.crt\"\n", "web.tls.cert", "set together"},
		{"tls_both", "[web]\nlisten = \"127.0.0.1:8644\"\n[web.tls]\nbuiltin = true\ncert = \"/etc/aldap/web.crt\"\nkey = \"/etc/aldap/web.key\"\n", "web.tls.builtin", "cannot be combined"},
		{"client_no_name", webListen + "[[web.client]]\nrole = \"admin\"\ntoken = \"" + webToken + "\"\n", "web.client[0].name", "required"},
		{"client_name_space", webListen + "[[web.client]]\nname = \"a b\"\nrole = \"admin\"\ntoken = \"" + webToken + "\"\n", "web.client[0].name", "without spaces"},
		{"client_name_twice", webListen + webClient("admin") + webClient("admin"), "web.client[1].name", "already used"},
		{"client_role_unknown", webListen + "[[web.client]]\nname = \"x\"\nrole = \"root\"\ntoken = \"" + webToken + "\"\n", "web.client[0].role", "not one of"},
		{"client_no_token", webListen + "[[web.client]]\nname = \"x\"\nrole = \"admin\"\n", "web.client[0].token", "required"},
		{"client_short_token", webListen + "[[web.client]]\nname = \"x\"\nrole = \"admin\"\ntoken = \"short\"\n", "web.client[0].token", "at least 32 bytes"},
		{"client_bad_cidr", webListen + "[[web.client]]\nname = \"x\"\nrole = \"admin\"\ntoken = \"" + webToken + "\"\nallow_cidrs = [\"10.0.0.0/33\"]\n", "web.client[0].allow_cidrs[0]", ""},
		{"portal_in_proxy", webListen + webClient("portal"), "web.client[0].role", "in proxy it needs [store] and a profile with second_factor"},
		{"emergency_user_only", "[web.admin]\nemergency_user = \"rescue\"\n", "web.admin.emergency_password_hash", "required"},
		{"emergency_no_code", "[web.admin]\nemergency_user = \"rescue\"\nemergency_password_hash = \"" + webHash + "\"\n", "web.admin.emergency_totp_secret", "required"},
		{"emergency_no_user", "[web.admin]\nemergency_password_hash = \"" + webHash + "\"\nemergency_totp_secret = \"" + webSecret + "\"\n", "web.admin.emergency_user", "required"},
		{"emergency_bad_hash", "[web.admin]\nemergency_user = \"rescue\"\nemergency_password_hash = \"plain\"\nemergency_totp_secret = \"" + webSecret + "\"\n", "web.admin.emergency_password_hash", "argon2id PHC"},
		{"emergency_short_secret", "[web.admin]\nemergency_user = \"rescue\"\nemergency_password_hash = \"" + webHash + "\"\nemergency_totp_secret = \"JBSWY3DP\"\n", "web.admin.emergency_totp_secret", "at least 160 bits"},
		{"emergency_user_space", strings.Replace(webEmergency, "rescue", "res cue", 1), "web.admin.emergency_user", "without spaces"},
		{"idle_short", "[web.admin]\nsession_idle = \"59s\"\n", "web.admin.session_idle", "between 1m0s and 1h0m0s"},
		{"idle_long", "[web.admin]\nsession_idle = \"61m\"\n", "web.admin.session_idle", "between 1m0s and 1h0m0s"},
		{"max_below_idle", "[web.admin]\nsession_idle = \"30m\"\nsession_max = \"29m\"\n", "web.admin.session_max", "between session_idle and 24h0m0s"},
		{"max_long", "[web.admin]\nsession_max = \"25h\"\n", "web.admin.session_max", "between session_idle and 24h0m0s"},
		{"step_up_short", "[web.admin]\nstep_up_after = \"30s\"\n", "web.admin.step_up_after", "between 1m0s and 1h0m0s"},
		{"step_up_long", "[web.admin]\nstep_up_after = \"2h\"\n", "web.admin.step_up_after", "between 1m0s and 1h0m0s"},
		{"proof_short", "[web.admin]\nsession_proof = \"30s\"\n", "web.admin.session_proof", "between 1m0s and 15m0s"},
		{"proof_long", "[web.admin]\nsession_proof = \"16m\"\n", "web.admin.session_proof", "between 1m0s and 15m0s"},
		{"permit_short", "[web.admin]\npermit_max = \"30s\"\n", "web.admin.permit_max", "between 1m0s and 1h0m0s"},
		{"permit_long", "[web.admin]\npermit_max = \"61m\"\n", "web.admin.permit_max", "between 1m0s and 1h0m0s"},
		{"portal_idle_short", "[web.portal]\nsession_idle = \"59s\"\n", "web.portal.session_idle", "between 1m0s and 1h0m0s"},
		{"portal_idle_long", "[web.portal]\nsession_idle = \"61m\"\nsession_max = \"2h\"\n", "web.portal.session_idle", "between 1m0s and 1h0m0s"},
		{"portal_max_below_idle", "[web.portal]\nsession_idle = \"30m\"\nsession_max = \"29m\"\n", "web.portal.session_max", "between session_idle and 24h0m0s"},
		{"portal_max_long", "[web.portal]\nsession_max = \"25h\"\n", "web.portal.session_max", "between session_idle and 24h0m0s"},
		{"portal_org_long", "[web.portal]\norg_name = \"" + strings.Repeat("x", 129) + "\"\n", "web.portal.org_name", "at most 128 characters"},
		{"portal_url_http", "[web.portal]\nbase_url = \"http://password.example.org\"\n", "web.portal.base_url", "https://host"},
		{"portal_url_path", "[web.portal]\nbase_url = \"https://password.example.org/\"\n", "web.portal.base_url", "without a path"},
		{"portal_url_page", "[web.portal]\nbase_url = \"https://password.example.org/set-password\"\n", "web.portal.base_url", "without a path"},
		{"portal_url_query", "[web.portal]\nbase_url = \"https://password.example.org?x=1\"\n", "web.portal.base_url", "without a path"},
		{"portal_url_fragment", "[web.portal]\nbase_url = \"https://password.example.org#x\"\n", "web.portal.base_url", "without a path"},
		{"portal_url_user", "[web.portal]\nbase_url = \"https://user@password.example.org\"\n", "web.portal.base_url", "without a path"},
		{"portal_url_no_host", "[web.portal]\nbase_url = \"https://:8443\"\n", "web.portal.base_url", "https://host"},
		{"portal_url_port", "[web.portal]\nbase_url = \"https://password.example.org:70000\"\n", "web.portal.base_url", "port must be 1-65535"},
		{"portal_url_empty_port", "[web.portal]\nbase_url = \"https://password.example.org:\"\n", "web.portal.base_url", "https://host"},
		{"portal_url_space", "[web.portal]\nbase_url = \"https://password.example.org \"\n", "web.portal.base_url", "https://host"},
		{"portal_url_long", "[web.portal]\nbase_url = \"https://" + strings.Repeat("a", 250) + ".example.org\"\n", "web.portal.base_url", "at most 255 characters"},
		{"portal_org_newline", "[web.portal]\norg_name = \"Example\\nOrg\"\n", "web.portal.org_name", "control characters"},
		{"portal_subtitle_long", "[web.portal.subtitle]\nuk = \"" + strings.Repeat("x", 129) + "\"\n", "web.portal.subtitle.uk", "at most 128 characters"},
		{"portal_subtitle_newline", "[web.portal.subtitle]\nen = \"Help\\ndesk\"\n", "web.portal.subtitle.en", "control characters"},
		{"portal_style", "[web.portal]\nstyle = \"round\"\n", "web.portal.style", "is not one of plain, glass"},
		{"portal_color", "[web.portal]\ncolor = \"#2457d6\"\n", "web.portal.color", "is not one of blue, pine, grass, graphite, ocean, violet, plum, copper, amber, olive, night, azure, coffee"},
		{"portal_color_case", "[web.portal]\ncolor = \"Blue\"\n", "web.portal.color", "is not one of"},
		{"portal_background", "[web.portal]\nbackground = \"\"\n", "web.portal.background", "is not one of soft, dawn, halo, aurora, sunset, diagonal, pearl, deep, flat"},
		{"portal_password_name", "[web.portal]\ndirectory_password_name = \"Active Directory\"\n", "web.portal.directory_password_name", "is not one of work, computer, mail, computer_mail, remote_desktop, vpn, wifi"},
		{"portal_password_name_empty", "[web.portal]\ndirectory_password_name = \"\"\n", "web.portal.directory_password_name", "is not one of"},
		{"portal_hint", "[web.portal]\nusername_hint = \"j.smith\"\n", "web.portal.username_hint", "is not one of computer, support, apps, none, custom"},
		{"portal_hint_no_text", "[web.portal]\nusername_hint = \"custom\"\n", "web.portal.username_hint_text.uk", "must not be empty"},
		{"portal_hint_one_language", "[web.portal]\nusername_hint = \"custom\"\nusername_hint_text = { uk = \"Номер\" }\n", "web.portal.username_hint_text.en", "must not be empty"},
		{"portal_hint_blank", "[web.portal]\nusername_hint = \"custom\"\nusername_hint_text = { uk = \"Номер\", en = \"  \" }\n", "web.portal.username_hint_text.en", "must not be empty"},
		{"portal_hint_unused", "[web.portal]\nusername_hint = \"support\"\nusername_hint_text = { uk = \"Номер\" }\n", "web.portal.username_hint_text.uk", "needs username_hint = custom"},
		{"portal_hint_unused_default", "[web.portal]\nusername_hint_text = { en = \"The number\" }\n", "web.portal.username_hint_text.en", "needs username_hint = custom"},
		{"portal_hint_long", "[web.portal]\nusername_hint = \"custom\"\nusername_hint_text = { uk = \"" + strings.Repeat("я", 129) + "\", en = \"x\" }\n", "web.portal.username_hint_text.uk", "at most 128 characters"},
		{"portal_hint_newline", "[web.portal]\nusername_hint = \"custom\"\nusername_hint_text = { uk = \"a\\nb\", en = \"x\" }\n", "web.portal.username_hint_text.uk", "control characters"},
		{"portal_contacts_long", "[web.portal]\nsupport_contacts = \"" + strings.Repeat("x", 513) + "\"\n", "web.portal.support_contacts", "at most 512 characters"},
		{"portal_contacts_control", "[web.portal]\nsupport_contacts = \"a\\u0007b\"\n", "web.portal.support_contacts", "control characters"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("no error at %s containing %q; errors: %v", tt.path, tt.msg, rep.Errors)
			}
		})
	}
}

// TestValidate_WebAccepted covers the configurations that load: the
// defaults, a panel with the emergency administrator and a user page in
// vault mode. A [web] section never changes the mode (SPEC §15.1).
func TestValidate_WebAccepted(t *testing.T) {
	t.Parallel()
	def := mustLoad(t, "")
	if a := def.Web.Admin; a.SessionIdle.D() != 15*time.Minute || a.SessionMax.D() != 8*time.Hour || a.StepUpAfter.D() != 10*time.Minute {
		t.Errorf("defaults = %v/%v/%v, want 15m/8h/10m (SPEC §15.4)", a.SessionIdle, a.SessionMax, a.StepUpAfter)
	}
	if rep := validate(def); hasIssuePrefix(rep.Errors, "web") || hasIssuePrefix(rep.Warnings, "web") {
		t.Errorf("an empty [web] reports issues: %v %v", rep.Errors, rep.Warnings)
	}
	page := mustLoad(t, "[web.portal]\nsession_idle = \"5m\"\nsession_max = \"30m\"\norg_name = \"Example Org\"\nsupport_contacts = \"Help desk\\nroom 12\"\n[vault.generator]\nkind = \"chars\"\nwords = 8\nlength = 128\n")
	if rep := validate(page); hasIssuePrefix(rep.Errors, "web") || hasIssuePrefix(rep.Errors, "vault.generator") {
		t.Errorf("[web.portal] and [vault.generator]: %v", rep.Errors)
	}
	for _, addr := range []string{"https://password.example.org", "https://password.example.org:8443", "https://[2001:db8::1]:8443", "https://192.0.2.10"} {
		c := mustLoad(t, "[web.portal]\nbase_url = \""+addr+"\"\n")
		if rep := validate(c); hasIssuePrefix(rep.Errors, "web") || c.Web.Portal.BaseURL != addr {
			t.Errorf("base_url %s: %v", addr, rep.Errors)
		}
	}
	// The background has no effect with the style glass; it is kept and the
	// check says nothing about it (SPEC §40.3, TESTING.md 421).
	for _, background := range PortalBackgrounds {
		c := mustLoad(t, "[web.portal]\nstyle = \"glass\"\nbackground = \""+background+"\"\n")
		if rep := validate(c); hasIssuePrefix(rep.Errors, "web") || hasIssuePrefix(rep.Warnings, "web") || c.Web.Portal.Background != background {
			t.Errorf("glass with the background %s: %v %v", background, rep.Errors, rep.Warnings)
		}
	}
	if p := page.Web.Portal; p.SessionIdle.D() != 5*time.Minute || p.OrgName != "Example Org" || p.SupportContacts != "Help desk\nroom 12" || page.Vault.Generator.Kind != "chars" {
		t.Errorf("[web.portal] = %+v, generator = %+v", p, page.Vault.Generator)
	}
	for _, s := range []interface{ Validate() error }{&page.Web.Portal, &page.Vault.Generator} {
		if err := s.Validate(); err != nil {
			t.Errorf("section check: %v", err)
		}
	}
	if err := (&WebPortal{}).Validate(); err == nil {
		t.Error("an empty [web.portal] passed the check of the section")
	}
	panel := mustLoad(t, webListen+webClient("admin")+webEmergency)
	rep := validate(panel)
	if hasIssuePrefix(rep.Errors, "web") {
		t.Errorf("panel with the emergency administrator: %v", rep.Errors)
	}
	if panel.Server.Mode != "proxy" {
		t.Errorf("mode = %q: [web] must not change it", panel.Server.Mode)
	}
	for _, p := range []string{"web.client[0].token", "web.admin.emergency_password_hash", "web.admin.emergency_totp_secret"} {
		if !hasIssue(rep.Warnings, p, "inline secret") {
			t.Errorf("no inline-secret warning at %s: %v", p, rep.Warnings)
		}
	}
	if rep := validate(mustLoad(t, webListen+webClient("admin"))); !hasIssue(rep.Warnings, "web.admin", "no administrator can sign in") {
		t.Errorf("an admin panel nobody can sign in to is not reported: %v", rep.Warnings)
	}
	if rep := validate(mustLoad(t, webListen)); !hasIssue(rep.Warnings, "web.client", "nothing can call") {
		t.Errorf("a listener without clients is not reported: %v", rep.Warnings)
	}
	portal := validate(mustLoad(t, testVaultMode+"[vault.policy]\nbreached_check = \"off\"\n"+webListen+webClient("portal")))
	if hasIssuePrefix(portal.Errors, "web") {
		t.Errorf("user page in vault mode: %v", portal.Errors)
	}
}

// TestWeb_SecretsMasked checks that the rendered configuration shows no
// token, hash or 2FA secret.
func TestWeb_SecretsMasked(t *testing.T) {
	t.Parallel()
	cfg := mustLoad(t, webListen+webClient("admin")+webEmergency)
	var out strings.Builder
	if err := toml.NewEncoder(&out).Encode(cfg); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{webToken, webHash, webSecret} {
		if strings.Contains(out.String(), s) {
			t.Errorf("rendered configuration contains a secret (%d bytes)", len(s))
		}
	}
}

// TestPortalUsernameHint: without the key the hint under the user name
// follows the kinds of the directories, and the name of their password has
// one default for all of them (SPEC §40.4, §40.5, TESTING.md 413, 415).
func TestPortalUsernameHint(t *testing.T) {
	t.Parallel()
	const own = "[web.portal]\nusername_hint = \"custom\"\nusername_hint_text = { uk = \"Номер перепустки\", en = \"The number on your badge\" }\n"
	generic := strings.Replace(minimalTOML, "[upstream.ad-main]\n", "[upstream.ad-main]\nkind = \"generic\"\n", 1)
	second := "[upstream.other]\nkind = \"generic\"\nservers = [\"ldaps://ldap.example.org:636\"]\n"
	for name, tc := range map[string]struct{ body, want string }{
		"ad":              {minimalTOML, UsernameHintComputer},
		"generic":         {generic, UsernameHintSupport},
		"ad and generic":  {minimalTOML + second, UsernameHintSupport},
		"own directory":   {standaloneTOML, UsernameHintSupport},
		"the key is kept": {"[web.portal]\nusername_hint = \"none\"\n" + minimalTOML, UsernameHintNone},
		"own text":        {own + minimalTOML, UsernameHintCustom},
	} {
		c := mustLoad(t, tc.body)
		if got := c.PortalUsernameHint(); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		if got := c.Web.Portal.DirectoryPasswordName; got != "work" {
			t.Errorf("%s: the password of the directory is called %q", name, got)
		}
		if rep := validate(c); hasIssuePrefix(rep.Errors, "web.portal") || hasIssuePrefix(rep.Warnings, "web.portal") {
			t.Errorf("%s: %v %v", name, rep.Errors, rep.Warnings)
		}
	}
	c := mustLoad(t, "[web.portal]\ndirectory_password_name = \"vpn\"\n"+standaloneTOML)
	if rep := validate(c); !hasIssue(rep.Warnings, "web.portal.directory_password_name", "has no effect") {
		t.Errorf("a name without another directory: %v", rep.Warnings)
	}
}

// TestLoad_PortalInstall is a part of TESTING.md 440: the user page offers
// to install itself only when the file says true, and nothing but true and
// false is taken.
func TestLoad_PortalInstall(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{"": false, "[web.portal]\ninstall = false\n": false, "[web.portal]\ninstall = true\n": true} {
		if got := mustLoad(t, body).Web.Portal.Install; got != want {
			t.Errorf("%q: %v", body, got)
		}
	}
	for _, v := range []string{`"true"`, `"yes"`, "1", `""`, "[true]"} {
		if _, err := loadString(t, "[web.portal]\ninstall = "+v+"\n"); err == nil {
			t.Errorf("install = %s is taken", v)
		}
	}
}
