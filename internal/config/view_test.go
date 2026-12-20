package config

import (
	"strings"
	"testing"
)

// TestView_KeysAndOrigins is TESTING.md 266 and 270: the view of the
// configuration gives every key with where it comes from and never the
// value of a secret.
func TestView_KeysAndOrigins(t *testing.T) {
	const inline = "inline-service-password-of-the-view-test"
	file := "[api]\nlisten = \"127.0.0.1:9000\"\n" +
		"[[api.token]]\nname = \"ops\"\ntoken_file = \"/run/secrets/ops\"\nscopes = [\"status:read\"]\nallow_cidrs = [\"192.0.2.0/24\"]\n" +
		"[upstream.ad]\nservers = [\"ldaps://dc.example.org\"]\nbind_dn = \"cn=svc,dc=example,dc=org\"\nbind_password = \"" + inline + "\"\n" +
		"[profile.app]\nlisten = [\":636\"]\nupstream = \"ad\"\nhoneytokens = [\"trap.user\"]\n"
	cfg, err := Loader{ReadFile: func(string) ([]byte, error) { return []byte(file), nil },
		Environ: func() []string { return []string{"ALDAP_WEB_ADMIN_PERMIT_MAX=30m"} }}.Load("aldap.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]KeyView{}
	for _, k := range cfg.View() {
		if strings.Contains(k.Value, inline) {
			t.Fatalf("%s shows the value of a secret", k.Key)
		}
		got[k.Key] = k
	}
	for _, tc := range []struct {
		key, value, origin string
		secret             bool
	}{
		{"api.listen", `"127.0.0.1:9000"`, OriginFile, false},
		{"api.token[0].name", `"ops"`, OriginFile, false},
		{"api.token[0].token_file", `"/run/secrets/ops"`, OriginFile, false},
		{"api.token[0].allow_cidrs", `["192.0.2.0/24"]`, OriginFile, false},
		{"upstream.ad.bind_password", "", OriginFile, true},
		{"upstream.ad.kind", `"ad"`, "", false},
		{"profile.app.honeytokens", `["trap.user"]`, OriginFile, false},
		{"web.admin.permit_max", `"30m0s"`, OriginEnvironment, false},
		{"web.admin.session_proof", `"5m0s"`, "", false},
	} {
		t.Run(tc.key, func(t *testing.T) {
			k, ok := got[tc.key]
			if !ok {
				t.Fatalf("no row")
			}
			if k.Value != tc.value || k.Origin != tc.origin || k.Secret != tc.secret {
				t.Errorf("got %+v, want value %s origin %q secret %v", k, tc.value, tc.origin, tc.secret)
			}
		})
	}
	if _, ok := got["api.token[0].token"]; ok {
		t.Error("a secret that is not set has a row")
	}
}

// TestView_AllKeys is TESTING.md 342: the console lists every key of the
// configuration, not only the keys set, each with the pattern of its
// hint, and never the value of a secret.
func TestView_AllKeys(t *testing.T) {
	const inline = "inline-service-password-of-the-view-test"
	file := "[api]\nlisten = \"127.0.0.1:9000\"\n" +
		"[[api.token]]\nname = \"ops\"\ntoken_file = \"/run/secrets/ops\"\nscopes = [\"status:read\"]\n" +
		"[upstream.ad]\nservers = [\"ldaps://dc.example.org\"]\nbind_dn = \"cn=svc,dc=example,dc=org\"\nbind_password = \"" + inline + "\"\n" +
		"[profile.app]\nlisten = [\":636\"]\nupstream = \"ad\"\n[profile.app.attrs]\nallow = [\"mail\"]\nmap = { mail = \"userPrincipalName\" }\n"
	cfg, err := Loader{ReadFile: func(string) ([]byte, error) { return []byte(file), nil },
		Environ: func() []string { return nil }}.Load("aldap.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]bool{}
	for _, d := range Keys() {
		docs[d.Path] = true
	}
	all := cfg.ViewAll()
	got := map[string]KeyView{}
	patterns := map[string]bool{}
	var holders []string
	for _, k := range all {
		if strings.Contains(k.Value, inline) || k.Secret && k.Value != "" {
			t.Fatalf("%s shows the value of a secret", k.Key)
		}
		if !docs[k.Pattern] {
			t.Errorf("%s: pattern %q is not a key of docs/config.md", k.Key, k.Pattern)
		}
		if k.Empty && k.Value != "" {
			t.Errorf("%s: empty with the value %s", k.Key, k.Value)
		}
		if k.Empty && (strings.HasSuffix(k.Pattern, "[]") || strings.HasSuffix(k.Pattern, "<name>")) {
			holders = append(holders, k.Pattern+".")
		}
		got[k.Key] = k
		patterns[k.Pattern] = true
	}
	for _, d := range Keys() {
		if d.Type == "table" || d.Type == "array of tables" || patterns[d.Path] {
			continue
		}
		held := false
		for _, h := range holders {
			held = held || strings.HasPrefix(d.Path, h)
		}
		if !held {
			t.Errorf("%s has no row", d.Path)
		}
	}
	for _, tc := range []struct {
		key, pattern, value, origin string
		secret, empty               bool
	}{
		{"api.listen", "api.listen", `"127.0.0.1:9000"`, OriginFile, false, false},
		{"api.token[0].token", "api.token[].token", "", "", true, true},
		{"api.token[0].token_file", "api.token[].token_file", `"/run/secrets/ops"`, OriginFile, false, false},
		{"upstream.ad.bind_password", "upstream.<name>.bind_password", "", OriginFile, true, false},
		{"server.include", "server.include", "", "", false, true},
		{"events.webhook", "events.webhook[]", "", "", false, true},
		{"profile.app.attrs.map.mail", "profile.<name>.attrs.map", `"userPrincipalName"`, OriginFile, false, false},
		{"profile.app.attrs.mask", "profile.<name>.attrs.mask", "", "", false, true},
		{"profile.app.groups", "profile.<name>.groups.<name>", "", "", false, true},
		{"profile.app.honeytokens", "profile.<name>.honeytokens", "", "", false, true},
	} {
		t.Run(tc.key, func(t *testing.T) {
			k, ok := got[tc.key]
			if !ok {
				t.Fatalf("no row")
			}
			if k.Pattern != tc.pattern || k.Value != tc.value || k.Origin != tc.origin || k.Secret != tc.secret || k.Empty != tc.empty {
				t.Errorf("got %+v, want pattern %s value %s origin %q secret %v empty %v", k, tc.pattern, tc.value, tc.origin, tc.secret, tc.empty)
			}
		})
	}
	for _, k := range cfg.View() {
		if k.Pattern != "" || k.Empty {
			t.Errorf("View fills what ViewAll does: %+v", k)
		}
	}
}

// TestProfile_AllSettings is TESTING.md 342 for the page of an
// application: every key of the profile, each with its pattern; a secret
// and a trap account that are not set have a row like the ones set.
func TestProfile_AllSettings(t *testing.T) {
	file := "[upstream.ad]\nservers = [\"ldaps://dc.example.org\"]\n" +
		"[profile.app]\nlisten = [\":636\"]\nupstream = \"ad\"\n[profile.app.client_bind]\ndn = \"cn=app,dc=aldap\"\npassword = \"S3CR3T-profile-view-7c1e\"\n" +
		"[profile.trap]\nlisten = [\":1636\"]\nupstream = \"ad\"\nhoneytokens = [\"trap.user\"]\n"
	cfg, err := Loader{ReadFile: func(string) ([]byte, error) { return []byte(file), nil },
		Environ: func() []string { return nil }}.Load("aldap.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]bool{}
	for _, d := range Keys() {
		docs[d.Path] = true
	}
	rows := map[string]map[string]ProfileSetting{}
	for _, name := range []string{"app", "trap"} {
		rows[name] = map[string]ProfileSetting{}
		patterns := map[string]bool{}
		var holders []string
		for _, s := range cfg.Profiles[name].AllSettings() {
			if strings.Contains(s.Value, "S3CR3T") || s.Secret && s.Value != "" {
				t.Fatalf("%s: %s shows the value of a secret", name, s.Key)
			}
			if !docs[s.Pattern] || !strings.HasPrefix(s.Pattern, profilePattern) {
				t.Errorf("%s: %s: pattern %q is not a key of a profile in docs/config.md", name, s.Key, s.Pattern)
			}
			if s.Empty && (strings.HasSuffix(s.Pattern, "[]") || strings.HasSuffix(s.Pattern, "<name>")) {
				holders = append(holders, s.Pattern+".")
			}
			rows[name][s.Key] = s
			patterns[s.Pattern] = true
		}
		for _, d := range Keys() {
			if !strings.HasPrefix(d.Path, profilePattern) || d.Type == "table" || d.Type == "array of tables" || patterns[d.Path] {
				continue
			}
			held := false
			for _, h := range holders {
				held = held || strings.HasPrefix(d.Path, h)
			}
			if !held {
				t.Errorf("%s: %s has no row", name, d.Path)
			}
		}
	}
	for _, tc := range []struct {
		name, key, value string
		secret, decoy    bool
		empty, level3    bool
	}{
		{"app", "client_bind.password", "", true, false, false, true},
		{"trap", "client_bind.password", "", true, false, true, true},
		{"app", "honeytokens", "", false, true, true, true},
		{"trap", "honeytokens", `["trap.user"]`, false, true, false, true},
		{"app", "upstream", `"ad"`, false, false, false, false},
	} {
		t.Run(tc.name+"/"+tc.key, func(t *testing.T) {
			s, ok := rows[tc.name][tc.key]
			if !ok {
				t.Fatalf("no row")
			}
			if s.Value != tc.value || s.Secret != tc.secret || s.Decoy != tc.decoy || s.Empty != tc.empty || s.Level3 != tc.level3 {
				t.Errorf("got %+v", s)
			}
		})
	}
	for _, s := range cfg.Profiles["app"].Settings() {
		if s.Pattern != "" || s.Empty {
			t.Errorf("Settings fills what AllSettings does: %+v", s)
		}
	}
}
