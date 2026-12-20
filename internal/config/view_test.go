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
