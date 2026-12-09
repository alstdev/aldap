package config

import (
	"strings"
	"testing"
)

// withProfile adds keys to [profile.app] of minimalTOML.
func withProfile(keys string) string {
	return strings.Replace(minimalTOML, "[profile.app]\n", "[profile.app]\n"+keys, 1)
}

const testFingerprint = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"

// TestValidate_StoreRules covers SPEC §15.1, §16.2, §16.3 and TESTING 51.
func TestValidate_StoreRules(t *testing.T) {
	t.Parallel()
	const store = "[store]\ndir = \"/var/lib/aldap/store\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\nhalf2_file = \"/run/secrets/h2\"\n"
	const kh = "[store]\ndir = \"/var/lib/aldap/store\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\n[store.key.keyholder]\nurl = \"https://192.0.2.10:8443/k\"\nid = \"slot-01\"\nkey_file = \"/run/secrets/khk\"\nfingerprint = \"" + testFingerprint + "\"\n"
	tests := []struct {
		name string
		body string
		path string
		msg  string
	}{
		{"mode_unknown", "[server]\nmode = \"vaults\"\n", "server.mode", "not one of"},
		{"vault_without_store", "[server]\nmode = \"vault\"\n", "store.dir", "required for server.mode = vault"},
		{"key_without_dir", "[store.key]\nhalf1_file = \"/run/secrets/h1\"\n", "store.dir", "required when [store.key]"},
		{"dir_relative", strings.Replace(store, "/var/lib/aldap/store", "store", 1), "store.dir", "absolute"},
		{"no_half1", "[store]\ndir = \"/s\"\n[store.key]\nhalf2_file = \"/run/secrets/h2\"\n", "store.key.half1_file", "required"},
		{"no_half2", "[store]\ndir = \"/s\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\n", "store.key.half2_file", "required"},
		{"both_half2", store + "[store.key.keyholder]\nurl = \"https://192.0.2.10/k\"\n", "store.key.half2_file", "not both"},
		{"same_half_files", strings.Replace(store, "/run/secrets/h2", "/run/secrets/h1", 1), "store.key.half2_file", "must differ"},
		{"kh_http", strings.Replace(kh, "https://", "http://", 1), "store.key.keyholder.url", "https://"},
		{"kh_query", strings.Replace(kh, "8443/k", "8443/k?x=1", 1), "store.key.keyholder.url", "https://"},
		{"kh_user", strings.Replace(kh, "https://", "https://u:p@", 1), "store.key.keyholder.url", "https://"},
		{"kh_path", strings.Replace(kh, "8443/k", "8443/k%20x", 1), "store.key.keyholder.url", "path"},
		{"kh_port", strings.Replace(kh, "8443", "99999", 1), "store.key.keyholder.url", "port"},
		{"kh_id", strings.Replace(kh, "slot-01", "a b", 1), "store.key.keyholder.id", "4-64"},
		{"kh_no_key", strings.Replace(kh, "key_file = \"/run/secrets/khk\"\n", "", 1), "store.key.keyholder.key", "required"},
		{"kh_two_keys", strings.Replace(kh, "key_file", "key_env = \"K\"\nkey_file", 1), "store.key.keyholder.key", "exactly one"},
		{"kh_fingerprint", strings.Replace(kh, testFingerprint, "AB:CD", 1), "store.key.keyholder.fingerprint", "64 hex"},
		{"kh_fingerprint_hex", strings.Replace(kh, testFingerprint, strings.Repeat("zz", 32), 1), "store.key.keyholder.fingerprint", "64 hex"},
		{"kh_timeout", kh + "timeout = \"0s\"\n", "store.key.keyholder.timeout", "positive"},
		{"kh_timeout_long", kh + "timeout = \"2m\"\n", "store.key.keyholder.timeout", "must not exceed"},
		{"auth_unknown", withProfile("auth = \"ldap\"\n"), "profile.app.auth", "not one of"},
		{"auth_local_proxy_mode", withProfile("auth = \"local\"\n") + "[profile.app.cache]\nmode = \"replica\"\n", "profile.app.auth", "server.mode = vault"},
		{"auth_local_no_replica", "[server]\nmode = \"vault\"\n" + store + withProfile("auth = \"local\"\n"), "profile.app.auth", "cache.mode = replica"},
		{"auth_local_honeypot", "[server]\nmode = \"vault\"\n" + store + withProfile("auth = \"local\"\nmode = \"honeypot\"\n") + "[profile.app.cache]\nmode = \"replica\"\n", "profile.app.auth", "mode = proxy"},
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

// TestValidate_StoreValid checks that the documented forms pass.
func TestValidate_StoreValid(t *testing.T) {
	t.Parallel()
	const files = "[store]\ndir = \"/var/lib/aldap/store\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\nhalf2_file = \"/run/secrets/h2\"\n"
	kh := "[store]\ndir = \"/var/lib/aldap/store\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\n[store.key.keyholder]\nurl = \"https://keyholder.example.org:8443/x9q2\"\nid = \"slot_1\"\nkey_env = \"KH\"\nfingerprint = \"" + strings.ToLower(strings.ReplaceAll(testFingerprint, ":", "")) + "\"\n"
	tests := []struct{ name, body string }{
		{"proxy_without_store", minimalTOML},
		{"proxy_with_store", files + minimalTOML},
		{"proxy_with_keyholder", kh + minimalTOML},
		{"vault_local", "[server]\nmode = \"vault\"\n" + files + withProfile("auth = \"local\"\n") + "[profile.app.cache]\nmode = \"replica\"\n"},
		{"vault_upstream", "[server]\nmode = \"vault\"\n" + kh + minimalTOML},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			for _, e := range rep.Errors {
				if strings.HasPrefix(e.Path, "store") || strings.HasPrefix(e.Path, "server") || strings.HasSuffix(e.Path, ".auth") {
					t.Errorf("unexpected error %s", e)
				}
			}
		})
	}
}

func TestValidate_StoreEnv(t *testing.T) {
	t.Parallel()
	cfg := mustLoad(t, minimalTOML, "ALDAP_SERVER_MODE=vault", "ALDAP_STORE_DIR=/s", "ALDAP_STORE_KEY_HALF1_FILE=/h1", "ALDAP_STORE_KEY_KEYHOLDER_URL=https://192.0.2.1/k")
	if cfg.Server.Mode != "vault" || cfg.Store.Dir != "/s" || cfg.Store.Key.Half1File != "/h1" || cfg.Store.Key.Keyholder.URL != "https://192.0.2.1/k" {
		t.Fatalf("env not applied: %+v %+v", cfg.Server.Mode, cfg.Store)
	}
	if got := cfg.Store.Key.Half2(); got != "keyholder" {
		t.Fatalf("Half2() = %q", got)
	}
	if _, err := loadString(t, minimalTOML, "ALDAP_SERVER_MODE=vault", "ALDAP_STORE_NOPE=1"); err == nil {
		t.Fatal("unknown ALDAP_STORE_* variable accepted")
	}
}

func TestStoreSection_Validate(t *testing.T) {
	t.Parallel()
	s := Store{Dir: "/s", Key: StoreKey{Half1File: "/h1"}}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "half2_file") {
		t.Fatalf("Validate() = %v", err)
	}
	s.Key.Half2File = "/h2"
	if err := s.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	if (&Store{}).Enabled() {
		t.Fatal("empty store enabled")
	}
	if (&StoreKey{}).Half2() != "" || (&StoreKey{Half2File: "/x"}).Half2() != "file" {
		t.Fatal("Half2 source")
	}
}

func TestParseFingerprint(t *testing.T) {
	t.Parallel()
	a, err := ParseFingerprint(testFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseFingerprint(strings.ToLower(strings.ReplaceAll(testFingerprint, ":", " ")))
	if err != nil || a != b {
		t.Fatalf("forms differ: %v", err)
	}
	for _, bad := range []string{"", "AB", strings.Repeat("g", 64)} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
