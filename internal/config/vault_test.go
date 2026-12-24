package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testVaultMode = "[server]\nmode = \"vault\"\n" + testStore

// vaultLocal is a vault-mode configuration whose profile "app" checks
// own passwords; keys are added to the profile.
func vaultLocal(keys string) string {
	return testVaultMode + "[vault.policy]\nbreached_check = \"off\"\n" + withProfile("auth = \"local\"\n"+keys) + "[profile.app.cache]\nmode = \"replica\"\n"
}

// TestValidate_VaultRules covers [vault] and the profile keys of own
// passwords (SPEC §18.3–§18.5, §19.1, §19.3; TESTING 76).
func TestValidate_VaultRules(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		path string
		msg  string
	}{
		{"generator_kind", "[vault.generator]\nkind = \"dice\"\n", "vault.generator.kind", "not one of"},
		{"generator_words_low", "[vault.generator]\nwords = 2\n", "vault.generator.words", "between 3 and 8"},
		{"generator_words_high", "[vault.generator]\nwords = 9\n", "vault.generator.words", "between 3 and 8"},
		{"generator_length_low", "[vault.generator]\nlength = 7\n", "vault.generator.length", "between 8 and 128"},
		{"generator_length_high", "[vault.generator]\nlength = 129\n", "vault.generator.length", "between 8 and 128"},
		{"memory_low", "[vault.hash]\nmemory = \"18MiB\"\n", "vault.hash.memory", "between 19MiB and 1GiB"},
		{"memory_high", "[vault.hash]\nmemory = \"2GiB\"\n", "vault.hash.memory", "between 19MiB and 1GiB"},
		{"memory_not_kib", "[vault.hash]\nmemory = \"19922945B\"\n", "vault.hash.memory", "whole number of KiB"},
		{"time_low", "[vault.hash]\ntime = 1\n", "vault.hash.time", "between 2 and 16"},
		{"time_high", "[vault.hash]\ntime = 17\n", "vault.hash.time", "between 2 and 16"},
		{"threads_zero", "[vault.hash]\nthreads = 0\n", "vault.hash.threads", "between 1 and 16"},
		{"threads_high", "[vault.hash]\nthreads = 17\n", "vault.hash.threads", "between 1 and 16"},
		{"parallel_zero", "[vault.hash]\nmax_parallel = 0\n", "vault.hash.max_parallel", "between 1 and 64"},
		{"parallel_high", "[vault.hash]\nmax_parallel = 65\n", "vault.hash.max_parallel", "between 1 and 64"},
		{"min_length_7", "[vault.policy]\nmin_length = 7\n", "vault.policy.min_length", "between 8 and 128"},
		{"min_length_129", "[vault.policy]\nmin_length = 129\nmax_length = 200\n", "vault.policy.min_length", "between 8 and 128"},
		{"max_below_min", "[vault.policy]\nmin_length = 20\nmax_length = 19\n", "vault.policy.max_length", "between min_length and 1024"},
		{"max_length_high", "[vault.policy]\nmax_length = 1025\n", "vault.policy.max_length", "between min_length and 1024"},
		{"history_negative", "[vault.policy]\nhistory = -1\n", "vault.policy.history", "between 0 and 24"},
		{"history_high", "[vault.policy]\nhistory = 25\n", "vault.policy.history", "between 0 and 24"},
		{"breached_check_unknown", "[vault.policy]\nbreached_check = \"on\"\n", "vault.policy.breached_check", "not one of"},
		{"breached_both", "[vault.policy]\nbreached_file = \"/etc/aldap/breached.txt\"\nbreached_check = \"off\"\n", "vault.policy.breached_check", "not both"},
		{"breached_relative", "[vault.policy]\nbreached_file = \"breached.txt\"\n", "vault.policy.breached_file", "absolute"},
		{"breached_required", testVaultMode, "vault.policy.breached_file", "required for server.mode = vault"},
		{"ttl_short", "[vault.link]\nttl = \"4m59s\"\n", "vault.link.ttl", "between 5m0s and 72h0m0s"},
		{"ttl_long", "[vault.link]\nttl = \"73h\"\n", "vault.link.ttl", "between 5m0s and 72h0m0s"},
		{"attempts_zero", "[vault.link]\nmax_attempts = 0\n", "vault.link.max_attempts", "between 1 and 20"},
		{"attempts_high", "[vault.link]\nmax_attempts = 21\n", "vault.link.max_attempts", "between 1 and 20"},
		{"second_factor_unknown", vaultLocal("second_factor = \"sms\"\n"), "profile.app.second_factor", "not one of"},
		{"totp_without_store", withProfile("second_factor = \"totp\"\n"), "profile.app.second_factor", "needs [store]"},
		{"window_without_totp", vaultLocal("totp_reuse_window = \"8h\"\n"), "profile.app.totp_reuse_window", "needs second_factor = totp"},
		{"window_negative", vaultLocal("second_factor = \"totp\"\ntotp_reuse_window = \"-1s\"\n"), "profile.app.totp_reuse_window", "between 0s and 24h0m0s"},
		{"window_long", vaultLocal("second_factor = \"totp\"\ntotp_reuse_window = \"25h\"\n"), "profile.app.totp_reuse_window", "between 0s and 24h0m0s"},
		{"transition_format", vaultLocal("transition_until = \"2027-03-01\"\n"), "profile.app.transition_until", "RFC 3339"},
		{"transition_without_local", withProfile("transition_until = \"2027-03-01T00:00:00Z\"\n"), "profile.app.transition_until", "needs auth = local"},
		{"password_unknown", vaultLocal("password = \"app\"\n"), "profile.app.password", "not one of"},
		{"app_password_unknown", vaultLocal("app_password = \"random\"\n"), "profile.app.app_password", "not one of"},
		{"password_without_local", withProfile("password = \"main_or_per_profile\"\n"), "profile.app.password", "needs auth = local"},
		{"per_profile_with_transition", vaultLocal("password = \"per_profile\"\ntransition_until = \"2027-03-01T00:00:00Z\"\n"),
			"profile.app.transition_until", "per_profile refuses"},
		{"page_password_unknown", testVaultMode + "[web.portal]\npassword = \"ldap\"\n", "web.portal.password", "not one of"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			body := tt.body
			if !strings.Contains(body, "[profile.app]") {
				body += minimalTOML
			}
			rep := validate(mustLoad(t, body))
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
}

// TestValidate_VaultValid checks the defaults of SPEC §18.3–§18.5, the
// bounds that pass and the warnings.
func TestValidate_VaultValid(t *testing.T) {
	t.Parallel()
	list := filepath.Join(t.TempDir(), "breached.txt")
	if err := os.WriteFile(list, []byte("Password-from-a-leak-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withList := testVaultMode + "[vault.policy]\nbreached_file = \"" + list + "\"\n"
	tests := []struct {
		name string
		body string
		warn [2]string // path and text of an expected warning
	}{
		{name: "proxy_defaults", body: minimalTOML},
		{name: "proxy_needs_no_list", body: "[vault.policy]\nmin_length = 8\n" + minimalTOML},
		{name: "vault_with_list", body: withList + minimalTOML},
		{name: "vault_check_off", body: vaultLocal(""), warn: [2]string{"vault.policy.breached_check", "not compared"}},
		{name: "vault_short_min_length", body: withList + "min_length = 8\n" + minimalTOML, warn: [2]string{"vault.policy.min_length", "below the recommended 15"}},
		{name: "floors", body: withList + "max_length = 15\nhistory = 0\n[vault.hash]\nmemory = \"19MiB\"\ntime = 2\nthreads = 1\nmax_parallel = 1\n[vault.link]\nttl = \"5m\"\nmax_attempts = 1\n" + minimalTOML},
		{name: "ceilings", body: withList + "min_length = 128\nmax_length = 1024\nhistory = 24\n[vault.hash]\nmemory = \"1GiB\"\ntime = 16\nthreads = 16\nmax_parallel = 64\n[vault.link]\nttl = \"72h\"\nmax_attempts = 20\n" + minimalTOML},
		{name: "totp_with_window", body: vaultLocal("second_factor = \"totp\"\ntotp_reuse_window = \"24h\"\n")},
		{name: "transition", body: vaultLocal("transition_until = \"2027-03-01T00:00:00+02:00\"\n")},
		{name: "per_profile_own", body: vaultLocal("password = \"per_profile\"\napp_password = \"own\"\n")},
		{name: "main_or_with_transition", body: vaultLocal("password = \"main_or_per_profile\"\ntransition_until = \"2027-03-01T00:00:00Z\"\n")},
		{name: "transition_with_totp", body: vaultLocal("second_factor = \"totp\"\ntransition_until = \"2027-03-01T00:00:00Z\"\n"),
			warn: [2]string{"profile.app.transition_until", "never accepted"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := mustLoad(t, tt.body)
			rep := Validator{StrictFiles: true}.Validate(c)
			for _, e := range rep.Errors {
				if strings.HasPrefix(e.Path, "vault") || strings.Contains(e.Path, "second_factor") || strings.Contains(e.Path, "totp") ||
					strings.Contains(e.Path, "transition") || strings.HasSuffix(e.Path, "password") {
					t.Errorf("unexpected error %s", e)
				}
			}
			if tt.warn[0] != "" && !hasIssue(rep.Warnings, tt.warn[0], tt.warn[1]) {
				t.Errorf("want warning %q at %s; got %v", tt.warn[1], tt.warn[0], rep.Warnings)
			}
			if tt.warn[0] == "" {
				for _, w := range rep.Warnings {
					if strings.HasPrefix(w.Path, "vault") && w.Path != "vault.policy.breached_check" {
						t.Errorf("unexpected warning %s", w)
					}
				}
			}
		})
	}
	c := mustLoad(t, minimalTOML)
	want := Vault{
		Hash: VaultHash{Memory: 64 << 20, Time: 3, Threads: 1, MaxParallel: 4},
		Policy: VaultPolicy{MinLength: 15, MaxLength: 128, RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSymbol: true, ASCIIOnly: true, DenyUsername: true, DenyOrgWords: true, History: 5,
			BreachedRefresh: Duration(168 * time.Hour), ExpireWarning: Duration(336 * time.Hour), BreachedOnSignIn: "warn"}, // SPEC §31.8, §31.9
		Link: VaultLink{TTL: Duration(30 * time.Minute), MaxAttempts: 5},
		// SPEC §18.6.
		Generator: VaultGenerator{Kind: "words", Words: 4, Length: 20},
	}
	if !reflect.DeepEqual(c.Vault, want) {
		t.Errorf("defaults = %+v, want %+v (SPEC §18.3-§18.6)", c.Vault, want)
	}
	if got, want := c.Web.Portal, (WebPortal{SessionIdle: Duration(10 * time.Minute), SessionMax: Duration(time.Hour), Password: PortalPasswordAldap,
		Style: "plain", Color: "blue", Background: "soft", DirectoryPasswordName: "work"}); !reflect.DeepEqual(got, want) {
		t.Errorf("[web.portal] defaults = %+v, want %+v (SPEC §22)", got, want)
	}
	if p := c.Profiles["app"]; p.SecondFactor != "none" || p.TOTPReuseWindow != 0 || p.TransitionUntil != "" || !p.Transition().IsZero() {
		t.Errorf("profile defaults: %q %s %q", p.SecondFactor, p.TOTPReuseWindow.D(), p.TransitionUntil)
	}
	tr := mustLoad(t, vaultLocal("transition_until = \"2027-03-01T00:00:00+02:00\"\n")).Profiles["app"].Transition()
	if !tr.Equal(time.Date(2027, 2, 28, 22, 0, 0, 0, time.UTC)) {
		t.Errorf("Transition() = %s", tr)
	}
	if !(&Profile{TransitionUntil: "soon"}).Transition().IsZero() {
		t.Error("an unparsable date gives a transition period")
	}
}

// TestValidate_VaultBreachedFile: the list of breached passwords is
// required to exist at the start; the offline check only warns, because
// the file may be mounted at run time. A file past the limit is an error
// in both.
func TestValidate_VaultBreachedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	big := filepath.Join(dir, "big.txt")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(VaultMaxBreached + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	limit := filepath.Join(dir, "limit.txt")
	if f, err = os.Create(limit); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(VaultMaxBreached); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	tests := []struct {
		name, file, msg string
		strict, offline bool // an error at the start, in the offline check
	}{
		{"missing", filepath.Join(dir, "absent.txt"), "no such file", true, false},
		{"directory", dir, "not a regular file", true, false},
		{"too_large", big, "larger than 256MiB", true, true},
		{"at_the_limit", limit, "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := mustLoad(t, testVaultMode+"[vault.policy]\nbreached_file = \""+tt.file+"\"\n"+minimalTOML)
			strict := Validator{StrictFiles: true}.Validate(c)
			if got := hasIssuePrefix(strict.Errors, "vault.policy.breached_file"); got != tt.strict {
				t.Errorf("at the start: error = %v, want %v (%v)", got, tt.strict, strict.Errors)
			}
			if tt.strict && !hasIssue(strict.Errors, "vault.policy.breached_file", tt.msg) {
				t.Errorf("at the start: want %q; got %v", tt.msg, strict.Errors)
			}
			offline := validate(c)
			if got := hasIssuePrefix(offline.Errors, "vault.policy.breached_file"); got != tt.offline {
				t.Errorf("offline: error = %v, want %v (%v)", got, tt.offline, offline.Errors)
			}
			if tt.strict && !tt.offline && !hasIssue(offline.Warnings, "vault.policy.breached_file", "verified again at start") {
				t.Errorf("offline: want a warning; got %v", offline.Warnings)
			}
		})
	}
}

func TestVaultSection_Validate(t *testing.T) {
	t.Parallel()
	v := Default().Vault
	if err := v.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if err := v.Hash.Validate(); err != nil {
		t.Fatalf("hash defaults: %v", err)
	}
	if err := v.Link.Validate(); err != nil {
		t.Fatalf("link defaults: %v", err)
	}
	if err := v.Policy.Validate(); err != nil {
		t.Fatalf("policy defaults: %v", err)
	}
	v.Hash.Time = 1
	if err := v.Validate(); err == nil || !strings.Contains(err.Error(), "vault.hash.time") {
		t.Fatalf("Validate() = %v", err)
	}
	if err := v.Hash.Validate(); err == nil || !strings.Contains(err.Error(), "time") {
		t.Fatalf("hash Validate() = %v", err)
	}
	if err := (&VaultLink{TTL: Duration(time.Minute), MaxAttempts: 5}).Validate(); err == nil || !strings.Contains(err.Error(), "ttl") {
		t.Fatalf("link Validate() = %v", err)
	}
	if err := (&VaultPolicy{MinLength: 4, MaxLength: 128}).Validate(); err == nil || !strings.Contains(err.Error(), "min_length") {
		t.Fatalf("policy Validate() = %v", err)
	}
}

func TestValidate_VaultEnv(t *testing.T) {
	t.Parallel()
	cfg := mustLoad(t, minimalTOML, "ALDAP_VAULT_HASH_MEMORY=32MiB", "ALDAP_VAULT_HASH_MAX_PARALLEL=2", "ALDAP_VAULT_POLICY_MIN_LENGTH=20",
		"ALDAP_VAULT_POLICY_BREACHED_CHECK=off", "ALDAP_VAULT_LINK_TTL=1h", "ALDAP_PROFILE_APP_SECOND_FACTOR=totp")
	if cfg.Vault.Hash.Memory != 32<<20 || cfg.Vault.Hash.MaxParallel != 2 || cfg.Vault.Policy.MinLength != 20 ||
		cfg.Vault.Policy.BreachedCheck != "off" || cfg.Vault.Link.TTL.D() != time.Hour || cfg.Profiles["app"].SecondFactor != "totp" {
		t.Fatalf("env not applied: %+v %q", cfg.Vault, cfg.Profiles["app"].SecondFactor)
	}
	if _, err := loadString(t, minimalTOML, "ALDAP_VAULT_NOPE=1"); err == nil {
		t.Fatal("unknown ALDAP_VAULT_* variable accepted")
	}
	if _, err := loadString(t, "[vault.hash]\nmemroy = \"64MiB\"\n"+minimalTOML); err == nil {
		t.Fatal("unknown key in [vault.hash] accepted")
	}
}

// TestValidate_BreachedURLs covers the lists of breached passwords by link
// (SPEC §31.8): the rules of a link, the bounds and the errors that never
// quote a link.
func TestValidate_BreachedURLs(t *testing.T) {
	t.Parallel()
	const token = "S3CR3T-link-token-Zq8Rk2Lw7Vx4"
	urls := func(links ...string) string {
		return "breached_urls = [\"" + strings.Join(links, "\", \"") + "\"]\n"
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = "https://list.example.org/" + string(rune('a'+i)) + ".txt"
	}
	tests := []struct {
		name string
		keys string
		path string
		msg  string
		warn bool
	}{
		{name: "http", keys: urls("http://list.example.org/l.txt?key=" + token), path: "vault.policy.breached_urls[0]", msg: "https://"},
		{name: "no_host", keys: urls("https:///l.txt?key=" + token), path: "vault.policy.breached_urls[0]", msg: "no host"},
		{name: "fragment", keys: urls("https://list.example.org/l.txt#" + token), path: "vault.policy.breached_urls[0]", msg: "after #"},
		{name: "empty_fragment", keys: urls("https://list.example.org/l.txt?key=" + token + "#"), path: "vault.policy.breached_urls[0]", msg: "after #"},
		{name: "loopback", keys: urls("https://127.0.0.1/l.txt?key=" + token), path: "vault.policy.breached_urls[0]", msg: "internal network"},
		{name: "private", keys: urls("https://10.1.2.3/l.txt?key=" + token), path: "vault.policy.breached_urls[0]", msg: "internal network"},
		{name: "link_local", keys: urls("https://[fe80::1]/l.txt?key=" + token), path: "vault.policy.breached_urls[0]", msg: "internal network"},
		{name: "mapped", keys: urls("https://[::ffff:192.168.1.1]/l.txt?key=" + token), path: "vault.policy.breached_urls[0]", msg: "internal network"},
		{name: "long", keys: urls("https://list.example.org/" + strings.Repeat("a", 2048)), path: "vault.policy.breached_urls[0]", msg: "at most 2048"},
		{name: "repeated", keys: urls("https://list.example.org/l.txt?key="+token, "https://list.example.org/l.txt?key="+token),
			path: "vault.policy.breached_urls[1]", msg: "repeats breached_urls[0]"},
		{name: "too_many", keys: urls(many...), path: "vault.policy.breached_urls", msg: "at most 16"},
		{name: "refresh_short", keys: urls("https://list.example.org/l.txt") + "breached_refresh = \"59m\"\n", path: "vault.policy.breached_refresh", msg: "between 1h and 8760h"},
		{name: "refresh_long", keys: urls("https://list.example.org/l.txt") + "breached_refresh = \"8761h\"\n", path: "vault.policy.breached_refresh", msg: "between 1h and 8760h"},
		{name: "max_entries", keys: urls("https://list.example.org/l.txt") + "breached_max_entries = -1\n", path: "vault.policy.breached_max_entries", msg: "0 (every entry) or more"},
		{name: "ca_relative", keys: urls("https://list.example.org/l.txt") + "breached_ca_file = \"ca.pem\"\n", path: "vault.policy.breached_ca_file", msg: "absolute"},
		{name: "off_with_links", keys: urls("https://list.example.org/l.txt") + "breached_check = \"off\"\n", path: "vault.policy.breached_check", msg: "not both"},
		{name: "allow_private", keys: urls("https://10.1.2.3/l.txt") + "breached_allow_private = true\n", path: "vault.policy.breached_allow_private", msg: "internal addresses", warn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, testVaultMode+"[vault.policy]\n"+tt.keys+minimalTOML))
			list := rep.Errors
			if tt.warn {
				list = rep.Warnings
			}
			if !hasIssue(list, tt.path, tt.msg) {
				t.Errorf("want %q at %s (warn=%v); errors=%v warnings=%v", tt.msg, tt.path, tt.warn, rep.Errors, rep.Warnings)
			}
			for _, i := range append(rep.Errors, rep.Warnings...) {
				if strings.Contains(i.Msg, token) || strings.Contains(i.Msg, "example.org") {
					t.Errorf("an issue quotes the link: %s: %s", i.Path, i.Msg)
				}
			}
		})
	}
}

// TestValidate_BreachedURLsValid checks that links alone serve the list of
// vault and standalone mode, and the bounds that pass.
func TestValidate_BreachedURLsValid(t *testing.T) {
	t.Parallel()
	for name, keys := range map[string]string{
		"one":        "breached_urls = [\"https://list.example.org/l.txt\"]\n",
		"floors":     "breached_urls = [\"https://list.example.org/l.txt\"]\nbreached_refresh = \"1h\"\nbreached_max_entries = 0\n",
		"ceilings":   "breached_urls = [\"https://list.example.org/l.txt\"]\nbreached_refresh = \"8760h\"\nbreached_max_entries = 100000000\nbreached_ca_file = \"/etc/aldap/ca.pem\"\n",
		"public_ip":  "breached_urls = [\"https://203.0.113.10:8443/l.txt?a=1\"]\n",
		"private_ok": "breached_urls = [\"https://10.1.2.3/l.txt\"]\nbreached_allow_private = true\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, testVaultMode+"[vault.policy]\n"+keys+minimalTOML))
			for _, i := range rep.Errors {
				if strings.HasPrefix(i.Path, "vault.") {
					t.Errorf("unexpected error %s: %s", i.Path, i.Msg)
				}
			}
		})
	}
	if err := CheckBreachedURL("https://list.example.org/l.txt", false); err != nil {
		t.Errorf("valid link: %v", err)
	}
	if err := CheckBreachedURL("https://[::1]/l.txt", true); err != nil {
		t.Errorf("allowed internal link: %v", err)
	}
	if err := CheckBreachedURL("https://list.example.org/%zz", false); err == nil || err.Error() != "is not a link" {
		t.Errorf("bad link: %v", err)
	}
}

// TestValidate_PasswordAge covers the age of passwords (SPEC §31.9,
// TESTING 249): off by default, bounds, vault and standalone only, a
// password of an application only, and the warning about NIST.
func TestValidate_PasswordAge(t *testing.T) {
	t.Parallel()
	// aged is a vault-mode configuration with policy keys and keys of a
	// local profile "app".
	aged := func(policy, app string) string {
		return testVaultMode + "[vault.policy]\nbreached_check = \"off\"\n" + policy + withProfile("auth = \"local\"\n"+app) + "[profile.app.cache]\nmode = \"replica\"\n"
	}
	perProfile := func(keys string) string { return aged("", "password = \"per_profile\"\n"+keys) }
	tests := []struct {
		name string
		body string
		path string
		msg  string
		warn bool
	}{
		{name: "short", body: aged("max_age = \"23h\"\n", ""), path: "vault.policy.max_age", msg: "between 24h and 87600h"},
		{name: "long", body: aged("max_age = \"87601h\"\n", ""), path: "vault.policy.max_age", msg: "between 24h and 87600h"},
		{name: "negative", body: aged("max_age = \"-24h\"\n", ""), path: "vault.policy.max_age", msg: "between 24h and 87600h"},
		{name: "console_short", body: aged("console_max_age = \"1h\"\n", ""), path: "vault.policy.console_max_age", msg: "between 24h and 87600h"},
		{name: "warning_short", body: aged("expire_warning = \"23h\"\n", ""), path: "vault.policy.expire_warning", msg: "between 24h and 2160h"},
		{name: "warning_long", body: aged("expire_warning = \"2161h\"\n", ""), path: "vault.policy.expire_warning", msg: "between 24h and 2160h"},
		{name: "proxy", body: "[vault.policy]\nmax_age = \"2160h\"\n" + minimalTOML, path: "vault.policy.max_age", msg: "vault or standalone"},
		{name: "proxy_console", body: "[vault.policy]\nconsole_max_age = \"2160h\"\n" + minimalTOML, path: "vault.policy.console_max_age", msg: "vault or standalone"},
		{name: "app_main", body: aged("", "app_password_max_age = \"2160h\"\n"), path: "profile.app.app_password_max_age", msg: "per_profile or main_or_per_profile"},
		{name: "app_short", body: perProfile("app_password_max_age = \"1h\"\n"), path: "profile.app.app_password_max_age", msg: "between 24h and 87600h"},
		{name: "nist_main", body: aged("max_age = \"2160h\"\n", ""), path: "vault.policy.max_age", msg: "NIST SP 800-63B-4", warn: true},
		{name: "nist_console", body: aged("console_max_age = \"2160h\"\n", ""), path: "vault.policy.console_max_age", msg: "NIST SP 800-63B-4", warn: true},
		{name: "nist_app", body: perProfile("app_password_max_age = \"2160h\"\n"), path: "profile.app.app_password_max_age", msg: "NIST SP 800-63B-4", warn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			list := rep.Errors
			if tt.warn {
				list = rep.Warnings
			}
			if !hasIssue(list, tt.path, tt.msg) {
				t.Errorf("want %q at %s (warn=%v); errors=%v warnings=%v", tt.msg, tt.path, tt.warn, rep.Errors, rep.Warnings)
			}
		})
	}
	// Off by default: no issue names a key of the age.
	rep := validate(mustLoad(t, perProfile("")))
	for _, i := range append(rep.Errors, rep.Warnings...) {
		if strings.Contains(i.Path, "max_age") || strings.Contains(i.Path, "expire_warning") {
			t.Errorf("default: %s: %s", i.Path, i.Msg)
		}
	}
	// The bounds pass.
	rep = validate(mustLoad(t, aged("max_age = \"24h\"\nconsole_max_age = \"87600h\"\nexpire_warning = \"2160h\"\n", "password = \"per_profile\"\napp_password_max_age = \"87600h\"\n")))
	for _, i := range rep.Errors {
		if strings.Contains(i.Path, "max_age") || strings.Contains(i.Path, "expire_warning") {
			t.Errorf("bounds: %s: %s", i.Path, i.Msg)
		}
	}
}
